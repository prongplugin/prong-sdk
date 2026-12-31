"""Your backend's part of a sign-in with a client your agent registered itself: trading the authorization code for
tokens, and refreshing them, with the client's ID and secret from your own config. Prong never holds either, nor your
users' tokens. Not generated, standard library only; copy it if you'd rather not depend on the client. See
/docs/tokens for each provider's quirks.

    server = token_server(client.issuer)
    tokens = exchange_code(server, client_id, client, code, redirect_uri, code_verifier=verifier, resource=url)
    if needs_refresh(tokens):
        tokens = refresh_tokens(server, client_id, client, tokens, resource=url)

The calls block; from async code, run them in a thread (asyncio.to_thread).
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .agentclients import AgentClient, AgentClientError, _client_auth, basic_auth


@dataclass(frozen=True)
class Tokens:
    """What a token endpoint gave, as your backend keeps it for one install.

    refresh_token is None where the provider gives none (GitHub's OAuth apps by default, Dropbox without offline).
    expires_at is when the access token expires, in seconds since the epoch, or None where the provider didn't say.
    scope is what the user granted, which may be less than you asked for.
    """

    access_token: str
    refresh_token: str | None = None
    expires_at: float | None = None
    scope: str | None = None


class TokenError(Exception):
    """A token endpoint's refusal. reconnect says the code or refresh token is no good any more, so the user signs in
    again (report the install as reconnect); otherwise it may be worth trying again later. error is the OAuth error the
    endpoint gave, or http_ and its status where it gave none that's well formed. description is this client's own,
    never the endpoint's, whose answer can hold a credential."""

    def __init__(self, error: str, description: str | None, status: int, reconnect: bool) -> None:
        super().__init__(f"{error}: {description}" if description else error)
        self.error = error
        self.description = description
        self.status = status
        self.reconnect = reconnect


# The errors that mean the grant is gone: RFC 6749's, and what GitHub and Slack say instead.
_GONE = {"invalid_grant", "bad_verification_code", "bad_refresh_token", "invalid_code", "invalid_refresh_token",
         "token_revoked", "token_expired"}

# What a provider needs in the authorization request beyond the standard, by issuer: Dropbox gives a refresh token only
# for token_access_type=offline (https://docs.dropboxapi.com/dropbox-api/docs/get-started/authorization).
_AUTHORIZE_EXTRAS = {"https://www.dropbox.com": {"token_access_type": "offline"}}


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    # A redirect would carry the secret somewhere else.
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ARG002 - urllib's signature
        raise urllib.error.HTTPError(req.full_url, code, "a token endpoint redirected; not following", headers, fp)


_opener = urllib.request.build_opener(_NoRedirects)


def token_server(issuer: str, timeout: float = 15) -> dict[str, Any]:
    """The metadata of the client's issuer (RFC 8414, else OpenID Connect's), and only of it: the secret goes to no
    other token endpoint."""
    u = urlparse(issuer)
    # RFC 8414 has issuers https: metadata read without TLS could name any token endpoint.
    if u.scheme != "https":
        raise AgentClientError(f"the issuer isn't https: {issuer}")
    origin, path = f"{u.scheme}://{u.netloc}", u.path.rstrip("/")
    for at in (f"{origin}/.well-known/oauth-authorization-server{path}", f"{origin}/.well-known/openid-configuration{path}",
               f"{origin}{path}/.well-known/openid-configuration"):
        try:
            with _opener.open(urllib.request.Request(at, headers={"Accept": "application/json"}), timeout=timeout) as r:
                meta = json.loads(r.read())
        except (urllib.error.URLError, ValueError, OSError):
            continue
        if not isinstance(meta, dict) or not meta.get("token_endpoint"):
            continue
        if str(meta.get("issuer", "")).rstrip("/") != issuer.rstrip("/"):
            raise AgentClientError(f"{at} names issuer {meta.get('issuer')}, not the client's {issuer}")
        if not str(meta["token_endpoint"]).startswith("https://"):
            raise AgentClientError(f"the token endpoint isn't https: {meta['token_endpoint']}")
        return meta
    raise AgentClientError(f"no authorization server metadata at {issuer}")


def authorization_url(server: Mapping[str, Any], client_id: str, redirect_uri: str, state: str, code_challenge: str,
                      scopes: list[str] | None = None, resource: str | None = None) -> str:
    """Where to send the user to sign in, with PKCE (S256: make code_challenge from a verifier you keep for
    exchange_code) and the resource, as MCP's authorization asks, and what the provider needs besides."""
    endpoint = server.get("authorization_endpoint")
    if not endpoint:
        raise AgentClientError("the metadata names no authorization endpoint")
    if not _secure(endpoint):
        raise AgentClientError(f"the authorization endpoint isn't https: {endpoint}")
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": state,
         "code_challenge": code_challenge, "code_challenge_method": "S256"}
    if scopes:
        q["scope"] = " ".join(scopes)
    if resource:
        q["resource"] = resource
    q.update(_AUTHORIZE_EXTRAS.get(str(server.get("issuer", "")).rstrip("/"), {}))
    u = urlparse(endpoint)
    kept = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k not in q]
    return urlunparse(u._replace(query=urlencode(kept + list(q.items()))))


def exchange_code(server: Mapping[str, Any], client_id: str, client: AgentClient, code: str, redirect_uri: str,
                  code_verifier: str | None = None, resource: str | None = None, timeout: float = 15) -> Tokens:
    """Trades the code your redirect URI received for tokens. redirect_uri is the one the authorization request sent."""
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri}
    if code_verifier:
        form["code_verifier"] = code_verifier
    return _token(server, client_id, client, form, resource, timeout)


def refresh_tokens(server: Mapping[str, Any], client_id: str, client: AgentClient, tokens: Tokens,
                   resource: str | None = None, scope: str | None = None, timeout: float = 15) -> Tokens:
    """Trades an install's refresh token for new tokens.

    A provider that rotates refresh tokens sends a new one and the old stops working: save what this returns before
    using it, and refresh an install one request at a time (a row lock, say), or a second refresh with the old token
    fails and the user has to sign in again. A provider that doesn't rotate sends none, and the old one is kept.
    """
    if not tokens.refresh_token:
        raise TokenError("no_refresh_token", "this install has no refresh token", 0, True)
    form = {"grant_type": "refresh_token", "refresh_token": tokens.refresh_token}
    if scope:
        form["scope"] = scope
    fresh = _token(server, client_id, client, form, resource, timeout)
    # An answer without scope means the scope didn't change (RFC 6749 §5.1).
    return replace(fresh, refresh_token=fresh.refresh_token or tokens.refresh_token,
                   scope=fresh.scope if fresh.scope is not None else scope or tokens.scope)


def needs_refresh(tokens: Tokens, now: float | None = None, early: float = 60) -> bool:
    """Whether the access token expires within early seconds (a minute unless given), or has."""
    return tokens.expires_at is not None and tokens.expires_at - early <= (time.time() if now is None else now)


def _token(server: Mapping[str, Any], client_id: str, client: AgentClient, form: dict[str, str], resource: str | None,
           timeout: float) -> Tokens:
    if str(server.get("issuer", "")).rstrip("/") != client.issuer.rstrip("/"):
        raise AgentClientError("the token endpoint isn't one the client's issuer named")
    if not str(server.get("token_endpoint", "")).startswith("https://") or not client.issuer.startswith("https://"):
        raise AgentClientError("the issuer and its token endpoint must be https")
    if resource:
        form["resource"] = resource
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    if not client.secret:
        form["client_id"] = client_id
    elif _client_auth(server, "token", client.token_auth) == "client_secret_basic":
        headers["Authorization"] = basic_auth(client_id, client.secret)
    else:
        form.update(client_id=client_id, client_secret=client.secret)
    req = urllib.request.Request(str(server["token_endpoint"]), data=urlencode(form).encode(), headers=headers, method="POST")
    try:
        with _opener.open(req, timeout=timeout) as r:
            status, text = r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode(errors="replace")
    t = _answer(status, text)
    try:
        expires_in = float(t.get("expires_in") or 0)
    except (TypeError, ValueError):
        expires_in = 0
    return Tokens(access_token=str(t["access_token"]), refresh_token=str(t["refresh_token"]) if t.get("refresh_token") else None,
                  expires_at=time.time() + expires_in if expires_in > 0 else None,
                  scope=str(t["scope"]) if isinstance(t.get("scope"), str) else None)


def _answer(status: int, text: str) -> dict[str, Any]:
    """The tokens in a token endpoint's answer, or its refusal as a TokenError."""
    try:
        body = json.loads(text)
    except ValueError:
        # GitHub answers form-encoded to a request that doesn't ask for JSON.
        body = dict(parse_qsl(text))
    if not isinstance(body, dict):
        body = {}
    # GitHub sends its errors with 200, and Slack says {"ok": false, "error": ...}.
    error, failed = body.get("error"), not 200 <= status < 300
    if failed or (isinstance(error, str) and error) or body.get("ok") is False:
        code = _error_code(error) or (f"http_{status}" if failed else "unknown_error")
        raise TokenError(code, None, status, code in _GONE)
    # Slack's oauth.v2.access puts the bot's token at the top and the user's under authed_user; its
    # oauth.v2.user.access puts the user's at the top. The user's is the one an install signs in with.
    user = body.get("authed_user")
    t = user if isinstance(user, dict) and isinstance(user.get("access_token"), str) else body
    if not t.get("access_token"):
        raise TokenError("no_access_token", "the token endpoint answered without an access token", status, False)
    return t


def _error_code(value: Any) -> str | None:
    """value if it's a well-formed OAuth error code, not some other part of an answer."""
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value) else None


def _secure(endpoint: str) -> bool:
    """Whether an endpoint can be sent a token or a secret: it's https, or on this machine."""
    u = urlparse(endpoint)
    if u.scheme != "http":
        return u.scheme == "https"
    try:
        return u.hostname == "localhost" or ipaddress.ip_address(u.hostname or "").is_loopback
    except ValueError:
        return False
