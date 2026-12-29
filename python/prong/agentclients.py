"""The host side of a plugin your agent set up first: signing in with the OAuth client you registered yourself with a
provider, as Prong's plan names it (signIn.use "agentRegistered"), and its secret from your own config. Not generated,
and with no dependency on the MCP SDK until agent_client_auth makes the Python SDK's OAuth provider.

    sign_in = plan["servers"]["slack"]["signIn"]
    lookup = lambda client_id: my_config.oauth_clients.get(client_id)  # an AgentClient, or None
    auth = agent_client_auth(server_url, client_metadata, my_storage, sign_in, lookup,
                             redirect_handler=..., callback_handler=...)
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl, quote_plus, urlencode, urlparse

from .plan import Blocker, Plan, SignIn

TokenAuth = Literal["client_secret_basic", "client_secret_post"]


@dataclass(frozen=True)
class AgentClient:
    """A client your agent registered with a provider, as your own config holds it.

    issuer is the authorization server the client is registered with: its secret goes nowhere else. secret is the
    client secret, for a confidential client; leave it out for a public one. token_auth is how the client was
    registered to send its secret, when the provider asked.
    """

    issuer: str
    secret: str | None = None
    token_auth: TokenAuth | None = None


AgentClients = Callable[[str], "AgentClient | None"]
"""Finds the client you hold for a client ID from a plan, or None when you hold none."""


class AgentClientError(Exception):
    """A sign-in agent_client_auth refused, before the request it stopped was sent."""


def unheld(plan: Plan | Mapping[str, Any], clients: AgentClients) -> list[Blocker]:
    """A needsAgentSetup blocker for each of a plan's servers whose agentRegistered client you don't hold.

    Prong knows only that you recorded the client ID; the secret is in your config, which may lag behind it, so a plan
    can be installable for Prong and not yet for your host.
    """
    blockers: list[Blocker] = []
    for key, server in (plan.get("servers") or {}).items():
        sign_in = server["signIn"]
        client_id = sign_in.get("clientId")
        if sign_in.get("use") == "agentRegistered" and not (client_id and clients(client_id)):
            blockers.append(
                {"code": "needsAgentSetup", "server": key, "detail": "This agent isn't set up to sign in to this server yet."}
            )
    return blockers


def agent_client_auth(
    server_url: str,
    client_metadata: Any,
    storage: Any,
    sign_in: SignIn | Mapping[str, Any],
    clients: AgentClients,
    **provider_args: Any,
) -> Any:
    """The MCP Python SDK's OAuthClientProvider for a server, signing in with your agent's own client where its plan
    says use agentRegistered.

    Any other sign-in gets the SDK's provider as it is, made with the same arguments. For agentRegistered, your storage
    keeps the tokens and the client comes from your clients, and the provider is held to two rules the SDK alone
    doesn't keep on every path:

    - The secret goes only to the token endpoint of the client's issuer, as discovery found it: the authorization
      server the resource's metadata names is the client's issuer, and so is the issuer its own metadata names. It's
      sent as that endpoint takes it (as registered, else Basic where it's taken or nothing is said, else in the body),
      form-encoded for Basic.
    - Nothing goes to another authorization server. When the SDK finds the server has moved to one and drops the
      client, the sign-in stops before its next request, rather than discovering and registering a client there.

    It needs the MCP SDK's issuer binding (SEP-2352): mcp 2 or later.
    """
    from mcp.client.auth import OAuthClientProvider
    from mcp.shared.auth import OAuthClientInformationFull

    if sign_in.get("use") != "agentRegistered":
        return OAuthClientProvider(server_url, client_metadata, storage, **provider_args)
    if "issuer" not in OAuthClientInformationFull.model_fields:
        raise AgentClientError("this MCP SDK doesn't bind a client to its issuer: use mcp 2 or later")
    client_id = sign_in.get("clientId")
    client = clients(client_id) if client_id else None
    if not client_id or client is None:
        raise AgentClientError("this agent holds no client for this server")
    info = OAuthClientInformationFull(
        client_id=client_id,
        issuer=client.issuer,
        client_secret=client.secret,
        # The secret in the body, where the guard finds it and sends it as the endpoint takes it.
        token_endpoint_auth_method="client_secret_post" if client.secret else "none",
    )
    provider = OAuthClientProvider(server_url, client_metadata, _Storage(storage, info), **provider_args)
    return _guard_type()(provider, client_id, client)


class _Storage:
    def __init__(self, storage: Any, info: Any) -> None:
        self._storage = storage
        self._info = info

    async def get_tokens(self) -> Any:
        return await self._storage.get_tokens()

    async def set_tokens(self, tokens: Any) -> None:
        await self._storage.set_tokens(tokens)

    async def get_client_info(self) -> Any:
        return self._info

    async def set_client_info(self, client_info: Any) -> None:
        # Only after dropping this client for another issuer, which the guard has stopped by then.
        raise AgentClientError("the server's authorization server isn't the one this agent's client is registered with")


_guard: Any = None


def _guard_type() -> Any:
    global _guard
    if _guard is not None:
        return _guard
    import httpx2

    class Guard(httpx2.Auth):
        requires_response_body = True

        def __init__(self, provider: Any, client_id: str, client: AgentClient) -> None:
            self.provider = provider
            self._client_id = client_id
            self._client = client

        async def async_auth_flow(self, request: Any) -> Any:
            flow = self.provider.async_auth_flow(request)
            try:
                outgoing = await flow.__anext__()
                while True:
                    if outgoing is not request:
                        outgoing = self._held(outgoing)
                    response = yield outgoing
                    outgoing = await flow.asend(response)
            except StopAsyncIteration:
                return
            finally:
                await flow.aclose()

        def _held(self, outgoing: Any) -> Any:
            context = self.provider.context
            if context.client_info is None:
                raise AgentClientError(
                    "the server's authorization server isn't the one this agent's client is registered with"
                )
            secret = self._client.secret
            if not secret or not _carries(outgoing):
                return outgoing
            metadata = context.oauth_metadata
            found_at = context.auth_server_url or _origin(context.server_url)
            if not (metadata and _same(found_at, self._client.issuer) and _same(str(metadata.issuer), self._client.issuer)):
                raise AgentClientError("the token endpoint isn't one the client's issuer named")
            fields = [(k, v) for k, v in parse_qsl(outgoing.content.decode(), keep_blank_values=True) if k not in ("client_id", "client_secret")]
            headers = {k: v for k, v in outgoing.headers.items() if k.lower() not in ("authorization", "content-length", "host")}
            if _client_auth(metadata.model_dump(mode="json"), "token", self._client.token_auth) == "client_secret_basic":
                headers["Authorization"] = basic_auth(self._client_id, secret)
            else:
                fields += [("client_id", self._client_id), ("client_secret", secret)]
            return httpx2.Request(outgoing.method, str(metadata.token_endpoint), headers=headers, content=urlencode(fields).encode())

    _guard = Guard
    return Guard


def _carries(request: Any) -> bool:
    if request.headers.get("authorization", "").startswith("Basic "):
        return True
    return any(k == "client_secret" for k, _ in parse_qsl(request.content.decode(errors="replace")))


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _same(a: str, b: str) -> bool:
    return a.rstrip("/") == b.rstrip("/")


def revocation_credentials(metadata: Any, client_id: str, client: AgentClient | None) -> tuple[dict[str, str], dict[str, str]]:
    """How to send an agentRegistered client to the authorization server's revocation endpoint (RFC 7009).

    metadata is the authorization server's metadata the SDK found and checked (its OAuthMetadata, or a dict). Returns
    the request's headers, and the fields to add to its form body beside the token. The secret goes in only when the
    metadata is the client's issuer's.
    """
    if hasattr(metadata, "model_dump"):
        metadata = metadata.model_dump(mode="json")
    issuer = str((metadata or {}).get("issuer") or "")
    if not (client and client.secret and metadata and _same(issuer, client.issuer)):
        return {}, {"client_id": client_id}
    if _client_auth(metadata, "revocation", client.token_auth) == "client_secret_basic":
        return {"Authorization": basic_auth(client_id, client.secret)}, {}
    return {}, {"client_id": client_id, "client_secret": client.secret}


def _client_auth(metadata: Mapping[str, Any], endpoint: Literal["token", "revocation"], registered: TokenAuth | None) -> TokenAuth:
    """As the client is registered to, if the endpoint takes that, else Basic where it's taken or nothing is said
    (RFC 6749's default), else in the body. The revocation endpoint falls back to what the token endpoint takes."""
    supported = metadata.get("revocation_endpoint_auth_methods_supported") if endpoint == "revocation" else None
    if not isinstance(supported, list):
        supported = metadata.get("token_endpoint_auth_methods_supported")
    supported = [str(m) for m in supported] if isinstance(supported, list) else []
    if registered and (not supported or registered in supported):
        return registered
    if not supported or "client_secret_basic" in supported:
        return "client_secret_basic"
    return "client_secret_post"


def basic_auth(client_id: str, secret: str) -> str:
    """RFC 6749's client_secret_basic: each of the ID and secret form-encoded, then joined and Base64'd."""
    joined = f"{quote_plus(client_id, safe='')}:{quote_plus(secret, safe='')}"
    return "Basic " + base64.b64encode(joined.encode()).decode()
