"""Signing your users in to the servers a plan names, as the MCP Python SDK's OAuth provider: by your client metadata
document (CIMD), a client each install registers for itself (DCR), a pre-registered client, or a client your agent
registered itself, with PKCE, the plan's scopes, and access tokens refreshed one at a time per install before
they expire. What it keeps goes in your OAuthStore. Not generated; it needs the MCP SDK: pip install "prong[mcp]".

    provider = oauth_provider(
        url, store, f"{user_id}:{server}", sign_in=plan["servers"][server]["signIn"],
        redirect_url=f"https://agent.example/oauth/callback/{plan['plugin']}",
        client_metadata_url="https://agent.example/oauth/client.json",
        client_metadata={"client_name": "My agent"},
        redirect_to_authorization=send_user_to,
    )
    async with streamable_http_client(url, http_client=httpx2.AsyncClient(auth=provider)) as streams: ...
    # At your redirect URL, on the same event loop:
    await provider.finish(state, code, iss)
"""

from __future__ import annotations

import inspect
import re
import secrets
import time
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from typing import Any, Literal, NotRequired, Protocol, TypedDict
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

try:
    import anyio
    import httpx2
    from mcp.client.auth import OAuthClientProvider, OAuthRegistrationError, OAuthTokenError
    from mcp.client.auth.oauth2 import check_registration_usable
    from mcp.client.auth.utils import (
        build_oauth_authorization_server_metadata_discovery_urls,
        build_protected_resource_metadata_discovery_urls,
        create_oauth_metadata_request,
        handle_auth_metadata_response,
        handle_protected_resource_response,
        handle_registration_response,
        validate_metadata_issuer,
    )
    from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken
except ImportError as e:  # pragma: no cover - only without the extra
    raise ImportError('prong.oauth needs the MCP SDK: pip install "prong[mcp]"') from e

from .agentclients import (AgentClient, AgentClients, _client_auth, _same, agent_client_auth, basic_auth,
                           revocation_credentials)
from .plan import HostClient, SignIn
from .tokens import TokenError, _answer, _error_code, _secure

__all__ = ["REFRESH_EARLY", "ClientMetadata", "DiscoveryState", "HostClients", "InstallAuth", "InstallKey",
           "MemoryOAuthStore", "OAuthClientInformation", "OAuthProvider", "OAuthStore", "OAuthTokens", "SavedTokens",
           "SignInError", "memory_store", "oauth_provider", "revoke_tokens"]

REFRESH_EARLY = 60.0
"""How long before an access token expires the provider refreshes it, in seconds, unless refresh_before says
otherwise."""


class ClientMetadata(TypedDict, total=False):
    """What your client says of itself when it registers by DCR (RFC 7591) or in its metadata document."""

    redirect_uris: list[str]
    client_name: str
    client_uri: str
    logo_uri: str
    scope: str
    grant_types: list[str]
    response_types: list[str]
    token_endpoint_auth_method: str
    contacts: list[str]
    tos_uri: str
    policy_uri: str
    software_id: str
    software_version: str


class OAuthClientInformation(TypedDict):
    """A client an install signs in with: its ID, its secret where it has one, and the authorization server it's
    registered with (issuer, as the SDK stamps it), with whatever else its registration said. A client is used only
    with its issuer's authorization server; one without an issuer only if it has no secret. supplied is set by
    set_client: a client the authorization server refuses is forgotten, and another registered, unless it was
    supplied."""

    client_id: str
    client_secret: NotRequired[str]
    client_id_issued_at: NotRequired[int]
    client_secret_expires_at: NotRequired[int]
    token_endpoint_auth_method: NotRequired[str]
    issuer: NotRequired[str]
    supplied: NotRequired[bool]


class OAuthTokens(TypedDict):
    """What a token endpoint gave, stamped with the authorization server that gave them (issuer)."""

    access_token: str
    token_type: str
    id_token: NotRequired[str]
    expires_in: NotRequired[int]
    scope: NotRequired[str]
    refresh_token: NotRequired[str]
    issuer: NotRequired[str]


class SavedTokens(OAuthTokens):
    """An install's tokens as the store keeps them, with when the access token expires (seconds since the epoch).
    client is the one adopt was given with these tokens. It refreshes and revokes them, and nothing else: a new
    sign-in, which may come back to another redirect URL than it's registered with, takes the plan's."""

    expires_at: NotRequired[float]
    client: NotRequired[OAuthClientInformation]


class DiscoveryState(TypedDict):
    """Where discovery found a server's authorization server, and what both said of themselves."""

    authorization_server_url: str
    resource_metadata: NotRequired[dict[str, Any]]
    authorization_server_metadata: NotRequired[dict[str, Any]]


class InstallAuth(TypedDict, total=False):
    """What the provider keeps for one install, by key. client is the client the install signs in with, kept so its
    tokens are refreshed with the client they were issued to. challenge_scope is the scope the server last asked for in
    a WWW-Authenticate challenge. The SDK keeps the PKCE verifier and the sign-in's state in its own flow, which waits
    for your redirect URL in this process."""

    client: OAuthClientInformation
    tokens: SavedTokens
    discovery: DiscoveryState
    challenge_scope: str


InstallKey = Literal["client", "tokens", "discovery", "challenge_scope"]


class OAuthStore(Protocol):
    """Where the provider keeps what a sign-in needs between requests and processes, per install. Values are JSON-ready
    dicts and strings. Tokens and client secrets are credentials: seal them at rest (encrypt them with a key you hold
    outside the store), as you would any other. MemoryOAuthStore is one for tests and samples."""

    async def get(self, install: str, key: InstallKey) -> Any:
        """What's kept for an install under key (InstallAuth says what each holds), or None."""
        ...

    async def set(self, install: str, key: InstallKey, value: Any) -> None:
        """Keeps value for an install under key; None deletes it."""
        ...

    def lock(self, install: str) -> AbstractAsyncContextManager[None]:
        """Holds the install's lock, which another lock for the same install, in this process or another, waits for.
        What changes an install's tokens or client runs under it: a refresh, so that a provider that rotates refresh
        tokens isn't sent the same one twice, saving a sign-in, and revoking one. The provider never takes it twice,
        nor holds it while a user signs in, but a request to the authorization server may run under it. An anyio.Lock
        does in one process; across processes, a row lock (SELECT ... FOR UPDATE) or a lease, with get and set inside
        it reading and writing under it. Where everything the provider does for an install already runs under such a
        lock, a context manager that does nothing."""
        ...


class MemoryOAuthStore:
    """Keeps everything in this process's memory and locks only within it. Not for production: it forgets every sign-in
    when the process exits, and holds tokens unsealed."""

    def __init__(self) -> None:
        self._installs: dict[str, dict[str, Any]] = {}
        self._locks: dict[str, anyio.Lock] = {}

    async def get(self, install: str, key: InstallKey) -> Any:
        return self._installs.get(install, {}).get(key)

    async def set(self, install: str, key: InstallKey, value: Any) -> None:
        kept = self._installs.setdefault(install, {})
        if value is None:
            kept.pop(key, None)
        else:
            kept[key] = value

    @asynccontextmanager
    async def lock(self, install: str) -> AsyncIterator[None]:
        held = self._locks.setdefault(install, anyio.Lock())
        try:
            async with held:
                yield
        finally:
            if not held.locked() and not held.statistics().tasks_waiting and self._locks.get(install) is held:
                del self._locks[install]


def memory_store() -> MemoryOAuthStore:
    """A MemoryOAuthStore: for tests and samples, not production."""
    return MemoryOAuthStore()


HostClients = Callable[[HostClient], "tuple[str, AgentClient] | None"]
"""Finds your own client for a plan's hostClient sign-in: its client ID and the client, or None when you hold none."""


class SignInError(Exception):
    """A sign-in the provider can't make as the plan asks, found before anything was sent."""


@dataclass
class _Waiting:
    state: str
    done: anyio.Event
    result: AuthorizationCodeResult | None = None


def oauth_provider(
    server_url: str,
    store: OAuthStore,
    install: str,
    *,
    redirect_url: str,
    redirect_to_authorization: Callable[[str], Awaitable[None] | None],
    sign_in: SignIn | Mapping[str, Any] | None = None,
    client_metadata: ClientMetadata | None = None,
    client_metadata_url: str | None = None,
    on_state: Callable[[str], Awaitable[None] | None] | None = None,
    agent_clients: AgentClients | None = None,
    host_clients: HostClients | None = None,
    refresh_before: float = REFRESH_EARLY,
) -> OAuthProvider:
    """An OAuthProvider that signs an install in to the server at server_url as its plan's signIn says. Give it to the
    MCP SDK's HTTP client as its auth; when the server asks for a sign-in, the provider calls redirect_to_authorization
    with where to send the user and waits for finish, which your redirect URL calls with what came back.

    install is the key the store keeps this install's sign-in under: one per user and server. sign_in is the server's
    signIn from Prong's plan, which says how to register. Leave it out for a server connected by URL alone: the
    provider then offers your client metadata document where the authorization server takes one, and registers by DCR
    where it doesn't. For customerRegistered, give the install the customer's client with set_client before it signs
    in.

    redirect_url is where the authorization server sends the user back to, with the code and state. Give each plugin its
    own, its path ending in the plugin's name, and refuse there a state that's another plugin's: an authorization server
    sends a code only to a redirect URL the client registered, so one plugin's sign-in can't then be finished through
    another's.

    client_metadata_url is your client metadata document's https URL, your client ID wherever you sign in by CIMD. A
    command-line agent with no https URL to serve one from has none: it registers by DCR instead, so give it a plan's
    signIn with use "dcr" in place of "cimd".
    client_metadata is what your client says of itself to DCR: redirect_uris defaults to [redirect_url], and it's a
    public client using the authorization code and refresh token grants unless you say otherwise. The plan's scopes
    replace scope. on_state sees each sign-in's state before the user is sent with it, for your redirect URL to find
    the provider by. agent_clients finds a client your agent registered itself, for a plan's agentRegistered sign-in;
    host_clients finds your own client for a plan's hostClient sign-in.

    refresh_before is how long before the access token expires a request refreshes it, in seconds. A host that hands
    the tokens to something else to call the server with, and refreshes them on a schedule with refresh, gives at
    least its interval, so they don't expire between its refreshes.
    """
    return OAuthProvider(
        server_url, store, install, redirect_url=redirect_url, redirect_to_authorization=redirect_to_authorization,
        sign_in=sign_in, client_metadata=client_metadata, client_metadata_url=client_metadata_url, on_state=on_state,
        agent_clients=agent_clients, host_clients=host_clients, refresh_before=refresh_before,
    )


async def revoke_tokens(
    store: OAuthStore,
    install: str,
    *,
    sign_in: SignIn | Mapping[str, Any] | None = None,
    agent_clients: AgentClients | None = None,
    host_clients: HostClients | None = None,
    http_client: httpx2.AsyncClient | None = None,
) -> Literal["removed", "forgotten"]:
    """Revokes an install's grant at the authorization server that issued its tokens (RFC 7009), for an uninstall, and
    says which outcome to report for it: removed when the authorization server revoked it or there was none, forgotten
    when it offers no revocation endpoint, or not an https one, or didn't say it had. The client's secret is sent only
    to the authorization server it's registered with. sign_in, agent_clients and host_clients find the client as for
    oauth_provider. It leaves the store as it was: drop the install's sign-in after it. It takes the store's lock for
    the install, so that it isn't revoking a token a refresh is replacing: don't call it holding that.

        outcome = await revoke_tokens(store, f"{user_id}:{server}", sign_in=plan["servers"][server]["signIn"])
    """
    async with store.lock(install):
        return await _revoke(store, install, sign_in or {}, agent_clients, host_clients, http_client)


async def _revoke(store: OAuthStore, install: str, sign_in: Mapping[str, Any], agent_clients: AgentClients | None,
                  host_clients: HostClients | None,
                  http_client: httpx2.AsyncClient | None) -> Literal["removed", "forgotten"]:
    tokens = await store.get(install, "tokens")
    if not tokens:
        return "removed"
    discovery = await store.get(install, "discovery") or {}
    at = discovery.get("authorization_server_url")
    metadata = discovery.get("authorization_server_metadata") or {}
    endpoint = metadata.get("revocation_endpoint")
    if not at or not endpoint or not _secure(endpoint) or (tokens.get("issuer") and not _same(tokens["issuer"], at)):
        return "forgotten"
    client_id: str | None = None
    client: AgentClient | None = None
    match sign_in.get("use"):
        case "agentRegistered":
            client_id = sign_in.get("clientId")
            client = agent_clients(client_id) if client_id and agent_clients else None
        case "hostClient":
            host = sign_in.get("hostClient")
            found = host_clients(host) if host and host_clients else None
            if found is not None:
                client_id, client = found
        case _:
            saved = tokens.get("client") or await store.get(install, "client")
            if saved:
                client_id = saved["client_id"]
                method = saved.get("token_endpoint_auth_method")
                client = AgentClient(saved.get("issuer") or "", saved.get("client_secret"),
                                     method if method in ("client_secret_basic", "client_secret_post") else None)
    if not client_id:
        return "forgotten"
    if client is not None and not _same(client.issuer, at):
        client = AgentClient(client.issuer)
    headers, params = revocation_credentials(metadata, client_id, client)
    # Revoking the refresh token ends the whole grant, its access tokens too.
    refresh = tokens.get("refresh_token")
    form = {**params, "token": refresh or tokens["access_token"],
            "token_type_hint": "refresh_token" if refresh else "access_token"}
    http = http_client or httpx2.AsyncClient(timeout=10)
    try:
        # A redirect would take the token, and maybe the secret, somewhere the metadata didn't name.
        response = await http.post(endpoint, headers=headers, data=form, follow_redirects=False)
        return "removed" if response.is_success else "forgotten"
    except httpx2.HTTPError:
        return "forgotten"
    finally:
        if http_client is None:
            await http.aclose()


class OAuthProvider(httpx2.Auth):
    """The MCP Python SDK's OAuthClientProvider for one install, held to the plan's signIn, with its state in your
    OAuthStore. Made by oauth_provider, which says what each argument is.

    Before each request it refreshes the install's access token when it expires within refresh_before, under the
    store's lock, and reads the tokens again inside it, so that concurrent requests refresh once. A refresh the
    authorization server refuses for good deletes the tokens, so the request signs in again. One that fails for another
    reason (the network, or the authorization server's own trouble) leaves them, and the request raises that reason
    once the access token has expired: the user needn't sign in again, so try later. A challenge that names no scope is
    given the plan's, so the SDK asks for those rather than everything the server lists, and the scope a challenge asks
    for is kept for sign_in_scope.
    """

    requires_response_body = True

    def __init__(
        self,
        server_url: str,
        store: OAuthStore,
        install: str,
        *,
        redirect_url: str,
        redirect_to_authorization: Callable[[str], Awaitable[None] | None],
        sign_in: SignIn | Mapping[str, Any] | None = None,
        client_metadata: ClientMetadata | None = None,
        client_metadata_url: str | None = None,
        on_state: Callable[[str], Awaitable[None] | None] | None = None,
        agent_clients: AgentClients | None = None,
        host_clients: HostClients | None = None,
        refresh_before: float = REFRESH_EARLY,
    ) -> None:
        self._store = store
        self._install = install
        self._early = refresh_before if refresh_before > 0 else REFRESH_EARLY
        self._sign_in: Mapping[str, Any] = sign_in or {}
        self._use: str | None = self._sign_in.get("use") if sign_in else None
        scopes = self._sign_in.get("scopes")
        self._scope = " ".join(scopes) if scopes else None
        self._client_metadata_url = client_metadata_url
        self._redirect_to_authorization = redirect_to_authorization
        self._on_state = on_state
        self._waiting: _Waiting | None = None
        metadata: dict[str, Any] = {
            "redirect_uris": [redirect_url],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            **(client_metadata or {}),
        }
        if self._scope:
            metadata["scope"] = self._scope
        sdk_metadata = OAuthClientMetadata.model_validate(metadata)

        self._agent: tuple[str, AgentClient] | None = None
        if self._use == "agentRegistered":
            client_id = str(self._sign_in.get("clientId") or "")
            held = agent_clients(client_id) if client_id and agent_clients else None
            if held is not None:
                self._agent = (client_id, held)
        elif self._use == "hostClient":
            host = self._sign_in.get("hostClient")
            self._agent = host_clients(host) if host and host_clients else None

        storage = _Storage(self)
        self._inner: httpx2.Auth
        if self._agent is not None:
            client_id, client = self._agent
            self._inner = agent_client_auth(server_url, sdk_metadata, storage,
                                            {"use": "agentRegistered", "clientId": client_id},
                                            lambda cid: client if cid == client_id else None,
                                            redirect_handler=self._redirect, callback_handler=self._callback)
            self._sdk: OAuthClientProvider = self._inner.provider  # type: ignore[attr-defined]
        else:
            # Offered only where the plan picked CIMD, or to a server connected by URL; the SDK would offer it ahead
            # of DCR.
            document = client_metadata_url if not sign_in or self._use == "cimd" else None
            self._sdk = OAuthClientProvider(server_url, sdk_metadata, storage, redirect_handler=self._redirect,
                                            callback_handler=self._callback, client_metadata_url=document)
            self._inner = self._sdk

    async def finish(self, state: str, code: str | None, iss: str | None = None) -> bool:
        """Finishes the sign-in waiting for the user to come back to your redirect URL with state, with the code (None
        when the authorization server sent an error instead, which fails the sign-in) and the iss parameter where it
        sent one. False when this provider has no sign-in waiting with that state. Call it on the event loop the
        sign-in runs on."""
        waiting = self._waiting
        if waiting is None or waiting.done.is_set() or not secrets.compare_digest(waiting.state.encode(), state.encode()):
            return False
        waiting.result = AuthorizationCodeResult(code=code or "", state=state, iss=iss or None)
        waiting.done.set()
        return True

    async def set_client(self, client: OAuthClientInformation) -> None:
        """Gives the install the client it signs in with, such as a customer's own for a customerRegistered sign-in. A
        client with a secret needs its issuer, the authorization server it's registered with: it signs in only there."""
        if client.get("client_secret") and not client.get("issuer"):
            raise SignInError("A client with a secret needs the issuer it's registered with")
        async with self._store.lock(self._install):
            await self._set("client", {**client, "supplied": True})
        if self._agent is None:
            self._sdk.context.client_info = OAuthClientInformationFull.model_validate(client)

    async def adopt(
        self,
        *,
        token_endpoint: str,
        client: OAuthClientInformation,
        tokens: SavedTokens,
        http_client: httpx2.AsyncClient | None = None,
    ) -> bool:
        """Gives the install a sign-in your own code made before it used Prong, so that the user needn't sign in again.
        True when the install took it: one that has tokens keeps those, so a migration that runs twice doesn't put back
        a refresh token since rotated. Stop refreshing the tokens yourself first, since many providers end the grant
        when a rotated refresh token is used again.

        token_endpoint is where you refresh these tokens today: they're taken only if the server's authorization server
        still has its token endpoint there. client is the client they were issued to; its issuer isn't needed. tokens'
        expires_at is when the access token expires, in seconds since the epoch: without it, they're refreshed at
        their first use. Leave expires_in out: it counts from when the token was given. http_client makes the
        discovery's requests: one of its own, with a 10-second timeout, unless given.

        Raises SignInError where the tokens can't be used through Prong's plan: the server's authorization server has
        another token endpoint, or the plan signs in with a client your agent holds and the tokens are another's. Then
        leave the install as it is until its user signs in again.
        """
        held = self._use in ("agentRegistered", "hostClient")
        if held and (self._agent is None or self._agent[0] != client["client_id"]):
            raise SignInError("The plan signs in with another client than the one these tokens were issued to")
        http = http_client or httpx2.AsyncClient(timeout=10)
        try:
            discovery = await _discover(http, self._sdk.context.server_url)
        finally:
            if http_client is None:
                await http.aclose()
        issuer = discovery["authorization_server_url"]
        at = (discovery.get("authorization_server_metadata") or {}).get("token_endpoint") or urljoin(issuer, "/token")
        if str(at) != token_endpoint:
            raise SignInError(f"The server's token endpoint is {at}, not {token_endpoint}, which gave these tokens")
        async with self._store.lock(self._install):
            if await self._get("tokens"):
                return False
            await self._set("discovery", discovery)
            kept: dict[str, Any] = {"expires_at": time.time(), **tokens, "issuer": issuer}
            theirs = {**client, "issuer": issuer}
            if self._use == "customerRegistered":
                await self._set("client", theirs)
            elif not held:
                kept["client"] = theirs
            await self._set("tokens", kept)
        return True

    async def sign_in_scope(self) -> str | None:
        """The scope to ask for in a sign-in you start yourself: what the server last asked for, else the plan's."""
        return await self._store.get(self._install, "challenge_scope") or self._scope

    async def tokens(self) -> OAuthTokens | None:
        """The install's tokens as last saved, to revoke at an uninstall, say. Requests through the provider refresh
        them; this doesn't."""
        return _unsaved(await self._get("tokens"))

    async def signed_in(self) -> bool:
        """Whether the install has tokens. Some servers list their tools to anyone and answer 401 only when one is
        called, so for a plan whose signIn is oauth, a connection that worked doesn't say its user signed in: check
        this before you count the plugin as installed."""
        return bool(await self._get("tokens"))

    async def refresh(self, http_client: httpx2.AsyncClient | None = None) -> OAuthTokens | None:
        """Refreshes the install's tokens now, whenever they expire, under the store's lock, and gives the new ones, or
        None when it has none. If another refresh finished while it waited for the lock, it gives that one's tokens
        rather than refresh again. A refresh the authorization server refuses for good deletes the tokens and raises a
        TokenError whose reconnect is set; one it can't make raises SignInError, and any other failure leaves them.
        http_client sends the refresh: one of its own, with a 10-second timeout, unless given."""
        before = await self._get("tokens")
        if not before:
            return None
        # Raised inside the lock, it would have a store whose lock is a transaction roll back what _refreshed forgot.
        refused: TokenError | None = None
        async with self._store.lock(self._install):
            saved = await self._get("tokens")
            if saved and saved.get("access_token") == before.get("access_token"):
                request = await self._refresh_request(saved)
                if request is None:
                    raise SignInError("The install has no refresh token, or no client and authorization server to "
                                      "refresh it with")
                http = http_client or httpx2.AsyncClient(timeout=10)
                try:
                    response = await http.send(request, follow_redirects=False)
                finally:
                    if http_client is None:
                        await http.aclose()
                try:
                    saved = await self._refreshed(saved, response)
                except TokenError as e:
                    refused = e
        if refused is not None:
            raise refused
        return _unsaved(saved)

    async def invalidate(self, what: Literal["all", "client", "tokens", "discovery"]) -> None:
        """Forgets what the install keeps: its tokens, its client, its discovery, or all of them, so the next request
        that needs them signs in again."""
        every = what == "all"
        context = self._sdk.context
        async with self._store.lock(self._install):
            if every or what == "tokens":
                await self._set("tokens", None)
                context.clear_tokens()
            if every or what == "client":
                await self._set("client", None)
                if self._agent is None:
                    context.client_info = None
            if every or what == "discovery":
                await self._set("discovery", None)

    async def async_auth_flow(self, request: httpx2.Request) -> AsyncGenerator[httpx2.Request, httpx2.Response]:
        saved = await self._get("tokens")
        if saved and _due(saved, self._early):
            failed: TokenError | None = None
            async with self._store.lock(self._install):
                saved = await self._get("tokens")
                if saved and _due(saved, self._early):
                    refresh = await self._refresh_request(saved)
                    if refresh is not None:
                        refreshed = yield refresh
                        try:
                            saved = await self._refreshed(saved, refreshed)
                        except TokenError as e:
                            if (e.status >= 500 or e.status == 429) and _due(saved, 0):
                                failed = e
                            saved = await self._get("tokens")
            if failed is not None:
                raise failed
        context = self._sdk.context
        context.current_tokens = _sdk_tokens(saved)
        # The SDK refreshes an expired token itself, outside the store's lock: handed over without an expiry, it never
        # does.
        context.token_expiry_time = None

        flow = self._inner.async_auth_flow(request)
        try:
            outgoing = await flow.__anext__()
            while True:
                asking = outgoing is not request and outgoing.method == "POST"
                if asking:
                    self._check_secure(str(outgoing.url))
                    # The only request the SDK posts before it has a client is the registration.
                    if context.client_info is None:
                        self._check_may_register()
                response = yield outgoing
                if outgoing is request:
                    await self._challenged(response)
                elif asking:
                    response = await self._checked(outgoing, response)
                outgoing = await flow.asend(response)
        except StopAsyncIteration:
            return
        finally:
            await flow.aclose()

    async def _get(self, key: InstallKey) -> Any:
        return await self._store.get(self._install, key)

    async def _set(self, key: InstallKey, value: Any) -> None:
        await self._store.set(self._install, key, value)

    def _authorization_server(self) -> str:
        """Where discovery found the server's authorization server."""
        context = self._sdk.context
        origin = urlparse(context.server_url)
        return context.auth_server_url or f"{origin.scheme}://{origin.netloc}"

    def _check_secure(self, endpoint: str) -> None:
        for at in (self._authorization_server(), endpoint):
            if not _secure(at):
                raise SignInError(f"The authorization server's endpoint {at} isn't https")

    async def _redirect(self, url: str) -> None:
        self._check_secure(url)
        state = parse_qs(urlparse(url).query).get("state", [""])[0]
        self._waiting = _Waiting(state, anyio.Event())
        if self._on_state is not None:
            await _maybe(self._on_state(state))
        await _maybe(self._redirect_to_authorization(url))

    async def _callback(self) -> AuthorizationCodeResult:
        waiting = self._waiting
        if waiting is None:
            raise SignInError("No sign-in is under way for this install")
        try:
            await waiting.done.wait()
        finally:
            if self._waiting is waiting:
                self._waiting = None
        if waiting.result is None:
            raise SignInError("The sign-in ended without an answer")
        result = waiting.result
        # Without metadata, the SDK refuses any iss, the authorization server's own too.
        if self._sdk.context.oauth_metadata is None and result.iss and _same(result.iss, self._authorization_server()):
            result = result.model_copy(update={"iss": None})
        return result

    async def _client_information(self) -> OAuthClientInformationFull | None:
        async with self._store.lock(self._install):
            return await self._choose_client()

    async def _choose_client(self) -> OAuthClientInformationFull | None:
        # A client stamped with its issuer is held to it by the SDK, which drops it when the server names another
        # authorization server; one with a secret and no issuer it would send anywhere.
        saved = await self._get("client")
        if saved and (saved.get("issuer") or not saved.get("client_secret")):
            return OAuthClientInformationFull.model_validate(saved)
        match self._use:
            case "cimd" if not self._client_metadata_url:
                raise SignInError("The plan signs in with a client metadata document, and client_metadata_url is empty")
            case "preregistered":
                client_id = self._sign_in.get("clientId")
                if not client_id:
                    raise SignInError("The plan names no pre-registered client")
                await self._set("client", {"client_id": client_id})
                return OAuthClientInformationFull(client_id=client_id)
            case "agentRegistered" | "hostClient":
                raise SignInError("This agent holds no client for this server's provider")
            case "customerRegistered":
                if saved:
                    raise SignInError("The customer's client has a secret but no issuer: give it the issuer it's "
                                      "registered with")
                raise SignInError("Give the install the customer's client with set_client before it signs in")
        return None

    async def _save_client(self, info: OAuthClientInformationFull) -> None:
        async with self._store.lock(self._install):
            await self._set("client", info.model_dump(mode="json", exclude_none=True))

    async def _save_tokens(self, tokens: OAuthToken) -> None:
        context = self._sdk.context
        saved: dict[str, Any] = tokens.model_dump(mode="json", exclude_none=True)
        discovery: dict[str, Any] | None = None
        if context.oauth_metadata is not None:
            discovery = {
                "authorization_server_url": context.auth_server_url or str(context.oauth_metadata.issuer),
                "authorization_server_metadata": context.oauth_metadata.model_dump(mode="json", exclude_none=True),
            }
            if context.protected_resource_metadata is not None:
                discovery["resource_metadata"] = context.protected_resource_metadata.model_dump(mode="json",
                                                                                                exclude_none=True)
            saved["issuer"] = discovery["authorization_server_url"]
        async with self._store.lock(self._install):
            if discovery is not None:
                await self._set("discovery", discovery)
            await self._set("tokens", _saving(saved))

    def _check_may_register(self) -> None:
        if self._use == "cimd":
            raise SignInError("The authorization server doesn't take a client metadata document")
        if self._use == "customerRegistered":
            # The SDK dropped the customer's client, registered with another authorization server.
            raise SignInError("The server's authorization server isn't the one the customer's client is "
                              "registered with")

    async def _checked(self, outgoing: httpx2.Request, response: httpx2.Response) -> httpx2.Response:
        """The authorization server's answer to a registration or a code, for the SDK to read, or its refusal, raised.
        The SDK's own errors, which it logs too, quote the answer, and that can hold a client's secret or a token."""
        context, status = self._sdk.context, response.status_code
        if response.has_redirect_location:
            bare = httpx2.Response(status, headers={"Location": response.headers["Location"]}, request=outgoing)
            bare.next_request = response.next_request
            return bare
        if context.client_info is None:
            try:
                check_registration_usable(await handle_registration_response(response))
                return response
            except OAuthRegistrationError:
                pass
            code = None if response.is_success else _error_code(_json(response).get("error"))
            why = code or "the authorization server's answer isn't a usable registration"
            raise OAuthRegistrationError(f"Registering a client failed: {why} (HTTP {status})")
        code = "invalid_answer"
        try:
            _answer(status, response.text)
            OAuthToken.model_validate_json(response.content)
            return response
        except TokenError as e:
            code = e.error
        except ValueError:
            pass
        if code in _CLIENT_REFUSED:
            async with self._store.lock(self._install):
                await self._forget_client(context.client_info.client_id)
        raise OAuthTokenError(f"Trading the code for tokens failed: {code} (HTTP {status})")

    def _supplied(self, client: Mapping[str, Any] | None) -> bool:
        """Whether only the customer or your agent can replace the client."""
        return (self._agent is not None or self._use == "customerRegistered"
                or bool(client and client.get("supplied")))

    async def _forget_client(self, client_id: str) -> None:
        """Drops a client the authorization server refused, so that the next sign-in registers another. The caller holds
        the install's lock."""
        client = await self._get("client")
        # An adopted sign-in's client isn't the one the install signs in with.
        if client and client["client_id"] == client_id and not self._supplied(client):
            await self._set("client", None)
            self._sdk.context.client_info = None

    async def _challenged(self, response: httpx2.Response) -> None:
        if response.status_code not in (401, 403):
            return
        challenge = response.headers.get("www-authenticate")
        if not challenge or not re.match(r"Bearer\b", challenge, re.IGNORECASE):
            return
        if self._scope and not re.search(r"\bscope\s*=", challenge, re.IGNORECASE):
            scope = self._scope.replace('"', "").replace("\\", "")
            challenge = f'{challenge}, scope="{scope}"'
            response.headers["WWW-Authenticate"] = challenge
        asked = re.search(r'\bscope\s*=\s*(?:"([^"]*)"|([^\s,]+))', challenge, re.IGNORECASE)
        if asked and (asked.group(1) or asked.group(2)):
            await self._set("challenge_scope", asked.group(1) or asked.group(2))

    async def _refresh_request(self, current: Mapping[str, Any]) -> httpx2.Request | None:
        discovery = await self._get("discovery") or {}
        issuer = discovery.get("authorization_server_url")
        refresh_token = current.get("refresh_token")
        if not issuer or not refresh_token or (current.get("issuer") and not _same(current["issuer"], issuer)):
            return None
        metadata = discovery.get("authorization_server_metadata") or {}
        form = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        resource = (discovery.get("resource_metadata") or {}).get("resource")
        if resource:
            form["resource"] = resource
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        if self._agent is not None:
            client_id, agent = self._agent
            secret, registered = agent.secret, agent.token_auth
            # The secret goes only to the token endpoint of the client's issuer.
            if secret and not (_same(issuer, agent.issuer) and _same(str(metadata.get("issuer", "")), agent.issuer)):
                return None
        else:
            client = current.get("client") or await self._get("client")
            # The client may be another authorization server's, saved by a sign-in there that didn't finish.
            if not client or not _bound(client, issuer):
                return None
            client_id, secret = client["client_id"], client.get("client_secret")
            method = client.get("token_endpoint_auth_method")
            registered = method if method in ("client_secret_basic", "client_secret_post") else None
        if not secret:
            form["client_id"] = client_id
        elif _client_auth(metadata, "token", registered) == "client_secret_basic":
            headers["Authorization"] = basic_auth(client_id, secret)
        else:
            form.update(client_id=client_id, client_secret=secret)
        endpoint = metadata.get("token_endpoint") or urljoin(issuer, "/token")
        if not _secure(endpoint):
            return None
        return httpx2.Request("POST", endpoint, headers=headers, content=urlencode(form).encode())

    async def _refreshed(self, current: Mapping[str, Any], response: httpx2.Response) -> dict[str, Any]:
        """The refreshed tokens, saved; or the refusal, raised, having deleted the tokens if it was for good. The caller
        holds the install's lock."""
        try:
            t = _answer(response.status_code, response.text)
        except TokenError as e:
            client = current.get("client") or await self._get("client")
            if e.error in _CLIENT_REFUSED and client and not self._supplied(client):
                await self._forget_client(client["client_id"])
                e.reconnect = True
            if e.reconnect:
                await self._set("tokens", None)
            raise
        fresh: dict[str, Any] = {
            "access_token": str(t["access_token"]),
            "token_type": t["token_type"] if isinstance(t.get("token_type"), str) else "Bearer",
            # A provider that doesn't rotate refresh tokens sends none back, and the one it has stays good.
            "refresh_token": t["refresh_token"] if isinstance(t.get("refresh_token"), str) and t["refresh_token"]
            else current["refresh_token"],
        }
        expires_in = _seconds(t.get("expires_in"))
        if expires_in:
            fresh["expires_in"] = expires_in
        # An answer without scope means the scope didn't change (RFC 6749 §5.1).
        if isinstance(t.get("scope"), str):
            fresh["scope"] = t["scope"]
        elif current.get("scope") is not None:
            fresh["scope"] = current["scope"]
        if isinstance(t.get("id_token"), str):
            fresh["id_token"] = t["id_token"]
        discovery = await self._get("discovery") or {}
        issuer = current.get("issuer") or discovery.get("authorization_server_url")
        if issuer:
            fresh["issuer"] = issuer
        if "client" in current:
            fresh["client"] = current["client"]
        saved = _saving(fresh)
        await self._set("tokens", saved)
        return saved


class _Storage:
    """The SDK's TokenStorage, over the install's keys in the store."""

    def __init__(self, provider: OAuthProvider) -> None:
        self._provider = provider

    async def get_tokens(self) -> OAuthToken | None:
        return _sdk_tokens(await self._provider._get("tokens"))

    async def set_tokens(self, tokens: OAuthToken) -> None:
        await self._provider._save_tokens(tokens)

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return await self._provider._client_information()

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        await self._provider._save_client(client_info)


_CLIENT_REFUSED = {"invalid_client", "unauthorized_client"}


async def _discover(http: httpx2.AsyncClient, server_url: str) -> DiscoveryState:
    """Finds a server's authorization server and what both say of themselves, as the SDK does at a sign-in."""
    resource = None
    for url in build_protected_resource_metadata_discovery_urls(None, server_url):
        response = await http.send(create_oauth_metadata_request(url))
        if response.is_server_error:
            response.raise_for_status()
        resource = await handle_protected_resource_response(response)
        if resource is not None:
            break
    named = str(resource.authorization_servers[0]) if resource and resource.authorization_servers else None
    origin = urlparse(server_url)
    at = named or f"{origin.scheme}://{origin.netloc}"
    metadata = None
    for url in build_oauth_authorization_server_metadata_discovery_urls(named, server_url):
        response = await http.send(create_oauth_metadata_request(url))
        if response.is_server_error:
            response.raise_for_status()
        _, metadata = await handle_auth_metadata_response(response)
        if metadata is not None:
            validate_metadata_issuer(metadata, at)
            break
    out: DiscoveryState = {"authorization_server_url": at}
    if metadata is not None:
        out["authorization_server_metadata"] = metadata.model_dump(mode="json", exclude_none=True)
    if resource is not None:
        out["resource_metadata"] = resource.model_dump(mode="json", exclude_none=True)
    return out


def _json(response: httpx2.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _due(tokens: Mapping[str, Any], early: float) -> bool:
    expires_at = tokens.get("expires_at")
    return bool(tokens.get("refresh_token")) and expires_at is not None and expires_at - early <= time.time()


def _unsaved(saved: Mapping[str, Any] | None) -> OAuthTokens | None:
    if not saved:
        return None
    return {k: v for k, v in saved.items() if k not in ("expires_at", "client")}  # type: ignore[return-value]


def _saving(tokens: dict[str, Any]) -> dict[str, Any]:
    expires_in = _seconds(tokens.get("expires_in"))
    return {**tokens, "expires_at": time.time() + expires_in} if expires_in else tokens


def _seconds(value: Any) -> int:
    try:
        n = int(float(value))
    except (TypeError, ValueError):
        return 0
    return max(n, 0)


def _sdk_tokens(saved: Mapping[str, Any] | None) -> OAuthToken | None:
    if not saved or not saved.get("access_token"):
        return None
    return OAuthToken(access_token=saved["access_token"], expires_in=_seconds(saved.get("expires_in")) or None,
                      scope=saved.get("scope"), refresh_token=saved.get("refresh_token"))


def _bound(client: Mapping[str, Any], issuer: str) -> bool:
    """Whether client may be sent to the authorization server at issuer: it's registered there, or it has no issuer and
    no secret to give away."""
    stamped = client.get("issuer")
    return _same(stamped, issuer) if stamped else not client.get("client_secret")


async def _maybe(result: Awaitable[None] | None) -> None:
    if inspect.isawaitable(result):
        await result
