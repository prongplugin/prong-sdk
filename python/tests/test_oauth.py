"""The OAuth provider driving the MCP Python SDK's own flow against an authorization server answered in-process."""

import asyncio
import base64
import hashlib
import json
import logging
import time
import traceback
import unittest
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, unquote_plus, urlparse

try:
    import httpx2
    from mcp.client.auth import OAuthFlowError
    from mcp.shared.auth import OAuthToken

    from prong.oauth import MemoryOAuthStore, SignInError, memory_store, oauth_provider, revoke_tokens
    from prong.tokens import TokenError
except ImportError:
    httpx2 = None
    MemoryOAuthStore = object

SERVER = "https://mcp.example/mcp"
DOCUMENT = "https://agent.example/oauth/client.json"


class AuthorizationServer:
    """An MCP server's authorization server, with DCR, PKCE and rotating refresh tokens. A confidential one gives the
    clients it registers a secret."""

    def __init__(self, cimd=False, host="as.example", confidential=False):
        self.cimd = cimd
        self.issuer = f"https://{host}"
        # Tokens name the authorization server that gave them, but for the one the other tests use.
        self.tag = "" if host == "as.example" else f"{host}/"
        self.confidential = confidential
        self.registrations = 0
        self.refreshes = 0
        self.challenge = ""
        self.refresh_token = ""
        self.refreshing = None
        self.secrets = []
        self.revoked = []
        # What a path answers instead, and what the metadata says besides.
        self.answers = {}
        self.metadata = {}

    async def handle(self, request):
        url = request.url
        if url.path in self.answers:
            return httpx2.Response(self.answers[url.path][0], json=self.answers[url.path][1])
        if str(url) == SERVER:
            if request.headers.get("authorization", "").startswith("Bearer access-"):
                return httpx2.Response(200, json={"ok": True})
            prm = "https://mcp.example/.well-known/oauth-protected-resource/mcp"
            return httpx2.Response(401, headers={"WWW-Authenticate": f'Bearer resource_metadata="{prm}"'})
        if url.path.startswith("/.well-known/oauth-protected-resource"):
            return httpx2.Response(200, json={"resource": SERVER, "authorization_servers": [self.issuer],
                                              "scopes_supported": ["read", "write"]})
        if url.path == "/.well-known/oauth-authorization-server":
            return httpx2.Response(200, json={
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token",
                "registration_endpoint": f"{self.issuer}/register",
                "revocation_endpoint": f"{self.issuer}/revoke",
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_post" if self.confidential else "none"],
                **({"client_id_metadata_document_supported": True} if self.cimd else {}),
                **self.metadata,
            })
        if url.path == "/register":
            self.registrations += 1
            client = {**json.loads(request.content), "client_id": f"registered-{self.registrations}"}
            if self.confidential:
                client.update(client_secret=f"secret-{url.host}-{self.registrations}",
                              token_endpoint_auth_method="client_secret_post")
            return httpx2.Response(201, json=client)
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        if "client_secret" in form:
            self.secrets.append(form["client_secret"])
        basic = request.headers.get("authorization", "")
        if basic.startswith("Basic "):
            self.secrets.append(unquote_plus(base64.b64decode(basic[6:]).decode().partition(":")[2]))
        if url.path == "/revoke":
            self.revoked.append(form["token"])
            return httpx2.Response(200)
        if url.path == "/token":
            if form["grant_type"] == "refresh_token":
                if form["refresh_token"] != self.refresh_token:
                    return httpx2.Response(400, json={"error": "invalid_grant"})
                self.refreshes += 1
                if self.refreshing is not None:
                    await self.refreshing.wait()
            else:
                digest = hashlib.sha256(form["code_verifier"].encode()).digest()
                if base64.urlsafe_b64encode(digest).decode().rstrip("=") != self.challenge:
                    return httpx2.Response(400, json={"error": "invalid_grant"})
            self.refresh_token = f"{self.tag}refresh-{self.refreshes}"
            body = {"access_token": f"{self.tag}access-{self.refreshes}", "refresh_token": self.refresh_token,
                    "token_type": "Bearer", "expires_in": 3600}
            if form["grant_type"] != "refresh_token":
                body["scope"] = "read"
            return httpx2.Response(200, json=body)
        return httpx2.Response(404)


class Moving:
    """An MCP server whose authorization server moves from a to b, each answering at its own host. Its server takes only
    access tokens the authorization server it names now gave."""

    def __init__(self):
        self.a = AuthorizationServer(host="a.example", confidential=True)
        self.b = AuthorizationServer(host="b.example", confidential=True)
        self.at = self.a
        self.challenge = ""

    async def handle(self, request):
        host = request.url.host
        if str(request.url) == SERVER:
            if request.headers.get("authorization", "").startswith(f"Bearer {self.at.tag}access-"):
                return httpx2.Response(200, json={"ok": True})
            prm = "https://mcp.example/.well-known/oauth-protected-resource/mcp"
            return httpx2.Response(401, headers={"WWW-Authenticate": f'Bearer resource_metadata="{prm}"'})
        server = self.a if host == "a.example" else self.b if host == "b.example" else self.at
        server.challenge = self.challenge
        return await server.handle(request)


class Transactional(MemoryOAuthStore):
    """A store whose lock is a transaction: what raises inside it undoes what it wrote."""

    @asynccontextmanager
    async def lock(self, install):
        async with super().lock(install):
            before = dict(self._installs.get(install, {}))
            try:
                yield
            except BaseException:
                self._installs[install] = before
                raise


def provider(store, auth_server, install, sign_in, **options):
    """A provider whose user signs in at once: redirect_to_authorization stands in for the user's browser and the
    redirect URL both. A user who abandons (p.abandon) comes back without a code, and one with an iss (p.iss) with
    that."""
    sent = []

    async def redirect(url):
        sent.append(url)
        query = parse_qs(urlparse(url).query)
        auth_server.challenge = query["code_challenge"][0]
        assert await p.finish(query["state"][0], None if getattr(p, "abandon", False) else "code",
                              getattr(p, "iss", None))

    p = oauth_provider(SERVER, store, install, sign_in=sign_in, redirect_url="http://127.0.0.1:8765/callback",
                       client_metadata_url=DOCUMENT, client_metadata={"client_name": "Test agent"},
                       redirect_to_authorization=redirect, **options)
    return p, sent


async def get(p, auth_server):
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(auth_server.handle), auth=p) as http:
        return await http.get(SERVER)


@unittest.skipIf(httpx2 is None, "the MCP Python SDK isn't installed")
class OAuthProviderTest(unittest.TestCase):
    def test_each_install_registers_its_own_client_and_asks_for_the_plans_scopes_with_pkce(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            for n, install in enumerate(("first", "second", "first"), 1):
                p, sent = provider(store, auth_server, install, {"use": "dcr", "scopes": ["read"]})
                self.assertFalse(await p.signed_in())
                self.assertEqual((await get(p, auth_server)).status_code, 200)
                self.assertTrue(await p.signed_in())
                query = parse_qs(urlparse(sent[-1]).query)
                # The third sign-in is the first install's again, with the client it registered.
                self.assertEqual(query["client_id"], [f"registered-{1 if n == 3 else n}"])
                self.assertEqual(query["scope"], ["read"])
                self.assertEqual(query["code_challenge_method"], ["S256"])
                await p.invalidate("tokens")
            self.assertEqual(auth_server.registrations, 2)

        asyncio.run(run())

    def test_iss_must_be_the_authorization_servers(self):
        async def run(metadata, iss, taken):
            auth_server, store = AuthorizationServer(), memory_store()
            if metadata is None:
                auth_server.answers["/.well-known/oauth-authorization-server"] = (404, {})
                auth_server.answers["/.well-known/openid-configuration"] = (404, {})
            else:
                auth_server.metadata = metadata
            p, _ = provider(store, auth_server, "install", {"use": "dcr"})
            p.iss = iss
            if taken:
                self.assertEqual((await get(p, auth_server)).status_code, 200)
            else:
                with self.assertRaises(OAuthFlowError):
                    await get(p, auth_server)
            self.assertEqual(await p.signed_in(), taken)

        says = {"authorization_response_iss_parameter_supported": True}
        with self.assertLogs("mcp.client.auth", "ERROR"):
            for metadata, iss, taken in ((says, None, False), ({}, "https://evil.example", False),
                                         (None, "https://evil.example", False), (None, "https://as.example", True)):
                with self.subTest(metadata=metadata, iss=iss):
                    asyncio.run(run(metadata, iss, taken))

    def test_nothing_goes_to_an_endpoint_that_isnt_https(self):
        async def run(endpoint, path):
            auth_server, store = AuthorizationServer(), memory_store()
            auth_server.metadata = {endpoint: f"http://as.example{path}"}
            p, sent = provider(store, auth_server, "install", {"use": "dcr"})
            asked = []

            async def handle(request):
                asked.append(str(request.url))
                return await auth_server.handle(request)

            with self.assertRaisesRegex(SignInError, "isn't https"):
                async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle), auth=p) as http:
                    await http.get(SERVER)
            self.assertFalse([u for u in asked + sent if u.startswith("http:")])

        for endpoint, path in (("authorization_endpoint", "/authorize"), ("token_endpoint", "/token"),
                               ("registration_endpoint", "/register")):
            with self.subTest(endpoint=endpoint):
                asyncio.run(run(endpoint, path))

    def test_errors_and_logs_quote_no_answer(self):
        async def run(path, status, body, says):
            auth_server = AuthorizationServer()
            auth_server.answers[path] = (status, body)
            p, _ = provider(memory_store(), auth_server, "install", {"use": "dcr"})
            with self.assertLogs("mcp", "DEBUG") as logs, self.assertRaises(OAuthFlowError) as failed:
                logging.getLogger("mcp").debug("assertLogs fails on no logs at all")
                await get(p, auth_server)
            self.assertIn(says, str(failed.exception))
            told = "".join(traceback.format_exception(failed.exception)) + "".join(logs.output)
            self.assertNotIn("s3cret", told)

        for path in ("/register", "/token"):
            for status, body, says in ((400, {"error": "invalid_request", "error_description": "s3cret"},
                                        "invalid_request (HTTP 400)"),
                                       (400, {"error": "s3cret s3cret"}, "(HTTP 400)"),
                                       (200, {"client_secret": "s3cret", "access_token": ["s3cret"]}, "(HTTP 200)")):
                with self.subTest(path=path, status=status, body=body):
                    asyncio.run(run(path, status, body, says))

    def test_a_refresh_that_may_work_later_says_so_once_the_token_has_expired(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            p, sent = provider(store, auth_server, "install", {"use": "dcr"})
            await get(p, auth_server)
            tokens = await store.get("install", "tokens")
            auth_server.answers["/token"] = (503, {})
            await store.set("install", "tokens", {**tokens, "expires_at": time.time() + 30})
            self.assertEqual((await get(p, auth_server)).status_code, 200)

            await store.set("install", "tokens", {**tokens, "expires_at": time.time() - 1})
            with self.assertRaises(TokenError) as failed:
                await get(p, auth_server)
            self.assertEqual((failed.exception.status, failed.exception.reconnect), (503, False))
            self.assertTrue(await p.signed_in())
            self.assertEqual(len(sent), 1)

        asyncio.run(run())

    def test_a_refused_client_is_forgotten_unless_it_was_supplied(self):
        async def run(sign_in, supplied, at):
            auth_server, store = AuthorizationServer(), Transactional()
            p, sent = provider(store, auth_server, "install", sign_in)
            if supplied and sign_in["use"] == "customerRegistered":
                # As one saved before clients were marked as supplied.
                await store.set("install", "client", {"client_id": "theirs"})
            elif supplied:
                await p.set_client({"client_id": "theirs"})
            if at == "refresh":
                await get(p, auth_server)
            auth_server.answers["/token"] = (401, {"error": "invalid_client"})
            async with httpx2.AsyncClient(transport=httpx2.MockTransport(auth_server.handle)) as http:
                if at == "refresh":
                    with self.assertRaises(TokenError) as refused:
                        await p.refresh(http)
                    self.assertEqual(refused.exception.reconnect, not supplied)
                    self.assertEqual(await p.signed_in(), supplied)
                else:
                    with self.assertRaises(OAuthFlowError):
                        await get(p, auth_server)
            self.assertEqual(await store.get("install", "client") is not None, supplied)
            del auth_server.answers["/token"]
            await store.set("install", "tokens", None)
            p, sent = provider(store, auth_server, "install", sign_in)
            await get(p, auth_server)
            self.assertEqual(parse_qs(urlparse(sent[-1]).query)["client_id"],
                             ["theirs" if supplied else "registered-2"])

        for sign_in, supplied in (({"use": "dcr"}, False), ({"use": "dcr"}, True), ({"use": "customerRegistered"}, True)):
            for at in ("refresh", "exchange"):
                with self.subTest(use=sign_in["use"], supplied=supplied, at=at):
                    asyncio.run(run(sign_in, supplied, at))

    def test_a_sign_in_and_a_revocation_wait_for_a_refresh(self):
        async def run(act):
            auth_server, store = AuthorizationServer(), memory_store()
            p, _ = provider(store, auth_server, "install", {"use": "dcr"})
            await get(p, auth_server)
            async with httpx2.AsyncClient(transport=httpx2.MockTransport(auth_server.handle)) as http:
                auth_server.refreshing = asyncio.Event()
                refresh = asyncio.create_task(p.refresh(http))
                await asyncio.sleep(0.05)
                acting = asyncio.create_task(act(p, store, http))
                await asyncio.sleep(0.05)
                self.assertFalse(acting.done())
                self.assertEqual(auth_server.revoked, [])
                auth_server.refreshing.set()
                await refresh
                await acting
            return auth_server, await store.get("install", "tokens")

        async def saves(p, store, http):
            await p._save_tokens(OAuthToken(access_token="signed-in"))

        async def revokes(p, store, http):
            await revoke_tokens(store, "install", http_client=http)

        self.assertEqual(asyncio.run(run(saves))[1]["access_token"], "signed-in")
        self.assertEqual(asyncio.run(run(revokes))[0].revoked, ["refresh-1"])

    def test_cimd_offers_the_document_where_taken_and_fails_where_not(self):
        async def run():
            taking = AuthorizationServer(cimd=True)
            p, sent = provider(memory_store(), taking, "install", {"use": "cimd"})
            self.assertEqual((await get(p, taking)).status_code, 200)
            self.assertEqual(parse_qs(urlparse(sent[-1]).query)["client_id"], [DOCUMENT])
            self.assertEqual(taking.registrations, 0)

            refusing = AuthorizationServer()
            p, sent = provider(memory_store(), refusing, "install", {"use": "cimd"})
            with self.assertRaises(SignInError):
                await get(p, refusing)
            self.assertEqual((refusing.registrations, sent), (0, []))

            p = oauth_provider(SERVER, memory_store(), "install", sign_in={"use": "cimd"},
                               redirect_url="http://127.0.0.1:8765/callback", redirect_to_authorization=lambda _: None)
            with self.assertRaisesRegex(SignInError, "client_metadata_url"):
                await get(p, taking)

        asyncio.run(run())

    def test_concurrent_requests_refresh_once_and_keep_the_rotated_token_and_scope(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            p, _ = provider(store, auth_server, "install", {"use": "dcr"})
            await get(p, auth_server)
            tokens = await store.get("install", "tokens")
            await store.set("install", "tokens", {**tokens, "expires_at": time.time() - 1})

            auth_server.refreshing = asyncio.Event()
            others = [provider(store, auth_server, "install", {"use": "dcr"})[0] for _ in range(2)]
            running = [asyncio.create_task(get(o, auth_server)) for o in others]
            await asyncio.sleep(0.05)
            auth_server.refreshing.set()
            self.assertEqual([r.status_code for r in await asyncio.gather(*running)], [200, 200])
            self.assertEqual(auth_server.refreshes, 1)
            saved = await store.get("install", "tokens")
            self.assertEqual((saved["access_token"], saved["refresh_token"], saved["scope"]), ("access-1", "refresh-1", "read"))

        asyncio.run(run())

    def test_a_refused_refresh_deletes_the_tokens_and_signs_in_again(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            p, sent = provider(store, auth_server, "install", {"use": "dcr"})
            await get(p, auth_server)
            tokens = await store.get("install", "tokens")
            await store.set("install", "tokens", {**tokens, "expires_at": time.time() - 1})
            auth_server.refresh_token = "revoked"

            self.assertEqual((await get(p, auth_server)).status_code, 200)
            self.assertEqual((len(sent), auth_server.refreshes), (2, 0))

        asyncio.run(run())

    def test_refresh_before_refreshes_a_token_that_expires_within_it(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            p, _ = provider(store, auth_server, "install", {"use": "dcr"})
            await get(p, auth_server)
            tokens = await store.get("install", "tokens")
            await store.set("install", "tokens", {**tokens, "expires_at": time.time() + 300})

            await get(p, auth_server)
            self.assertEqual(auth_server.refreshes, 0)
            wider, _ = provider(store, auth_server, "install", {"use": "dcr"}, refresh_before=600)
            await get(wider, auth_server)
            self.assertEqual(auth_server.refreshes, 1)

        asyncio.run(run())

    def test_concurrent_forced_refreshes_refresh_once_and_one_refused_for_good_raises_for_a_reconnect(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            p, _ = provider(store, auth_server, "install", {"use": "dcr"})
            await get(p, auth_server)

            auth_server.refreshing = asyncio.Event()
            other, _ = provider(store, auth_server, "install", {"use": "dcr"})
            async with httpx2.AsyncClient(transport=httpx2.MockTransport(auth_server.handle)) as http:
                running = [asyncio.create_task(x.refresh(http)) for x in (p, other)]
                await asyncio.sleep(0.05)
                auth_server.refreshing.set()
                got = await asyncio.gather(*running)
                self.assertEqual([(t["access_token"], t["scope"]) for t in got], [("access-1", "read")] * 2)
                self.assertEqual(auth_server.refreshes, 1)

                auth_server.refresh_token = "revoked"
                with self.assertRaises(TokenError) as refused:
                    await p.refresh(http)
                self.assertTrue(refused.exception.reconnect)
            self.assertIsNone(await store.get("install", "tokens"))

        asyncio.run(run())

    def test_adopt_takes_a_sign_in_made_before_prong_once_and_a_new_sign_in_takes_the_plans_client(self):
        async def run(plans, signs_in_as):
            auth_server, store = AuthorizationServer(), memory_store()
            auth_server.refresh_token = "theirs"
            p, sent = provider(store, auth_server, "install", plans)
            http = httpx2.AsyncClient(transport=httpx2.MockTransport(auth_server.handle))
            adoption = {
                "client": {"client_id": "before", "client_secret": "s",
                           "token_endpoint_auth_method": "client_secret_post"},
                "tokens": {"access_token": "old", "token_type": "Bearer", "refresh_token": "theirs"},
                "http_client": http,
            }
            # A client and tokens go to no other endpoint than the one they were used at before.
            with self.assertRaises(SignInError):
                await p.adopt(token_endpoint="https://old.example/token", **adoption)
            self.assertTrue(await p.adopt(token_endpoint="https://as.example/token", **adoption))
            self.assertEqual((await get(p, auth_server)).status_code, 200)
            self.assertEqual(((await p.tokens())["access_token"], auth_server.secrets, sent), ("access-1", ["s"], []))
            # Run again, it doesn't put back the refresh token since rotated.
            self.assertFalse(await p.adopt(token_endpoint="https://as.example/token", **adoption))
            await p.refresh(http)
            self.assertEqual((await p.tokens())["access_token"], "access-2")

            # The server refuses the access token, and the user signs in again: with the plan's client, since the old
            # one may not have this redirect URL. The old one still refreshes its own tokens if they abandon that.
            for abandon in (True, False):
                saved = await store.get("install", "tokens")
                await store.set("install", "tokens", {**saved, "access_token": "refused"})
                p, sent = provider(store, auth_server, "install", plans)
                p.abandon = abandon
                if abandon:
                    with self.assertRaises(Exception):
                        await get(p, auth_server)
                    self.assertEqual(auth_server.secrets, ["s", "s"])
                    await p.refresh(http)
                    self.assertEqual(auth_server.secrets, ["s", "s", "s"])
                else:
                    self.assertEqual((await get(p, auth_server)).status_code, 200)
                self.assertEqual(parse_qs(urlparse(sent[-1]).query)["client_id"], [signs_in_as])
            await p.refresh(http)
            self.assertEqual(auth_server.secrets, ["s", "s", "s"])

        asyncio.run(run({"use": "dcr"}, "registered-1"))
        asyncio.run(run({"use": "preregistered", "clientId": "theirs"}, "theirs"))

    def test_a_clients_secret_goes_only_to_the_authorization_server_its_registered_with(self):
        async def run():
            server, store = Moving(), memory_store()
            p, _ = provider(store, server, "install", {"use": "dcr"})
            await get(p, server)
            server.at = server.b
            self.assertEqual((await get(p, server)).status_code, 200)
            self.assertEqual(server.b.secrets, ["secret-b.example-1"])

            # A sign-in back at a that the user abandons leaves a's client with b's tokens: no refresh at b.
            server.at = server.a
            p.abandon = True
            with self.assertRaises(Exception):
                await get(p, server)
            server.at = server.b
            tokens = await store.get("install", "tokens")
            await store.set("install", "tokens", {**tokens, "expires_at": time.time() - 1})
            await get(p, server)
            self.assertEqual(server.b.secrets, ["secret-b.example-1"])

            server = Moving()
            p, _ = provider(memory_store(), server, "install", {"use": "customerRegistered"})
            await p.set_client({"client_id": "theirs", "client_secret": "their-secret", "issuer": "https://a.example",
                              "token_endpoint_auth_method": "client_secret_post"})
            self.assertEqual((await get(p, server)).status_code, 200)
            self.assertEqual(server.a.secrets, ["their-secret"])
            server.at = server.b
            with self.assertRaises(SignInError):
                await get(p, server)
            self.assertEqual((server.b.secrets, server.b.registrations), ([], 0))

            # A client with a secret and no issuer could be sent anywhere: it's refused, and not used if stored
            # regardless.
            unbound = {"client_id": "theirs", "client_secret": "their-secret"}
            with self.assertRaises(SignInError):
                await p.set_client(unbound)
            server, store = Moving(), memory_store()
            await store.set("install", "client", unbound)
            p, _ = provider(store, server, "install", {"use": "customerRegistered"})
            with self.assertRaises(SignInError):
                await get(p, server)
            self.assertEqual(server.a.secrets, [])

        asyncio.run(run())

    def test_revoke_tokens_revokes_the_grant_where_it_was_issued(self):
        async def run():
            server, store = Moving(), memory_store()
            p, _ = provider(store, server, "install", {"use": "dcr"})
            await get(p, server)
            async with httpx2.AsyncClient(transport=httpx2.MockTransport(server.handle)) as http:
                self.assertEqual(await revoke_tokens(store, "install", sign_in={"use": "dcr"}, http_client=http),
                                 "removed")
                discovery = await store.get("install", "discovery")
                discovery["authorization_server_metadata"]["revocation_endpoint"] = "http://a.example/revoke"
                await store.set("install", "discovery", discovery)
                self.assertEqual(await revoke_tokens(store, "install", http_client=http), "forgotten")
            self.assertEqual((server.a.revoked, server.a.secrets[-1]), (["a.example/refresh-0"], "secret-a.example-1"))

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
