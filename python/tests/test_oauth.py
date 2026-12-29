"""The OAuth provider driving the MCP Python SDK's own flow against an authorization server answered in-process."""

import asyncio
import base64
import hashlib
import json
import time
import unittest
from urllib.parse import parse_qs, unquote_plus, urlparse

try:
    import httpx2

    from prong.oauth import SignInError, memory_store, oauth_provider, revoke_tokens
    from prong.tokens import TokenError
except ImportError:
    httpx2 = None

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

    async def handle(self, request):
        url = request.url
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


def provider(store, auth_server, install, sign_in, redirect_url="http://127.0.0.1:8765/callback", **options):
    """A provider whose user signs in at once: redirect_to_authorization stands in for the user's browser and the
    redirect URL both. A user who abandons (p.abandon) comes back without a code."""
    sent = []

    async def redirect(url):
        sent.append(url)
        query = parse_qs(urlparse(url).query)
        auth_server.challenge = query["code_challenge"][0]
        assert await p.finish(query["state"][0], None if getattr(p, "abandon", False) else "code")

    p = oauth_provider(SERVER, store, install, sign_in=sign_in, redirect_url=redirect_url,
                       client_metadata_url=DOCUMENT, client_metadata={"client_name": "Test agent"},
                       redirect_to_authorization=redirect, **options)
    return p, sent


async def get(p, auth_server):
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(auth_server.handle), auth=p) as http:
        return await http.get(SERVER)


@unittest.skipIf(httpx2 is None, "the MCP Python SDK isn't installed")
class OAuthProviderTest(unittest.TestCase):
    def test_dcr_registers_once_per_authorization_server_and_redirect_url_and_asks_for_the_plans_scopes_with_pkce(self):
        async def run():
            auth_server, store = AuthorizationServer(), memory_store()
            for install in ("first", "second"):
                p, sent = provider(store, auth_server, install, {"use": "dcr", "scopes": ["read"]})
                self.assertEqual((await get(p, auth_server)).status_code, 200)
                query = parse_qs(urlparse(sent[-1]).query)
                self.assertEqual(query["client_id"], ["registered-1"])
                self.assertEqual(query["scope"], ["read"])
                self.assertEqual(query["code_challenge_method"], ["S256"])
                self.assertEqual((await p.tokens())["access_token"], "access-0")
            self.assertEqual(auth_server.registrations, 1)
            p, sent = provider(store, auth_server, "third", {"use": "dcr"}, "http://127.0.0.1:9999/callback")
            await get(p, auth_server)
            self.assertEqual(parse_qs(urlparse(sent[-1]).query)["client_id"], ["registered-2"])

        asyncio.run(run())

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
            self.assertEqual((server.a.revoked, server.a.secrets[-1]), (["a.example/refresh-0"], "secret-a.example-1"))

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
