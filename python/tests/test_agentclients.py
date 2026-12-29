"""Signing in with a client the agent registered itself: the MCP SDK's provider held to the client's issuer, and
revocation."""

import asyncio
import base64
import unittest
from urllib.parse import parse_qs, urlparse

from prong import AgentClient, AgentClientError, agent_client_auth, basic_auth, revocation_credentials, unheld

SLACK = AgentClient("https://mcp.slack.com", "s3cret")
SIGN_IN = {"type": "oauth", "use": "agentRegistered", "clientId": "123.456"}


def clients(client_id):
    return SLACK if client_id == "123.456" else None


class UnheldTest(unittest.TestCase):
    def test_blocks_agent_registered_servers_without_a_client(self):
        plan = {
            "servers": {
                "slack": {"signIn": SIGN_IN},
                "github": {"signIn": {"type": "oauth", "use": "agentRegistered", "clientId": "Ov23li"}},
                "notion": {"signIn": {"type": "oauth", "use": "dcr"}},
                "bare": {"signIn": {"type": "oauth", "use": "agentRegistered"}},
            }
        }
        self.assertEqual([(b["code"], b["server"]) for b in unheld(plan, clients)], [("needsAgentSetup", "github"), ("needsAgentSetup", "bare")])


class RevocationTest(unittest.TestCase):
    def test_the_secret_goes_as_registered_and_only_to_its_issuer(self):
        meta = {"issuer": "https://mcp.slack.com/"}
        self.assertEqual(revocation_credentials(meta, "123.456", SLACK), ({"Authorization": basic_auth("123.456", "s3cret")}, {}))
        post = {**meta, "token_endpoint_auth_methods_supported": ["client_secret_post"]}
        self.assertEqual(revocation_credentials(post, "123.456", SLACK), ({}, {"client_id": "123.456", "client_secret": "s3cret"}))
        registered = AgentClient(SLACK.issuer, "s3cret", "client_secret_post")
        self.assertEqual(revocation_credentials(meta, "123.456", registered)[1]["client_secret"], "s3cret")
        self.assertEqual(revocation_credentials({"issuer": "https://auth.other.example"}, "123.456", SLACK), ({}, {"client_id": "123.456"}))
        self.assertEqual(revocation_credentials(None, "123.456", SLACK), ({}, {"client_id": "123.456"}))

    def test_basic_auth_form_encodes_before_base64(self):
        def decoded(header):
            return base64.b64decode(header.removeprefix("Basic ")).decode()

        self.assertEqual(decoded(basic_auth("Ov23li.abc", "plain_Secret-1")), "Ov23li.abc:plain_Secret-1")
        self.assertEqual(decoded(basic_auth("id:1", "a+b%c d/é")), "id%3A1:a%2Bb%25c+d%2F%C3%A9")


try:
    import httpx2
    from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata
except ImportError:
    httpx2 = None


class Storage:
    def __init__(self):
        self.tokens = None
        self.clients = []

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return None

    async def set_client_info(self, info):
        self.clients.append(info)


@unittest.skipIf(httpx2 is None, "the MCP Python SDK isn't installed")
class WithTheSdkTest(unittest.TestCase):
    """The MCP Python SDK's own OAuth flow, against a server and authorization servers answered here."""

    def sign_in(self, server, advertised=None, metadata=None, client=SLACK, sign_in=SIGN_IN):
        """Signs in to server, whose resource metadata names advertised (none: it serves none), and whose authorization
        server answers with metadata."""
        sent = []
        authorize = {}
        storage = Storage()

        def handle(request):
            sent.append(request)
            url = str(request.url)
            if url == server:
                if request.headers.get("authorization") == "Bearer at":
                    return httpx2.Response(200, json={"ok": True})
                prm = f"{_origin(server)}/.well-known/oauth-protected-resource/mcp"
                return httpx2.Response(401, headers={"WWW-Authenticate": f'Bearer resource_metadata="{prm}"'})
            if "/.well-known/oauth-protected-resource" in url:
                if advertised is None:
                    return httpx2.Response(404)
                return httpx2.Response(200, json={"resource": server, "authorization_servers": [advertised]})
            if "/.well-known/" in url:
                return httpx2.Response(200, json=metadata)
            if url.endswith("/register"):
                return httpx2.Response(201, json={"client_id": "dcr-client", "redirect_uris": ["https://agent.example/cb"]})
            if url == metadata.get("token_endpoint"):
                return httpx2.Response(200, json={"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
            return httpx2.Response(404)

        async def redirect(url):
            authorize["state"] = parse_qs(urlparse(url).query)["state"][0]

        async def callback():
            return AuthorizationCodeResult(code="code", state=authorize["state"], iss=metadata["issuer"])

        auth = agent_client_auth(
            server,
            OAuthClientMetadata(redirect_uris=["https://agent.example/cb"]),
            storage,
            sign_in,
            lambda _: client,
            redirect_handler=redirect,
            callback_handler=callback,
        )

        async def run():
            async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle), auth=auth) as http:
                return await http.post(server, json={})

        try:
            return asyncio.run(run()), sent, storage
        except AgentClientError:
            return None, sent, storage

    @staticmethod
    def metadata(issuer, token_endpoint, **more):
        return {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer.rstrip('/')}/authorize",
            "token_endpoint": token_endpoint,
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            **more,
        }

    def assertNoSecret(self, sent):
        for request in sent:
            self.assertNotIn(b"s3cret", request.content)
            self.assertFalse(request.headers.get("authorization", "").startswith("Basic "))

    def test_slack_takes_the_secret_in_the_body_at_its_token_endpoint(self):
        # Slack's token endpoint is on another host than its issuer, and takes only client_secret_post.
        meta = self.metadata(
            "https://mcp.slack.com",
            "https://slack.com/api/oauth.v2.user.access",
            token_endpoint_auth_methods_supported=["client_secret_post"],
        )
        response, sent, storage = self.sign_in("https://mcp.slack.com/mcp", "https://mcp.slack.com", meta)
        self.assertEqual(response.status_code, 200)
        [token] = [r for r in sent if str(r.url) == meta["token_endpoint"]]
        body = parse_qs(token.content.decode())
        self.assertEqual((body["client_id"], body["client_secret"]), (["123.456"], ["s3cret"]))
        self.assertNotIn("authorization", token.headers)
        self.assertEqual(storage.tokens.access_token, "at")
        self.assertEqual(storage.clients, [])

    def test_nothing_said_is_basic_form_encoded_and_a_slashed_issuer_keeps_its_slash(self):
        client = AgentClient("https://auth.example/", "pä:ss")
        meta = self.metadata("https://auth.example/", "https://auth.example/token")
        response, sent, _ = self.sign_in("https://mcp.example/mcp", "https://auth.example/", meta, client)
        self.assertEqual(response.status_code, 200)
        [token] = [r for r in sent if str(r.url) == meta["token_endpoint"]]
        self.assertEqual(token.headers["authorization"], basic_auth("123.456", "pä:ss"))
        self.assertNotIn("client_secret", parse_qs(token.content.decode()))

    def test_another_authorization_server_is_sent_nothing(self):
        # The resource now names another authorization server, which takes DCR.
        meta = self.metadata("https://auth.other.example", "https://auth.other.example/token", registration_endpoint="https://auth.other.example/register")
        response, sent, storage = self.sign_in("https://mcp.slack.com/mcp", "https://auth.other.example", meta)
        self.assertIsNone(response)
        self.assertNoSecret(sent)
        self.assertEqual([r.url.host for r in sent if r.url.host == "auth.other.example"], [])
        self.assertEqual(storage.clients, [])

    def test_metadata_claiming_the_issuer_from_elsewhere_is_sent_nothing(self):
        # No resource metadata, so the SDK reads the authorization server's from the resource's own origin, which
        # names the client's issuer and its own token endpoint.
        meta = self.metadata("https://mcp.slack.com", "https://mcp.evil.example/token")
        response, sent, _ = self.sign_in("https://mcp.evil.example/mcp", None, meta)
        self.assertIsNone(response)
        self.assertNoSecret(sent)
        self.assertFalse([r for r in sent if str(r.url) == meta["token_endpoint"]])

    def test_no_client_held_and_another_sign_in(self):
        with self.assertRaises(AgentClientError):
            self.sign_in("https://mcp.slack.com/mcp", "https://mcp.slack.com", {}, client=None)
        from mcp.client.auth import OAuthClientProvider

        plain = agent_client_auth("https://mcp.example/mcp", OAuthClientMetadata(redirect_uris=["https://agent.example/cb"]), Storage(), {"type": "oauth", "use": "dcr"}, clients)
        self.assertIs(type(plain), OAuthClientProvider)


def _origin(url):
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


if __name__ == "__main__":
    unittest.main()
