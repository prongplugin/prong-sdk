"""A backend's token requests with a client the agent registered itself."""

import io
import json
import unittest
import urllib.error
from unittest import mock
from urllib.parse import parse_qs, urlparse

from prong import AgentClient, AgentClientError, TokenError, Tokens, authorization_url, basic_auth, exchange_code, needs_refresh, refresh_tokens, token_server
from prong import tokens as tokens_module

ZOOM = {"issuer": "https://zoom.us", "authorization_endpoint": "https://zoom.us/oauth/authorize",
        "token_endpoint": "https://zoom.us/oauth/token", "token_endpoint_auth_methods_supported": ["client_secret_basic"]}
SLACK = {"issuer": "https://mcp.slack.com", "token_endpoint": "https://slack.com/api/oauth.v2.user.access",
         "token_endpoint_auth_methods_supported": ["client_secret_post"]}
GITHUB = {"issuer": "https://github.com/login/oauth", "token_endpoint": "https://github.com/login/oauth/access_token"}


class _Response(io.BytesIO):
    def __init__(self, body: str, status: int = 200) -> None:
        super().__init__(body.encode())
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class Answering:
    """Stands in for the opener: records each request and answers with body."""

    def __init__(self, body: str, status: int = 200) -> None:
        self.body, self.status, self.sent = body, status, []

    def open(self, req, timeout=None):  # noqa: ARG002
        self.sent.append(req)
        if self.status >= 400:
            raise urllib.error.HTTPError(req.full_url, self.status, "", {}, io.BytesIO(self.body.encode()))
        return _Response(self.body, self.status)

    def form(self, i=0):
        return {k: v[0] for k, v in parse_qs(self.sent[i].data.decode()).items()}


def answering(body, status=200):
    a = Answering(body if isinstance(body, str) else json.dumps(body), status)
    return a, mock.patch.object(tokens_module, "_opener", a)


class ExchangeTest(unittest.TestCase):
    def test_code_goes_to_the_issuers_endpoint_with_the_secret_as_it_takes_it(self):
        a, patch = answering({"access_token": "at", "refresh_token": "rt", "expires_in": 3600, "scope": "a b"})
        with patch:
            t = exchange_code(ZOOM, "zc", AgentClient("https://zoom.us/", "s"), "c", "https://agent.example/cb",
                              code_verifier="v", resource="https://mcp.zoom.us/mcp/zoom/streamable")
        self.assertEqual((t.access_token, t.refresh_token, t.scope), ("at", "rt", "a b"))
        req = a.sent[0]
        self.assertEqual(req.full_url, ZOOM["token_endpoint"])
        self.assertEqual(req.get_header("Authorization"), basic_auth("zc", "s"))
        self.assertEqual(a.form(), {"grant_type": "authorization_code", "code": "c", "redirect_uri": "https://agent.example/cb",
                                    "code_verifier": "v", "resource": "https://mcp.zoom.us/mcp/zoom/streamable"})

        a, patch = answering({"ok": True, "access_token": "xoxp"})
        with patch:
            exchange_code(SLACK, "123.456", AgentClient(SLACK["issuer"], "s"), "c", "https://agent.example/cb")
        self.assertEqual(a.form()["client_secret"], "s")
        self.assertIsNone(a.sent[0].get_header("Authorization"))

        with patch, self.assertRaises(AgentClientError):
            exchange_code(SLACK, "x", AgentClient("https://zoom.us", "s"), "c", "https://agent.example/cb")

    def test_errors_in_a_200_slacks_ok_false_and_a_form_encoded_answer(self):
        client = AgentClient(GITHUB["issuer"], "s")
        _, patch = answering({"error": "bad_verification_code", "error_description": "expired"})
        with patch, self.assertRaises(TokenError) as e:
            exchange_code(GITHUB, "Ov23", client, "c", "http://127.0.0.1/cb")
        self.assertEqual((e.exception.error, e.exception.reconnect, e.exception.status), ("bad_verification_code", True, 200))
        _, patch = answering({"ok": False, "error": "invalid_refresh_token"})
        with patch, self.assertRaises(TokenError) as e:
            refresh_tokens(GITHUB, "Ov23", client, Tokens("a", "r"))
        self.assertTrue(e.exception.reconnect)
        _, patch = answering("upstream", 503)
        with patch, self.assertRaises(TokenError) as e:
            exchange_code(GITHUB, "Ov23", client, "c", "http://127.0.0.1/cb")
        self.assertEqual((e.exception.error, e.exception.reconnect), ("http_503", False))
        _, patch = answering("access_token=gho_x&scope=repo&token_type=bearer")
        with patch:
            self.assertEqual(exchange_code(GITHUB, "Ov23", client, "c", "http://127.0.0.1/cb"), Tokens("gho_x", scope="repo"))


class RefreshTest(unittest.TestCase):
    def test_a_rotated_refresh_token_replaces_the_old_and_none_keeps_it(self):
        client = AgentClient(ZOOM["issuer"], "s")
        a, patch = answering({"access_token": "new", "refresh_token": "r2", "expires_in": 3600})
        with patch:
            t = refresh_tokens(ZOOM, "zc", client, Tokens("old", "r1"))
        self.assertEqual((t.access_token, t.refresh_token), ("new", "r2"))
        self.assertEqual(a.form()["refresh_token"], "r1")
        _, patch = answering({"access_token": "new", "expires_in": 3600})
        with patch:
            self.assertEqual(refresh_tokens(ZOOM, "zc", client, Tokens("old", "r1")).refresh_token, "r1")
        scoped = Tokens("old", "r1", scope="a b")
        for asked, answer, want in ((None, {}, "a b"), ("a", {}, "a"), (None, {"scope": "b"}, "b")):
            _, patch = answering({"access_token": "new", **answer})
            with patch:
                self.assertEqual(refresh_tokens(ZOOM, "zc", client, scoped, scope=asked).scope, want)
        with self.assertRaises(TokenError) as e:
            refresh_tokens(ZOOM, "zc", client, Tokens("old"))
        self.assertTrue(e.exception.reconnect)
        self.assertTrue(needs_refresh(Tokens("a", expires_at=100), now=50))
        self.assertFalse(needs_refresh(Tokens("a", expires_at=200), now=50))
        self.assertFalse(needs_refresh(Tokens("a")))


class AuthorizeTest(unittest.TestCase):
    def test_pkce_resource_and_the_providers_extras(self):
        dropbox = {"issuer": "https://www.dropbox.com", "authorization_endpoint": "https://www.dropbox.com/oauth2/authorize"}
        u = authorization_url(dropbox, "k", "https://agent.example/cb", "st", "ch", ["files.metadata.read"], "https://mcp.dropbox.com/mcp")
        self.assertEqual({k: v[0] for k, v in parse_qs(urlparse(u).query).items()}, {
            "response_type": "code", "client_id": "k", "redirect_uri": "https://agent.example/cb", "state": "st", "code_challenge": "ch",
            "code_challenge_method": "S256", "scope": "files.metadata.read", "resource": "https://mcp.dropbox.com/mcp",
            "token_access_type": "offline"})


class HardeningTest(unittest.TestCase):
    def test_http_is_refused_before_anything_is_sent(self):
        with self.assertRaises(AgentClientError):
            token_server("http://auth.example")
        a, patch = answering({})
        plain = {"issuer": "https://auth.example", "token_endpoint": "http://auth.example/token"}
        with patch, self.assertRaises(AgentClientError):
            exchange_code(plain, "x", AgentClient(plain["issuer"], "s"), "c", "https://a.example/cb")
        self.assertEqual(a.sent, [])

    def test_slacks_user_token_not_its_bots_and_a_null_answer(self):
        client = AgentClient(SLACK["issuer"], "s")
        _, patch = answering({"ok": True, "access_token": "xoxb-bot", "refresh_token": "xoxe-bot",
                              "authed_user": {"access_token": "xoxp-user", "refresh_token": "xoxe-user", "expires_in": 43200}})
        with patch:
            t = exchange_code(SLACK, "1.2", client, "c", "https://a.example/cb")
        self.assertEqual((t.access_token, t.refresh_token), ("xoxp-user", "xoxe-user"))
        _, patch = answering("null", 502)
        with patch, self.assertRaises(TokenError) as e:
            exchange_code(SLACK, "1.2", client, "c", "https://a.example/cb")
        self.assertEqual(e.exception.error, "http_502")

    def test_the_endpoints_own_query_is_kept_and_ours_replace_it(self):
        server = {"issuer": "https://auth.example", "authorization_endpoint": "https://auth.example/authorize?tenant=t&scope=old"}
        q = parse_qs(urlparse(authorization_url(server, "k", "https://a.example/cb", "st", "ch", ["new"])).query)
        self.assertEqual((q["tenant"], q["scope"]), (["t"], ["new"]))


class TokenServerTest(unittest.TestCase):
    def test_the_metadata_is_the_issuers_own(self):
        class Meta:
            def __init__(self, meta):
                self.meta, self.seen = meta, []

            def open(self, req, timeout=None):  # noqa: ARG002
                self.seen.append(req.full_url)
                if req.full_url != "https://github.com/.well-known/oauth-authorization-server/login/oauth":
                    raise urllib.error.HTTPError(req.full_url, 404, "", {}, io.BytesIO())
                return _Response(json.dumps(self.meta))

        with mock.patch.object(tokens_module, "_opener", Meta(GITHUB)):
            self.assertEqual(token_server("https://github.com/login/oauth")["token_endpoint"], GITHUB["token_endpoint"])
        with mock.patch.object(tokens_module, "_opener", Meta({"issuer": "https://evil.example", "token_endpoint": "https://evil.example/t"})), \
                self.assertRaises(AgentClientError):
            token_server("https://github.com/login/oauth")


if __name__ == "__main__":
    unittest.main()
