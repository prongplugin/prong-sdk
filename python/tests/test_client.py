"""The transport against a stand-in for Prong on localhost, and the generated modules importing and typing cleanly."""

import inspect
import json
import threading
import typing
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from prong import Client, RpcError
from prong import plugins, reports


class Stub(BaseHTTPRequestHandler):
    status = 200
    body: object = {}
    seen: list = []
    location = ""

    def do_POST(self):  # noqa: N802 - http.server's name
        n = int(self.headers.get("Content-Length", "0"))
        Stub.seen.append((self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(n))))
        if Stub.location:
            self.send_response(Stub.status)
            self.send_header("Location", Stub.location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        out = json.dumps(Stub.body).encode()
        self.send_response(Stub.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.client = Client("prong_test_abc", base_url=f"http://127.0.0.1:{cls.server.server_port}/v1")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        Stub.seen = []
        Stub.location = ""

    def test_call(self):
        Stub.status, Stub.body = 200, {"status": "success", "result": {"plugins": []}}
        got = self.client.plugins.search({"query": "notes"})
        self.assertEqual(got, {"plugins": []})
        self.assertEqual(Stub.seen, [("/v1/plugins.Search", "Bearer prong_test_abc", {"query": "notes"})])

    def test_no_request(self):
        Stub.status, Stub.body = 200, {"status": "success", "result": {"plugins": []}}
        self.client.plugins.search()
        self.assertEqual(Stub.seen[0][2], {})

    def test_error(self):
        Stub.status = 404
        Stub.body = {"status": "error", "error": {"message": "No.", "origin": "client", "metadata": {"reason": "notFound"}}}
        with self.assertRaises(RpcError) as e:
            self.client.plugins.get({"name": "x"})
        self.assertEqual((e.exception.reason, e.exception.status), ("notFound", 404))

    def test_not_the_envelope(self):
        Stub.status, Stub.body = 502, {"message": "Bad Gateway"}
        with self.assertRaises(RpcError) as e:
            self.client.plugins.search({})
        self.assertEqual(e.exception.reason, "unavailable")

    def test_unreachable(self):
        with self.assertRaises(RpcError) as e:
            Client("k", base_url="http://127.0.0.1:9/v1", timeout=2).plugins.search({})
        self.assertEqual(e.exception.reason, "unavailable")

    def test_redirect_not_followed(self):
        # Followed, the key would go wherever the Location says.
        Stub.status, Stub.location = 302, "http://elsewhere.example/steal"
        with self.assertRaises(RpcError) as e:
            self.client.plugins.search({})
        self.assertEqual((e.exception.reason, e.exception.status), ("unavailable", 302))
        self.assertEqual(len(Stub.seen), 1)

    def test_bad_metadata(self):
        Stub.status, Stub.body = 500, {"status": "error", "error": {"message": "x", "metadata": "oops"}}
        with self.assertRaises(RpcError) as e:
            self.client.plugins.search({})
        self.assertEqual(e.exception.reason, "unavailable")

    def test_types_resolve(self):
        # With nothing but the modules' own imports.
        hints = typing.get_type_hints(plugins.GetResponse)
        self.assertIn("plan", hints)
        self.assertIn("cursor", plugins.ChangesRequest.__optional_keys__)
        self.assertIn("nextCursor", plugins.ChangesResponse.__required_keys__)
        # A request's required fields stay required.
        self.assertTrue({"installId", "name", "seq", "outcomes"} <= reports.InstallRequest.__required_keys__)
        self.assertEqual(inspect.signature(self.client.reports.install).parameters["request"].default, inspect.Parameter.empty)


if __name__ == "__main__":
    unittest.main()
