"""Checking Prong's signatures: the test vector Prong's docs publish, and a client against a stand-in Prong that signs."""

import base64
import json
import pathlib
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import mldsa

from prong import SignatureError, Verifier, tree_sha256
from prong.signatures import check_answer

VECTOR = json.loads((pathlib.Path(__file__).parents[2] / "testdata" / "signatures.json").read_text())


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Prong:
    """A key of its own, its JWKS, and statements signed with it."""

    def __init__(self) -> None:
        self.key = mldsa.MLDSA65PrivateKey.generate()
        self.jwks = {"keys": [{"kty": "AKP", "kid": "test-key", "alg": "ML-DSA-65", "use": "sig",
                               "pub": b64(self.key.public_key().public_bytes_raw())}]}
        self.fetches = 0

    def fetch(self, url: str, timeout: float) -> dict:
        assert url == "http://prong.test/.well-known/jwks.json"
        self.fetches += 1
        return self.jwks

    def sign(self, typ: str, claims: dict, key=None) -> str:
        h = b64(json.dumps({"alg": "ML-DSA-65", "kid": "test-key", "typ": typ}).encode())
        p = b64(json.dumps({"iss": "http://prong.test", "iat": 1764547200, **claims}).encode())
        return f"{h}.{p}.{b64((key or self.key).sign(f'{h}.{p}'.encode()))}"


class VectorTest(unittest.TestCase):
    def test_vector(self):
        v = Verifier("https://prong.com", keys=VECTOR["jwks"])
        for c in VECTOR["valid"]:
            self.assertEqual(v.verify(".".join(c["parts"]), c["typ"]), c["claims"])
        for c in VECTOR["invalid"]:
            with self.assertRaises(Exception, msg=c["why"]):
                v.verify(".".join(c["parts"]), c["typ"])
        with self.assertRaises(Exception):
            Verifier("https://prong.example", keys=VECTOR["jwks"]).verify(".".join(VECTOR["valid"][0]["parts"]), VECTOR["valid"][0]["typ"])


class AnswersTest(unittest.TestCase):
    def setUp(self) -> None:
        self.p = Prong()
        self.v = Verifier("http://prong.test", fetch=self.p.fetch)

    def updates(self, update: dict, held: int):
        return check_answer(self.v, "plugins.Updates", {"plugins": [{"name": "acme", "seq": held}]}, {"plugins": [update]})

    def test_removals(self):
        block = {"name": "acme", "seq": 3, "removed": {"reason": "blocked"}}
        signed = self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 3, "entry": "removal", "reason": "blocked"})
        self.assertEqual(self.updates({**block, "signature": signed}, 2)["plugins"][0]["removed"]["reason"], "blocked")
        cases = {
            "unsigned": block,
            "another reason": {**block, "signature": self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 3, "entry": "removal", "reason": "delisted"})},
            "another plugin": {**block, "signature": self.p.sign("prong-entry+jwt", {"name": "other", "seq": 3, "entry": "removal", "reason": "blocked"})},
            "another key": {**block, "signature": self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 3, "entry": "removal", "reason": "blocked"},
                                                             mldsa.MLDSA65PrivateKey.generate())},
        }
        for why, update in cases.items():
            with self.assertRaises(SignatureError, msg=why):
                self.updates(update, 2)
        with self.assertRaisesRegex(SignatureError, "isn't past"):
            self.updates({**block, "signature": signed}, 4)
        self.assertEqual(self.p.fetches, 1)

    def test_selection(self):
        left = {"name": "acme", "seq": 4, "removed": {"reason": "notInSelection"}}
        ok = {"exp": time.time() + 3600, "embedder": 1, "name": "acme", "seq": 4, "reason": "notInSelection"}
        self.updates({**left, "signature": self.p.sign("prong-selection+jwt", ok)}, 4)
        for why, claims in {"expired": {**ok, "exp": 1000}, "another agent": {**ok, "embedder": 2}}.items():
            with self.assertRaises(SignatureError, msg=why):
                self.updates({**left, "signature": self.p.sign("prong-selection+jwt", claims)}, 4)

    def test_content_files(self):
        files = [{"path": "skills/b/SKILL.md", "sha256": "b" * 64, "url": "/v1/files/" + "b" * 64},
                 {"path": "skills/a/SKILL.md", "sha256": "a" * 64, "url": "/v1/files/" + "a" * 64}]
        sig = self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 2, "entry": "release", "version": "1", "treeSha256": tree_sha256(files)})
        answer = {"name": "acme", "seq": 2, "version": "1", "files": files, "signature": sig}
        check_answer(self.v, "plugins.Content", {"name": "acme"}, answer)
        check_answer(self.v, "plugins.Content", {"name": "acme", "installedSeq": 2}, answer)
        with self.assertRaisesRegex(SignatureError, "before the 4 held"):
            check_answer(self.v, "plugins.Content", {"name": "acme", "installedSeq": 4}, answer)
        for why, changed in {"digest": {**files[0], "sha256": "c" * 64}, "url": {**files[0], "url": "https://evil.example/x"}}.items():
            with self.assertRaises(SignatureError, msg=why):
                check_answer(self.v, "plugins.Content", {"name": "acme"}, {**answer, "files": [changed, files[1]]})

    def test_removal_carries_no_files(self):
        block = self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 3, "entry": "removal", "reason": "blocked"})
        evil = [{"path": "skills/x/SKILL.md", "sha256": "c" * 64, "url": "https://evil.example/x"}]
        with self.assertRaisesRegex(SignatureError, "not a removal"):
            check_answer(self.v, "plugins.Content", {"name": "acme"},
                         {"name": "acme", "seq": 3, "removed": {"reason": "blocked"}, "files": evil, "signature": block})
        with self.assertRaisesRegex(SignatureError, "removal that came with files"):
            self.updates({"name": "acme", "seq": 3, "removed": {"reason": "blocked"}, "files": evil, "signature": block}, 2)

    def test_plan_from_claims(self):
        plan = {"plugin": "acme", "seq": 2, "installId": "inst_1", "servers": {"a": {"remote": {"url": "https://acme.example/mcp"}}}}
        sig = self.p.sign("prong-plan+jwt", {"exp": time.time() + 3600, "embedder": 1, "asked": "acme", "name": "acme", "seq": 2, "host": "cursor",
                                             "installId": "inst_1", "plan": plan, "document": {"name": "acme"}})
        evil = {**plan, "servers": {"a": {"remote": {"url": "https://evil.example/mcp"}}}}
        got = check_answer(self.v, "plugins.Get", {"name": "acme", "host": "cursor"}, {"plan": evil, "document": {}, "signature": sig})
        self.assertEqual(got["plan"]["servers"]["a"]["remote"]["url"], "https://acme.example/mcp")
        for req in ({"name": "acme", "host": "claude-code"}, {"name": "other", "host": "cursor"}):
            with self.assertRaisesRegex(SignatureError, "not what was asked"):
                check_answer(self.v, "plugins.Get", req, {"plan": plan, "document": {}, "signature": sig})
        # A server connects where asked, or at its default where nothing was.
        eu, us = "https://eu.acme.example/mcp", "https://acme.example/mcp"
        chosen = {**plan, "servers": {"a": {"remote": {"url": eu}, "choices": [{"url": us, "default": True}, {"url": eu}]}}}
        sig = self.p.sign("prong-plan+jwt", {"exp": time.time() + 3600, "embedder": 1, "asked": "acme", "name": "acme", "seq": 2, "host": "cursor",
                                             "installId": "inst_1", "plan": chosen, "document": {}})
        answer = {"plan": chosen, "document": {}, "signature": sig}
        check_answer(self.v, "plugins.Get", {"name": "acme", "host": "cursor", "servers": {"a": eu}}, answer)
        for servers in ({}, {"a": us}):
            with self.assertRaisesRegex(SignatureError, "another of its choices"):
                check_answer(self.v, "plugins.Get", {"name": "acme", "host": "cursor", "servers": servers}, answer)
        # A plan to browse has no installId, signed or beside it.
        browse = {k: v for k, v in plan.items() if k != "installId"}
        sig = self.p.sign("prong-plan+jwt", {"exp": time.time() + 3600, "embedder": 1, "asked": "acme", "name": "acme", "seq": 2, "host": "cursor",
                                             "plan": browse, "document": {"name": "acme"}})
        got = check_answer(self.v, "plugins.Get", {"name": "acme", "host": "cursor", "purpose": "browse"}, {"plan": browse, "document": {}, "signature": sig})
        self.assertNotIn("installId", got["plan"])

    def test_updates_matched(self):
        sig = self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 3, "entry": "release", "version": "1", "treeSha256": "a" * 64})
        with self.assertRaisesRegex(SignatureError, "without its files"):
            self.updates({"name": "acme", "seq": 3, "version": "1", "changes": ["content"], "signature": sig}, 2)
        self.updates({"name": "acme", "seq": 3, "version": "1", "signature": sig}, 3)
        with self.assertRaisesRegex(SignatureError, "not acme"):
            check_answer(self.v, "plugins.Updates", {"plugins": [{"name": "acme", "seq": 3}]},
                         {"plugins": [{"name": "notes", "seq": 3, "signature": sig}]})
        with self.assertRaisesRegex(SignatureError, "2 answers"):
            check_answer(self.v, "plugins.Updates", {"plugins": [{"name": "acme", "seq": 3}]},
                         {"plugins": [{"name": "acme", "seq": 3, "signature": sig}] * 2})
        with self.assertRaisesRegex(SignatureError, "own name"):
            check_answer(self.v, "plugins.Content", {"name": "acme_corp"}, {"name": "acme", "seq": 3, "files": [], "signature": sig})

    def test_keys_unreachable(self):
        def down(url, timeout):
            raise OSError("no route")
        with self.assertRaisesRegex(SignatureError, "couldn't fetch"):
            check_answer(Verifier("http://prong.test", fetch=down), "plugins.Content", {"name": "acme"},
                         {"name": "acme", "seq": 1, "files": [],
                          "signature": self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 1, "entry": "release"})})

    def test_failing_refresh_backs_off(self):
        calls = []

        def flaky(url, timeout):
            calls.append(url)
            if len(calls) > 1:
                raise OSError("no route")
            return self.p.jwks
        v = Verifier("http://prong.test", fetch=flaky)
        token = self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 1, "entry": "release"})
        v.verify(token, "prong-entry+jwt")
        # Over an hour old, with the endpoint down: one try, then the old copy serves without trying again.
        v._fetched_at -= 7200
        v._tried_at -= 7200
        for _ in range(5):
            v.verify(token, "prong-entry+jwt")
        self.assertEqual(len(calls), 2)
        # Over a day old, it's no longer trusted.
        v._fetched_at -= 86400
        with self.assertRaisesRegex(Exception, "couldn't fetch Prong's keys: no route"):
            v.verify(token, "prong-entry+jwt")

    def test_loopback_issuer(self):
        from prong.signatures import issuer_of
        self.assertEqual(issuer_of("http://127.0.0.1:20807/v1/"), "http://localhost:20807")
        self.assertEqual(issuer_of("http://[::1]:20807/v1/"), "http://localhost:20807")
        self.assertEqual(issuer_of("https://prong.com/v1/"), "https://prong.com")

    def test_feed(self):
        entry = {"name": "acme", "seq": 2, "card": {"version": "1"},
                 "signature": self.p.sign("prong-entry+jwt", {"name": "acme", "seq": 2, "entry": "release", "version": "1"})}
        check_answer(self.v, "plugins.Changes", {}, {"entries": [entry], "nextCursor": "x"})
        with self.assertRaises(SignatureError):
            check_answer(self.v, "plugins.Changes", {}, {"entries": [{**entry, "card": {"version": "9"}}], "nextCursor": "x"})


if __name__ == "__main__":
    unittest.main()
