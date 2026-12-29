"""Checking Prong's signatures on what a host acts on (https://prong.com/docs/signatures): the change feed's entries,
updates and content, each a log entry Prong signed, and plans. Written by hand, with cryptography.

A Client checks every plugins.get, changes, updates and content answer by default, against the JWKS at its base URL's
origin, and raises SignatureError for one that doesn't check out, so nothing in it is acted on.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

TYPE_ENTRY = "prong-entry+jwt"
TYPE_PLAN = "prong-plan+jwt"
TYPE_SELECTION = "prong-selection+jwt"

# How often an unknown kid may make the JWKS be fetched again, how long a fetched JWKS is used, and the clock skew
# allowed on an expiry, in seconds.
_REFETCH_AFTER = 60
_JWKS_MAX_AGE = 3600
_SKEW = 300
# How long a copy of the JWKS is trusted while it can't be fetched again: past that, a key Prong withdrew mustn't still
# be trusted, so nothing verifies until the JWKS can be fetched.
_JWKS_STALE = 86400


def issuer_of(base_url: str) -> str:
    """The issuer a client at base_url expects: its origin, with a loopback address read as localhost, which is how a
    local stack names itself."""
    u = urllib.parse.urlsplit(base_url)
    host = "localhost" if u.hostname in ("127.0.0.1", "::1") else u.hostname
    return f"{u.scheme}://{host}" + (f":{u.port}" if u.port else "")


class SignatureError(Exception):
    """An answer whose signature is missing or doesn't check out, or whose signed claims say something other than the
    answer does. Nothing in it should be acted on."""

    def __init__(self, method: str, message: str) -> None:
        super().__init__(f"{method}: {message}")
        self.method = method


class _Invalid(Exception):
    pass


def _b64(s: str) -> bytes:
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as e:
        raise _Invalid("not base64url") from e


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ARG002 - urllib's signature
        raise urllib.error.HTTPError(req.full_url, code, "Not following a redirect for Prong's keys.", headers, fp)


_opener = urllib.request.build_opener(_NoRedirects)


def _fetch_jwks(url: str, timeout: float) -> dict:
    with _opener.open(urllib.request.Request(url), timeout=timeout) as resp:
        return json.loads(resp.read())


class Verifier:
    """Checks statements against Prong's keys, fetching and keeping its JWKS unless keys are pinned.

    keys pins a JWKS ({"keys": [...]}): nothing else is trusted, and none is fetched. issuer is every statement's iss,
    Prong's origin. jwks_url is where to fetch the JWKS, <issuer>/.well-known/jwks.json unless given. embedder is your
    agent's id at Prong, which plans and selections' removals name; unless given, the first such statement's is kept,
    and one naming another agent is refused.
    """

    def __init__(self, issuer: str, keys: dict | None = None, jwks_url: str | None = None, embedder: int | None = None,
                 timeout: float = 10.0, fetch: Callable[[str, float], dict] = _fetch_jwks) -> None:
        self.issuer = issuer
        self._url = jwks_url or issuer + "/.well-known/jwks.json"
        self._pinned = keys
        self._embedder = embedder
        self._timeout = timeout
        self._fetch = fetch
        self._keys: dict[str, mldsa.MLDSA65PublicKey] = {}
        self._fetched_at = 0.0
        # When the JWKS was last asked for, whether or not it came: a failing endpoint is tried at most once a minute,
        # not once per statement checked.
        self._tried_at = 0.0
        self._last_error = ""
        self._lock = threading.Lock()

    def _load(self, jwks: dict) -> None:
        keys = {}
        for k in jwks.get("keys", []):
            if k.get("kty") != "AKP" or k.get("alg") != "ML-DSA-65" or not isinstance(k.get("kid"), str):
                continue
            keys[k["kid"]] = mldsa.MLDSA65PublicKey.from_public_bytes(_b64(k["pub"]))
        self._keys = keys

    def _key(self, kid: str) -> mldsa.MLDSA65PublicKey | None:
        with self._lock:
            if self._pinned is not None:
                if not self._fetched_at:
                    self._load(self._pinned)
                    self._fetched_at = time.monotonic()
                return self._keys.get(kid)
            now = time.monotonic()
            wanted = not self._fetched_at or now - self._fetched_at > _JWKS_MAX_AGE or kid not in self._keys
            if wanted and (not self._tried_at or now - self._tried_at > _REFETCH_AFTER):
                self._tried_at = now
                try:
                    self._load(self._fetch(self._url, self._timeout))
                    self._fetched_at = time.monotonic()
                    self._last_error = ""
                except Exception as e:  # noqa: BLE001 - any failure to fetch is the same: no new keys
                    self._last_error = str(e)
            # A copy that's merely old still serves, for a while; with none, nothing can be checked.
            if not self._fetched_at or time.monotonic() - self._fetched_at > _JWKS_STALE:
                raise _Invalid("couldn't fetch Prong's keys" + (f": {self._last_error}" if self._last_error else ""))
            return self._keys.get(kid)

    def verify(self, token: Any, typ: str) -> dict:
        """Checks one statement of type typ and returns its claims, or raises."""
        if not isinstance(token, str) or not token:
            raise _Invalid("not signed")
        parts = token.split(".")
        if len(parts) != 3:
            raise _Invalid("not a compact JWS")
        h, p, s = parts
        try:
            header = json.loads(_b64(h))
        except ValueError as e:
            raise _Invalid("its header isn't base64url JSON") from e
        if not isinstance(header, dict) or header.get("alg") != "ML-DSA-65" or header.get("typ") != typ \
                or "crit" in header or not isinstance(header.get("kid"), str):
            raise _Invalid(f"not an ML-DSA-65 {typ}")
        key = self._key(header["kid"])
        if key is None:
            raise _Invalid(f"signed by key {header['kid']}, which isn't Prong's")
        try:
            key.verify(_b64(s), f"{h}.{p}".encode())
        except InvalidSignature as e:
            raise _Invalid("its signature doesn't match") from e
        claims = json.loads(_b64(p))
        if not isinstance(claims, dict) or claims.get("iss") != self.issuer:
            raise _Invalid(f"issued by {claims.get('iss') if isinstance(claims, dict) else None}, not {self.issuer}")
        return claims

    def fresh(self, claims: dict) -> None:
        """Checks a statement that names an agent and expires: it names this agent, and it hasn't expired."""
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or exp + _SKEW < time.time():
            raise _Invalid("the statement expired")
        embedder = claims.get("embedder")
        if not isinstance(embedder, int):
            raise _Invalid("the statement names no agent")
        if self._embedder is None:
            self._embedder = embedder
        if embedder != self._embedder:
            raise _Invalid(f"the statement is for agent {embedder}, not {self._embedder}")


def tree_sha256(files: list[dict]) -> str:
    """The digest of a release's files, as a log entry's treeSha256 has it: empty for none."""
    if not files:
        return ""
    lines = sorted((f["path"].encode(), f"{f['path']}\0{f['sha256']}\n".encode()) for f in files)
    return hashlib.sha256(b"".join(line for _, line in lines)).hexdigest()


def _check_entry(v: Verifier, s: dict, files: list[dict] | None, held_seq: int | None) -> None:
    name, seq, removed = s.get("name"), s.get("seq"), s.get("removed")
    if not isinstance(name, str) or not isinstance(seq, int):
        raise _Invalid("an entry without a name and seq")
    # A removal carries no files: files come only under a release's statement, which covers them.
    if removed and files is not None:
        raise _Invalid(f"{name} {seq} is a removal that came with files")
    if isinstance(removed, dict) and removed.get("reason") == "notInSelection":
        c = v.verify(s.get("signature"), TYPE_SELECTION)
        if c.get("name") != name or c.get("seq") != seq or c.get("reason") != "notInSelection":
            raise _Invalid(f"the signed claims are {c.get('name')} {c.get('seq')} leaving, not {name} {seq}")
        v.fresh(c)
        if held_seq is not None and c["seq"] < held_seq:
            raise _Invalid(f"{name} left at {c['seq']}, before the {held_seq} held")
        return
    c = v.verify(s.get("signature"), TYPE_ENTRY)
    if c.get("name") != name or c.get("seq") != seq:
        raise _Invalid(f"the signed claims are of {c.get('name')} {c.get('seq')}, not {name} {seq}")
    if removed:
        reason = removed.get("reason") if isinstance(removed, dict) else None
        if c.get("entry") != "removal" or c.get("reason") != reason:
            raise _Invalid(f"{name} {seq} is signed as a {c.get('entry')} ({c.get('reason')}), not a {reason} removal")
        if held_seq is not None and c["seq"] <= held_seq:
            raise _Invalid(f"{name}'s removal at {c['seq']} isn't past the {held_seq} held")
        return
    version = s.get("version")
    if c.get("entry") != "release" or (version is not None and c.get("version") != version):
        raise _Invalid(f"{name} {seq} is signed as {c.get('entry')} {c.get('version')}, not release {version}")
    if held_seq is not None and c["seq"] < held_seq:
        raise _Invalid(f"{name}'s release {c['seq']} is before the {held_seq} held")
    if files is None and held_seq is not None and c["seq"] > held_seq and c.get("treeSha256"):
        raise _Invalid(f"{name}'s release {c['seq']} came without its files")
    if files is not None:
        if not isinstance(files, list) or tree_sha256(files) != c.get("treeSha256", ""):
            raise _Invalid(f"{name} {seq}'s files aren't the ones signed")
        for f in files:
            # The signature covers each file's digest, not its URL: fetch it by digest, from Prong, with the key.
            if "url" in f and f["url"] != "/v1/files/" + f["sha256"]:
                # The URL itself stays out of the message, which hosts log: it may carry a token.
                raise _Invalid(f"{name}'s file {f['sha256']} is to be fetched from elsewhere than by its digest")


def _check_chosen(plan: Any, asked: Any, by_id: bool) -> None:
    """Checks that a signed plan connects each server where asked, or at its default where nothing was: a plan signed
    for another of a server's choices is as genuine. One asked for by its installId is at the addresses that was issued
    for, which the request needn't name."""
    for key, s in (plan.get("servers") or {}).items():
        default = next((c.get("url") for c in s.get("choices") or [] if c.get("default")), None)
        want = asked.get(key, None if by_id else default)
        if want is not None and s["remote"].get("url") != want:
            raise _Invalid(f"the signed plan connects server {key} at another of its choices than was asked")


def check_answer(v: Verifier, method: str, request: Any, answer: Any) -> Any:
    """Checks the signatures of an answer to a method whose answers a host acts on, and returns it with a plan and
    document from the signed claims. Other methods' answers pass as they are."""
    req = request if isinstance(request, dict) else {}
    try:
        if method == "plugins.Get":
            c = v.verify(answer.get("signature"), TYPE_PLAN)
            v.fresh(c)
            plan = answer.get("plan") or {}
            host = req.get("host") or "agent-plugins"
            if c.get("asked") != req.get("name") or c.get("host") != host or c.get("seq") != plan.get("seq") or c.get("installId") != plan.get("installId") \
                    or (req.get("seq") and c.get("seq") != req["seq"]) \
                    or (req.get("installId") and c.get("installId") != req["installId"]):
                raise _Invalid(f"the signed plan is for {c.get('name')} {c.get('seq')} on {c.get('host')}, not what was asked")
            _check_chosen(c.get("plan") or {}, req.get("servers") or {}, bool(req.get("installId")))
            # The signed plan and document, not the fields beside them.
            return {**answer, "plan": c.get("plan"), "document": c.get("document")}
        if method == "plugins.Content":
            if answer.get("name") != req.get("name"):
                raise _Invalid(f"the answer is for {answer.get('name')}, not {req.get('name')}: ask by the plugin's own name")
            if not isinstance(answer.get("files"), list):
                raise _Invalid("the answer has no files")
            if answer.get("removed") is not None:
                raise _Invalid("content comes only from a release, not a removal")
            # Not a release older than the one installed, which a cache could replay.
            installed = req.get("installedSeq")
            _check_entry(v, answer, answer["files"], installed if isinstance(installed, int) and installed > 0 else None)
        elif method == "plugins.Updates":
            held = req.get("plugins") or []
            updates = answer.get("plugins", [])
            if len(updates) != len(held):
                raise _Invalid(f"{len(updates)} answers for {len(held)} plugins asked about")
            for i, (u, h) in enumerate(zip(updates, held)):
                # In the order asked, each by the name asked: ask by the plugin's own name, not an alias.
                if u.get("name") != h.get("name"):
                    raise _Invalid(f"answer {i} is for {u.get('name')}, not {h.get('name')}")
                _check_entry(v, u, u.get("files"), h.get("seq"))
        elif method == "plugins.Changes":
            for e in answer.get("entries", []):
                card = e.get("card")
                _check_entry(v, {**e, "version": card.get("version") if isinstance(card, dict) else None}, None, None)
    except (_Invalid, ValueError, KeyError, TypeError, AttributeError) as e:
        raise SignatureError(method, str(e)) from e
    return answer
