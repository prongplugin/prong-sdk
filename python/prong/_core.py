"""Prong's transport: one call is a POST of a JSON object to <base_url>/<group>.<Method>, with an embedder key as the
bearer token, answered in an envelope of {"status": "success", "result": ...} or {"status": "error", "error": ...}.

Written by hand. The modules beside it are written by go/common/cmd/rpcgen from the Go declarations in go/prong/api.
Standard library only, but for signatures.py's cryptography.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Any

from .signatures import Verifier, check_answer, issuer_of

DEFAULT_BASE_URL = "https://prong.com/v1/"


class RpcError(Exception):
    """A failed call, as Prong's error envelope describes it. reason is what to act on: notFound, invalidArgument,
    rateLimited, cursorExpired, unauthenticated, unavailable and the rest. retry_after_seconds is Prong's Retry-After,
    where it sent one: how long to wait before calling again when rate limited."""

    def __init__(self, message: str, origin: str, reason: str, status: int,
                 retry_after_seconds: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.origin = origin
        self.reason = reason
        self.status = status
        self.retry_after_seconds = retry_after_seconds


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    # urllib would follow a redirect with the Authorization header, to whatever origin it names. Prong never
    # redirects an API call, so one is refused rather than followed.
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ARG002 - urllib's signature
        raise urllib.error.HTTPError(req.full_url, code, "Prong doesn't redirect API calls; not following.", headers, fp)


_opener = urllib.request.build_opener(_NoRedirects)


class Transport:
    """Calls Prong's methods with one embedder key: secret (prong_sk_...) from a backend, or sandbox (prong_test_...)
    while building."""

    def __init__(self, key: str, base_url: str | None = None, timeout: float = 30.0,
                 verify: Verifier | bool = True) -> None:
        self._key = key
        self._base_url = (base_url or DEFAULT_BASE_URL).rstrip("/") + "/"
        self._timeout = timeout
        # Prong's signatures on what a host acts on, checked against the JWKS at the base URL's origin unless given a
        # Verifier (to pin keys, say). False turns the checks off, for a test.
        if verify is True:
            verify = Verifier(issuer_of(self._base_url))
        self._verifier = verify or None

    def call(self, method: str, request: Any, timeout: float | None = None) -> Any:
        """Calls a method by name and returns its result, or raises RpcError. timeout overrides the client's for this
        call."""
        req = urllib.request.Request(
            self._base_url + method,
            data=json.dumps(request).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + self._key},
            method="POST",
        )
        status = 0
        retry_after: str | None = None
        try:
            try:
                with _opener.open(req, timeout=self._timeout if timeout is None else timeout) as resp:
                    status = resp.status
                    body = resp.read()
            except urllib.error.HTTPError as e:
                status = e.code
                retry_after = e.headers.get("Retry-After") if e.headers else None
                body = e.read()
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as e:
            # Also a connection that closed mid-body, or timed out reading an error's.
            raise RpcError("Couldn't reach Prong. Check the connection and try again.", "server", "unavailable", status) from e
        try:
            envelope = json.loads(body)
        except ValueError:
            envelope = None
        if isinstance(envelope, dict) and envelope.get("status") == "success" and "result" in envelope:
            if self._verifier is not None:
                return check_answer(self._verifier, method, request, envelope["result"])
            return envelope["result"]
        if isinstance(envelope, dict) and envelope.get("status") == "error" and isinstance(envelope.get("error"), dict):
            err = envelope["error"]
            metadata = err.get("metadata")
            reason = metadata.get("reason") if isinstance(metadata, dict) else None
            if isinstance(err.get("message"), str) and isinstance(reason, str):
                seconds = int(retry_after) if retry_after and retry_after.isascii() and retry_after.isdigit() else None
                raise RpcError(err["message"], str(err.get("origin", "server")), reason, status, seconds)
        # A load balancer's or gateway's own answer, which isn't Prong's envelope.
        raise RpcError("Prong answered with something unexpected. Try again.", "server", "unavailable", status)
