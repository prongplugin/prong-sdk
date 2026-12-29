"""Filling in the URL of a server at an address each customer gives (their own instance, account or region) and holding
it to the plan's URL policy, as an installer on a host profile with checksUrlPolicy must before its host connects. Not
generated, standard library only.

    url = fill_url(plan, "acme", {"region": "eu"})
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from .plan import Plan

__all__ = ["UrlPolicyError", "fill_url", "host_inputs"]

_INPUT_REF = re.compile(r"\$\{input\.([A-Za-z_][A-Za-z0-9_]*)\}")
# What a URL parser would drop or read differently from the next one: the host checked must be the host connected to.
_UNSAFE = re.compile(r"[\x00-\x20\x7f\\]")


class UrlPolicyError(ValueError):
    """A server URL that can't be filled in as its plan says. The message names inputs, never values, which may be
    secret."""


def fill_url(plan: Plan | Mapping[str, Any], server: str, values: Mapping[str, str]) -> str:
    """A plan's server URL filled in with the values given for its inputs, by key (a missing one takes its input's
    default), and checked as an installer must check it before its host connects: each value is one of its input's
    choices and matches its pattern, and the filled URL is https, with its host on the server's domains where the host
    is an input. Raises UrlPolicyError otherwise."""
    srv = (plan.get("servers") or {}).get(server)
    if srv is None:
        raise UrlPolicyError(f"the plan has no server {server}")
    remote = srv.get("remote") or {}
    raw = str(remote.get("url", ""))
    inputs = plan.get("inputs") or {}
    errors: list[str] = []

    def value(m: re.Match[str]) -> str:
        k = m.group(1)
        spec = inputs.get(k)
        if spec is None:
            errors.append(f"input {k} isn't in the plan")
            return ""
        v = values.get(k)
        if v is None:
            v = _default(spec)
        if v == "":
            errors.append(f"input {k} has no value")
        elif spec.get("choices") and v not in spec["choices"]:
            errors.append(f"input {k} isn't one of its choices")
        elif spec.get("pattern") and not _matches(spec["pattern"], v):
            errors.append(f"input {k} doesn't match its pattern")
        return v

    filled = _INPUT_REF.sub(value, raw)
    if errors:
        raise UrlPolicyError("\n".join(errors))
    if not _https(filled):
        raise UrlPolicyError(f"server {server}'s filled URL isn't an https URL")
    domains = [str(d) for d in remote.get("domains") or []]
    if host_inputs(raw) and not _on_domains(urlsplit(filled).hostname or "", domains):
        raise UrlPolicyError(f"server {server}'s filled URL is on none of {', '.join(domains)}")
    return filled


def host_inputs(url: str) -> list[str]:
    """The inputs a server URL's host refers to, which whoever fills the URL holds to its domains: none for a URL with a
    fixed host."""
    m = _INPUT_REF.match(url)
    if m:
        return [m.group(1)]
    scheme = "https://"
    if url[: len(scheme)].lower() != scheme:
        return []
    host = re.split(r"[/?#]", url[len(scheme):], maxsplit=1)[0]
    return _INPUT_REF.findall(host)


def _default(spec: Mapping[str, Any]) -> str:
    d = spec.get("default")
    if d is None:
        return ""
    # A number's or a boolean's default goes in as its JSON (42, false); a string's without its quotes.
    return d if isinstance(d, str) else json.dumps(d)


def _matches(pattern: str, v: str) -> bool:
    try:
        return re.fullmatch(_from_re2(pattern), v) is not None
    except (re.error, ValueError):
        return False


def _from_re2(pattern: str) -> str:
    """A plan's RE2 pattern, as Go's regexp prints it or a developer writes it, in Python's syntax: \\z, \\x{...} and
    \\Q...\\E have no spelling of their own there."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c != "\\" or i + 1 == len(pattern):
            out.append(c)
            i += 1
            continue
        e = pattern[i + 1]
        if e == "z":
            out.append(r"\Z")
        elif e == "x" and pattern.startswith("{", i + 2) and (end := pattern.find("}", i + 3)) > 0:
            out.append(f"\\U{int(pattern[i + 3:end], 16):08x}")
            i = end + 1
            continue
        elif e == "Q":
            end = pattern.find(r"\E", i + 2)
            end = len(pattern) if end < 0 else end
            out.append(re.escape(pattern[i + 2:end]))
            i = end + 2
            continue
        else:
            out.append(c + e)
        i += 2
    return "".join(out)


def _https(url: str) -> bool:
    if _UNSAFE.search(url):
        return False
    try:
        u = urlsplit(url)
        u.port  # noqa: B018 - raises for a port that isn't one
    except ValueError:
        return False
    return u.scheme == "https" and bool(u.hostname) and "@" not in u.netloc


def _on_domains(host: str, domains: list[str]) -> bool:
    host = host.lower().removesuffix(".")
    return any(host == d or host.endswith("." + d) for d in domains)
