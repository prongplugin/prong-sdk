"""The session report's host side: a tally the host keeps as it calls each plugin's tools, the rubric for the agent's
model with the tally after it, and the reports to send, from the model's answer or with the counts alone. Not
generated.

    tally = SessionTally()
    tally.call(use, "acme", "search_contacts", ok=True, latency_ms=120)
    for report in tally.counts("c_1:1", ended_at):
        prong.reports.session(report)
    # Or, with your model's judgement:
    answer = my_model(conversation, tally.prompt())
    if check := tally.check_prompt(answer):
        answer = tally.checked(answer, my_model(check))  # the texts alone, without the conversation
    for report in tally.reports("c_1:1", ended_at, answer):
        prong.reports.session(report)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .reports import SessionRequest, ToolCalls
from .rubric import JUDGEMENT_SCHEMA, RUBRIC, RUBRIC_VERSION, TEXT_CHECK, TEXT_CHECK_SCHEMA

__all__ = ["JUDGEMENT_SCHEMA", "LATENCY_BOUNDS_MS", "MAX_TOOLS", "MAX_TOOL_CALLS", "RUBRIC", "RUBRIC_VERSION",
           "TEXT_CHECK", "TEXT_CHECK_SCHEMA",
           "CallResult", "PluginUse", "SessionTally", "latency_bucket", "new_user_salt", "user_hash"]

# What Prong takes in one report: more tools, or more calls to one, and the plugin gets no report.
MAX_TOOLS = 64
MAX_TOOL_CALLS = 10000

_MAX = {"missing": 200, "review": 200, "note": 300}
# What a report calls each text.
_FIELD = {"note": "narrative"}
_TAGS = frozenset(
    JUDGEMENT_SCHEMA["properties"]["plugins"]["items"]["properties"]["tools"]["items"]["properties"]["tags"]["items"]["enum"]
)
_CODE = re.compile(r"-?[A-Za-z0-9][A-Za-z0-9._:/-]*")
# The most Prong takes per call: a bigger result counts as this much.
_MAX_RESULT_BYTES = 128 << 20
# The longest Prong takes per call: a slower one counts as this long.
_MAX_LATENCY_MS = 3_600_000
_OUTCOMES = {"done", "partly", "notDone", "notApplicable"}
_MIN_SALT = 16

LATENCY_BOUNDS_MS = (100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000)
"""The upper bounds of a tool's latencyBuckets but the last, in ms: a call as long as a bound counts in its bucket, and
one slower than all of them in the tenth."""


def _stars(v: Any) -> bool:
    return type(v) is int and 1 <= v <= 5


def latency_bucket(ms: float) -> int:
    """The index in latencyBuckets of a call that took ms: the first of LATENCY_BOUNDS_MS it is at most, else 9."""
    for i, bound in enumerate(LATENCY_BOUNDS_MS):
        if ms <= bound:
            return i
    return len(LATENCY_BOUNDS_MS)


def user_hash(salt: str, user_id: str) -> str:
    """A user de-identified for Prong, as reports carry it: the first 22 characters of
    base64url(HMAC-SHA256(salt, user_id)), unpadded. user_id is your agent's own stable id for the user, and salt the
    secret from new_user_salt, at least 16 characters. Telemetry does it for you."""
    if len(salt) < _MIN_SALT:
        raise ValueError(f"A user salt is at least {_MIN_SALT} characters: make one with new_user_salt()")
    if not user_id:
        raise ValueError("A user's id can't be empty")
    digest = hmac.new(salt.encode("utf-8"), user_id.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")[:22]


def new_user_salt() -> str:
    """A new secret for user_hash: 32 random bytes, base64url unpadded. Make it once, store it like a secret and never
    rotate it: a new salt makes every user new to Prong, which restarts their retention."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class PluginUse:
    """A plugin installed through Prong, as the host knows it: the plan's name, release and installId.

    user is your agent's own stable id for the user the plugin was installed for. Send it to count people across
    reinstalls and devices; without it each install counts as a user of its own. Telemetry sends only its user_hash,
    never the id itself.
    """

    name: str
    seq: int
    install_id: str
    user: str | None = field(default=None, kw_only=True)


@dataclass(frozen=True)
class CallResult:
    """How one call to a tool went, as SessionTally.call takes it.

    ok is False for a protocol error or a result with isError; error_code is the error's code, never its message.
    result_bytes is the result's size as the server sent it, in bytes of UTF-8 JSON; latency_ms is how long the call
    took, from sending it to its answer. Leave either out where you don't know it.
    """

    ok: bool
    error_code: str | int | None = None
    result_bytes: int | None = None
    latency_ms: float | None = None


@dataclass
class _Used:
    use: PluginUse
    tools: dict[tuple[str, str], ToolCalls] = field(default_factory=dict)


class SessionTally:
    """Counts one session's calls to Prong plugins' tools, as the host makes them. Record a call only once it was sent
    to the server: a call the host stopped itself (sign-in needed, arguments it refused) isn't the plugin's doing. A
    plugin is one install in a session: if its install changes partway (reinstalled, or updated to a new release), the
    tally keeps only the calls to the latest."""

    def __init__(self) -> None:
        self._used: dict[str, _Used] = {}

    def use(self, use: PluginUse) -> None:
        """Records that the session used a plugin, with or without a call: a skills-only plugin has none."""
        self._entry(use)

    def call(
        self,
        use: PluginUse,
        server: str,
        tool: str,
        ok: bool,
        error_code: str | int | None = None,
        result_bytes: int | None = None,
        latency_ms: float | None = None,
    ) -> None:
        """Records one call to a tool on a server of the plugin, by the plan's server key. ok is False for a protocol
        error or a result with isError; error_code is the error's code, never its message. result_bytes is the result's
        size as the server sent it, in bytes of UTF-8 JSON, before the host cut it down for the model: how much the
        call pulls into an agent's context. Leave it out for a call with no result, such as a protocol error.
        latency_ms is how long the call took, from sending it to its answer; leave it out if you don't time calls."""
        u = self._entry(use)
        t = u.tools.setdefault((server, tool), {"server": server, "tool": tool, "calls": 0, "failed": 0})
        t["calls"] += 1
        if type(result_bytes) is int and result_bytes > 0:
            t["resultBytes"] = t.get("resultBytes", 0) + min(result_bytes, _MAX_RESULT_BYTES)
        if isinstance(latency_ms, (int, float)) and not isinstance(latency_ms, bool) and 0 <= latency_ms < float("inf"):
            if latency_ms > 0:
                t["latencyMs"] = t.get("latencyMs", 0) + min(round(latency_ms), _MAX_LATENCY_MS)
            buckets = t.setdefault("latencyBuckets", [0] * (len(LATENCY_BOUNDS_MS) + 1))
            buckets[latency_bucket(min(latency_ms, _MAX_LATENCY_MS))] += 1
        if ok:
            return
        t["failed"] += 1
        code = "" if error_code is None else str(error_code)
        codes = t.get("errorCodes", [])
        if len(code) <= 64 and _CODE.fullmatch(code) and code not in codes and len(codes) < 8:
            t["errorCodes"] = [*codes, code]

    def _entry(self, use: PluginUse) -> _Used:
        u = self._used.get(use.name)
        # The user doesn't make an install: a use that leaves it out is still the same install's.
        if u is not None and (u.use.seq, u.use.install_id) == (use.seq, use.install_id):
            if use.user is not None and use.user != u.use.user:
                u.use = PluginUse(use.name, use.seq, use.install_id, user=use.user)
            return u
        # A new install of a plugin already in the tally: its calls start again, under the new install.
        self._used.pop(use.name, None)
        fresh = _Used(use)
        self._used[use.name] = fresh
        return fresh

    @property
    def plugins(self) -> list[PluginUse]:
        """What the session used."""
        return [u.use for u in self._used.values()]

    def prompt(self) -> str:
        """The rubric with JUDGEMENT_SCHEMA and the host's counts after it, for the agent's model. The schema is in the
        text so that you needn't set it as the call's output format, which clears some providers' prompt caches."""
        lines = [*_with_schema(RUBRIC, JUDGEMENT_SCHEMA), "## The plugins", ""]
        for u in self._used.values():
            lines.append(f"- {u.use.name}{'' if u.tools else ': no tool calls'}")
            for t in u.tools.values():
                lines.append(f"  - server {t['server']}, tool {t['tool']}: {t['calls']} calls, {t['failed']} failed")
        return "\n".join(lines) + "\n"

    def check_prompt(self, answer: dict[str, Any] | str) -> str | None:
        """Asks whether the answer's texts may be sent: a second call to a model, given this alone and nothing of the
        session, so it can tell a text that needs the session to make sense. None when there are no texts to check."""
        written = []
        for p in _parsed(answer)["plugins"]:
            u = self._used.get(p.get("name")) if isinstance(p, dict) else None
            texts = {f: p[f].strip() for f in _MAX if isinstance(p.get(f), str) and p[f].strip()} if u else {}
            if u and texts:
                written.append({"name": p["name"], "tools": [t["tool"] for t in u.tools.values()], **texts})
        if not written:
            return None
        return "\n".join([*_with_schema(TEXT_CHECK, TEXT_CHECK_SCHEMA), "## The texts", "",
                          json.dumps(written, indent=2, ensure_ascii=False), ""])

    def checked(self, answer: dict[str, Any] | str, check: dict[str, Any] | str | None) -> dict[str, Any]:
        """The answer without the texts the check didn't say to keep: all of them, when it gave no answer."""
        try:
            verdicts = [] if check is None else [v for v in _parsed(check)["plugins"] if isinstance(v, dict)]
        except ValueError:
            verdicts = []
        out = []
        for p in _parsed(answer)["plugins"]:
            if not isinstance(p, dict):
                continue
            said = [v for v in verdicts if v.get("name") == p.get("name")]
            keep = said[0] if len(said) == 1 else {}
            out.append({**p, **{f: p.get(f, "") if keep.get(f) == "keep" else "" for f in _MAX}})
        return {"plugins": out}

    def reports(self, session_id: str, ended_at: datetime, answer: dict[str, Any] | str) -> list[SessionRequest]:
        """Turns the model's answer (JSON, or its parse) into one report per plugin it judged, to send with
        reports.session. Gets no report: a plugin the model left out or judged outside the rubric (an unknown outcome,
        or no whole stars from 1 to 5 on an outcome that needs them), and one whose tally is more than Prong takes
        (MAX_TOOLS, MAX_TOOL_CALLS). One the task wasn't for (notApplicable) carries only the host's counts and any
        review. A tool rating outside the rubric, and a text too long for Prong, are left out rather than changed. The
        reports are copies: later calls don't change them."""
        ended = _utc(ended_at)
        judged = {p.get("name"): p for p in _parsed(answer)["plugins"] if isinstance(p, dict)}
        out: list[SessionRequest] = []
        for u in self._used.values():
            j = judged.get(u.use.name)
            if j is None or j.get("outcome") not in _OUTCOMES or _too_much(u):
                continue
            applicable = j["outcome"] != "notApplicable"
            stars = j.get("stars")
            if applicable and not _stars(stars):
                continue
            judgement: dict[str, Any] = {"outcome": j["outcome"]}
            if applicable:
                judgement["stars"] = stars
            for name, limit in _MAX.items():
                if name == "missing" and not applicable:
                    continue
                v = j.get(name)
                v = v.strip() if isinstance(v, str) else ""
                if v and len(v) <= limit:
                    judgement[_FIELD.get(name, name)] = v
            rated: dict[tuple[str, str], dict[str, Any]] = {}
            for t in j.get("tools", []) if applicable else []:
                if not isinstance(t, dict):
                    continue
                key = (t.get("server"), t.get("tool"))
                if _stars(t.get("stars")) and key in u.tools and key not in rated:
                    rated[key] = {"server": key[0], "tool": key[1], "stars": t["stars"]}
                    said = t.get("tags")
                    tags = [x for x in dict.fromkeys(said) if x in _TAGS] if _strings(said) else []
                    if tags:
                        rated[key]["tags"] = tags
            if rated:
                judgement["tools"] = list(rated.values())
            report = _counted(session_id, ended, u)
            report["rubric"] = RUBRIC_VERSION
            report["judgement"] = judgement  # type: ignore[typeddict-item]
            out.append(report)
        return out

    def counts(self, session_id: str, ended_at: datetime) -> list[SessionRequest]:
        """One report per plugin the session used with the host's counts alone, for an agent that doesn't ask its
        model: Prong adds them to each plugin's totals, with no stars. Gets no report: a plugin whose tally is more than
        Prong takes (MAX_TOOLS, MAX_TOOL_CALLS). The reports are copies: later calls don't change them."""
        ended = _utc(ended_at)
        return [_counted(session_id, ended, u) for u in self._used.values() if not _too_much(u)]


def _with_schema(prompt: str, schema: dict[str, Any]) -> list[str]:
    return [prompt, "## The schema", "", json.dumps(schema, separators=(",", ":")), ""]


def _strings(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _parsed(answer: dict[str, Any] | str) -> dict[str, Any]:
    """A model's answer: JSON, perhaps with a fence or a few words around it, or its parse."""
    v = json.loads(answer[answer.find("{") : answer.rfind("}") + 1]) if isinstance(answer, str) else answer
    if not isinstance(v, dict) or not isinstance(v.get("plugins"), list):
        raise ValueError("The model's answer has no plugins")
    return v


def _utc(ended_at: datetime) -> str:
    if ended_at.tzinfo is None:
        raise ValueError("ended_at needs a time zone")
    return ended_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _too_much(u: _Used) -> bool:
    return len(u.tools) > MAX_TOOLS or any(t["calls"] > MAX_TOOL_CALLS for t in u.tools.values())


def _counted(session_id: str, ended: str, u: _Used) -> SessionRequest:
    calls = []
    for t in u.tools.values():
        c = dict(t)
        for copied in ("errorCodes", "latencyBuckets"):
            if copied in t:
                c[copied] = list(t[copied])
        calls.append(c)
    return {
        "sessionId": session_id,
        "endedAt": ended,
        "installId": u.use.install_id,
        "name": u.use.name,
        "seq": u.use.seq,
        "calls": calls,  # type: ignore[typeddict-item]
    }
