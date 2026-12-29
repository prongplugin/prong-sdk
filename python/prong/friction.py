"""Friction evidence: how a plugin's tools gave the agent trouble, by the arguments' shapes and how each call came back,
never what the arguments or results held. Telemetry makes it from each call instrument sees; the pieces are here for a
host that tallies its own calls. Not generated, and the same as the TypeScript and Go clients' (clients/testdata/
friction.json holds the cases all three are tested with).
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .reports import Attempt, Friction
from .session import PluginUse

__all__ = ["MAX_FRICTION", "FrictionCall", "FrictionLog", "argument_shape", "argument_values", "clean_message",
           "failure_message", "schema_mismatches", "schema_names"]

MAX_FRICTION = 16
"""The most entries Prong takes in one report."""

_MAX_FAILURES = 3
_MAX_SHAPE = 1024
_MAX_MESSAGE = 200
_MAX_MISMATCHES = 8
_SHAPE_DEPTH = 4

_KEY_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")


def _is_obj(v: Any) -> bool:
    return isinstance(v, Mapping)


def _list(v: Any) -> list[Any]:
    return list(v) if isinstance(v, (list, tuple)) else []


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _is_integer(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) or isinstance(v, float) and v.is_integer()


def _is_name(key: Any) -> bool:
    """Says a key may be named in evidence: a name as the schema's author would write one, not data. Prong refuses a
    run of six digits, and a phone number's seven in groups, so six digits anywhere is too many."""
    return isinstance(key, str) and bool(_KEY_NAME.fullmatch(key)) and sum(c in "0123456789" for c in key) < 6


def _utf16_len(s: str) -> int:
    # Lengths are counted as the TypeScript client counts them, so all three draw their limits at the same place.
    return len(s) + sum(1 for c in s if ord(c) > 0xFFFF)


def _resolve(schema: Any, root: Any, hops: int = 0) -> Mapping[str, Any] | None:
    if not _is_obj(schema):
        return None
    ref = schema.get("$ref")
    if not isinstance(ref, str):
        return schema
    if not ref.startswith("#/") or hops > 8:
        return None
    node = root
    for part in ref[2:].split("/"):
        node = node.get(part.replace("~1", "/").replace("~0", "~")) if _is_obj(node) else None
    return _resolve(node, root, hops + 1)


def _branches(s: Mapping[str, Any], root: Any) -> list[Mapping[str, Any]]:
    # A schema and the ones it's made of (allOf, anyOf, oneOf), whose properties it may declare.
    out = [s]
    for k in ("allOf", "anyOf", "oneOf"):
        for b in _list(s.get(k)):
            r = _resolve(b, root)
            if r is not None:
                out.append(r)
    return out


_MISSING = object()


def _declared(s: Mapping[str, Any] | None, root: Any, key: str) -> Any:
    if s is None:
        return _MISSING
    for b in _branches(s, root):
        props = b.get("properties")
        if _is_obj(props) and key in props:
            return props[key]
    return _MISSING


def _items_of(s: Mapping[str, Any] | None, root: Any) -> Any:
    if s is None:
        return None
    for b in _branches(s, root):
        if _is_obj(b.get("items")):
            return b["items"]
    return None


def _bucket(n: int) -> str:
    if n <= 1:
        return str(n)
    if n < 10:
        return "2-9"
    if n < 100:
        return "10-99"
    return "100+"


def _render(v: Any, schema: Any, root: Any, depth: int, most: int) -> str:
    if depth > most:
        return "..."
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if _is_number(v):
        return "integer" if _is_integer(v) else "number"
    if isinstance(v, str):
        return "string(0)" if v == "" else "string"
    s = _resolve(schema, root)
    if isinstance(v, (list, tuple)):
        head = f"array({_bucket(len(v))})"
        if not v:
            return head
        items = _items_of(s, root)
        shape: str | None = None
        for item in v[:20]:
            r = _render(item, items, root, depth + 1, most)
            if shape is None:
                shape = r
            elif r != shape:
                shape = "mixed"
                break
        return f"{head}<{shape}>"
    if not _is_obj(v):
        return "null"
    named: list[tuple[str, Any]] = []
    other = 0
    for key in v:
        d = _declared(s, root, key) if isinstance(key, str) and _is_name(key) else _MISSING
        if d is _MISSING:
            other += 1
        else:
            named.append((key, d))
    named.sort(key=lambda kv: kv[0])
    parts = [f"{k}:{_render(v[k], ks, root, depth + 1, most)}" for k, ks in named]
    if other:
        parts.append(f"+{min(other, 99)}")
    return "{" + ",".join(parts) + "}"


def argument_shape(args: Any, input_schema: Any = None) -> str:
    """The shape of a tool call's arguments, with no value in it: each value's type (string, with string(0) for an
    empty one, integer, number, boolean, null), an array's length in a bucket (0, 1, 2-9, 10-99, 100+) with its items'
    shape (mixed when they differ), and an object's keys, sorted, named only where input_schema (the tool's) declares
    them and they're names, any other only counted, as +n: a key that isn't the schema's may be data. Four levels at
    most, then "...", in at most 1024 characters.

        argument_shape({"lines": [{"sku": "A1", "qty": 2}], "x": 1}, schema)
        # "{lines:array(1)<{qty:integer,sku:string}>,+1}"
    """
    for most in range(_SHAPE_DEPTH, 0, -1):
        s = _render(args, input_schema, input_schema, 1, most)
        if len(s) <= _MAX_SHAPE:
            return s
    return "..."


def _type_is(v: Any, t: Any) -> bool:
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return _is_number(v) and _is_integer(v)
    if t == "number":
        return _is_number(v)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "null":
        return v is None
    if t == "array":
        return isinstance(v, (list, tuple))
    if t == "object":
        return _is_obj(v)
    return True


def _same(a: Any, b: Any, depth: int = 0) -> bool:
    """JSON equality: arrays in order, objects whatever their keys' order, and true never 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if _is_number(a) and _is_number(b):
        return bool(a == b)
    if a is None or isinstance(a, str):
        return type(a) is type(b) and a == b
    if depth > 32:
        return False
    if isinstance(a, (list, tuple)) or isinstance(b, (list, tuple)):
        return (isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)) and len(a) == len(b)
                and all(_same(x, y, depth + 1) for x, y in zip(a, b, strict=True)))
    if _is_obj(a) and _is_obj(b):
        return len(a) == len(b) and all(k in b and _same(a[k], b[k], depth + 1) for k in a)
    return False


def _pattern_allows(s: Mapping[str, Any], key: str) -> bool:
    patterns = s.get("patternProperties")
    if not _is_obj(patterns):
        return False
    for p in patterns:
        try:
            if re.search(p, key):
                return True
        except (re.error, TypeError):
            # A pattern this engine can't read: not ours to call the key wrong.
            return True
    return False


def _check(v: Any, schema: Any, root: Any, path: str, out: set[str], depth: int) -> None:
    if len(out) >= _MAX_MISMATCHES or depth > 16 or len(path) > 200:
        return
    s = _resolve(schema, root)
    if s is None:
        return
    at = path or "/"

    def add(rule: str, where: str = at) -> None:
        if len(out) < _MAX_MISMATCHES:
            out.add(f"{rule}:{where}")

    if "type" in s and s["type"] is not None:
        types = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_type_is(v, t) for t in types):
            add("type")
            return
    if isinstance(s.get("enum"), list) and not any(_same(e, v) for e in s["enum"]):
        add("enum")
    if "const" in s and not _same(s["const"], v):
        add("enum")
    if isinstance(v, str):
        n = len(v)
        if _is_number(s.get("minLength")) and n < s["minLength"]:
            add("minLength")
        if _is_number(s.get("maxLength")) and n > s["maxLength"]:
            add("maxLength")
    if _is_number(v):
        if ((_is_number(s.get("minimum")) and v < s["minimum"])
                or (_is_number(s.get("exclusiveMinimum")) and v <= s["exclusiveMinimum"])):
            add("minimum")
        if ((_is_number(s.get("maximum")) and v > s["maximum"])
                or (_is_number(s.get("exclusiveMaximum")) and v >= s["exclusiveMaximum"])):
            add("maximum")
    if isinstance(v, (list, tuple)):
        if _is_number(s.get("minItems")) and len(v) < s["minItems"]:
            add("minItems")
        if _is_number(s.get("maxItems")) and len(v) > s["maxItems"]:
            add("maxItems")
        if "items" in s:
            for item in v[:100]:
                _check(item, s["items"], root, f"{path}/[]", out, depth + 1)
    elif _is_obj(v):
        for r in _list(s.get("required")):
            if isinstance(r, str) and r not in v:
                add("required", f"{path}/{r}" if _is_name(r) and _declared(s, root, r) is not _MISSING else at)
        props = s.get("properties") if _is_obj(s.get("properties")) else {}
        for k, value in v.items():
            if k in props:
                if _is_name(k):
                    _check(value, props[k], root, f"{path}/{k}", out, depth + 1)
            elif s.get("additionalProperties") is False and not _pattern_allows(s, k):
                add("additional")
    for b in _list(s.get("allOf")):
        _check(v, b, root, path, out, depth + 1)
    for k in ("anyOf", "oneOf"):
        bs = _list(s.get(k))

        def fits(b: Any) -> bool:
            o: set[str] = set()
            _check(v, b, root, path, o, depth + 1)
            return not o

        if bs and not any(fits(b) for b in bs):
            add("anyOf")


def schema_mismatches(args: Any, input_schema: Any = None) -> list[str]:
    """Each rule of input_schema (the tool's) that the arguments break, and where by the schema's own keys, at most 8:
    required:/customer, type:/lines/[]/qty, enum:/status, additional:/ (a key the schema doesn't allow), minLength,
    maxLength, minimum, maximum, minItems, maxItems, anyOf. Not pattern or format, which are about a string's content.
    Empty when the arguments fit, or there's no schema."""
    out: set[str] = set()
    _check({} if args is None else args, input_schema, input_schema, "", out, 0)
    return sorted(out)


def schema_names(input_schema: Any) -> set[str]:
    """Every property name input_schema declares, at any depth: the names a message may quote."""
    out: set[str] = set()
    seen: set[int] = set()

    def walk(schema: Any, depth: int) -> None:
        s = _resolve(schema, input_schema)
        if s is None or id(s) in seen or depth > 8 or len(out) > 500:
            return
        seen.add(id(s))
        props = s.get("properties")
        if _is_obj(props):
            for k, sub in props.items():
                if isinstance(k, str) and _is_name(k):
                    out.add(k)
                walk(sub, depth + 1)
        if "items" in s:
            walk(s["items"], depth + 1)
        for k in ("allOf", "anyOf", "oneOf"):
            for b in _list(s.get(k)):
                walk(b, depth + 1)

    walk(input_schema, 0)
    return out


# The TypeScript client's \s, and so what its split and trim take as whitespace.
_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_SPACES = re.compile(f"[{_SPACE}]+")
_EMAIL = re.compile(f"[^{_SPACE}@<>()\\[\\],;:\"']+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+")
_COMMON_TLDS = "com|net|org|io|ai|app|dev|co|info|biz|xyz|gov|edu|me|us|uk|ca|au|de|fr|es|it|nl|se|ch|jp|in|eu|cloud|so|sh"
# Prong's fixed check's: a scheme's "//", a www. host, a dotted host with a path, or a bare host under a common TLD.
# ASCII, as the TypeScript client's has it: in Unicode, \b would take letters as word characters, and a case-blind
# match would take the Kelvin sign for k.
_URL = re.compile(
    f"\\b[a-z][a-z0-9+.-]*://[^{_SPACE}]|\\bwww\\.[a-z0-9-]+\\.[a-z]|\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.[a-z]{{2,}}/|"
    f"\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:{_COMMON_TLDS})(?:[^a-z0-9-]|$)",
    re.ASCII | re.IGNORECASE,
)
_HANDLE = re.compile(r"(^|[^A-Za-z0-9_@])@[A-Za-z0-9_]+")
# Spans already cleaned are held behind private-use characters, so no later rule reads into them.
_HELD = re.compile("\ue000([a-z]+)\ue001")
_HELD_ONLY = re.compile("\ue000[a-z]+\ue001")
_URL_LEAD = "(\"'[<"
_URL_END = ".,;:!?)\"']>"


def _letter_or_number(c: str) -> bool:
    return unicodedata.category(c)[0] in "LN"


def _digit(c: str) -> bool:
    return unicodedata.category(c) == "Nd"


def _word_char(c: str) -> bool:
    return _letter_or_number(c) or c in "_.:/\\+-"


def _digit_words(m: str) -> str:
    """Each run of letters, numbers and _.:/\\+- with a number in it becomes #."""
    out: list[str] = []
    i = 0
    while i < len(m):
        if not _word_char(m[i]):
            out.append(m[i])
            i += 1
            continue
        j = i
        while j < len(m) and _word_char(m[j]):
            j += 1
        run = m[i:j]
        out.append("#" if any(unicodedata.category(c)[0] == "N" for c in run) else run)
        i = j
    return "".join(out)


_QUOTES = {'"': ('"', True), "\u201c": ("\u201d", True), "\u2018": ("\u2019", False), "`": ("`", False),
           "'": ("'", False)}


def _quoted(m: str, replace: Any) -> str:
    """Each quoted span, in straight or curly double quotes, curly single quotes, backticks, or straight single quotes
    that aren't inside a word, replaced with what replace makes of what's inside."""
    out: list[str] = []
    i = 0
    while i < len(m):
        c = m[i]
        close = _QUOTES.get(c)
        if close is not None and not (c == "'" and i > 0 and _letter_or_number(m[i - 1])):
            end, newlines = close
            j = m.find(end, i + 1)
            if j >= 0 and (newlines or "\n" not in m[i + 1:j]) and not (
                    c == "'" and j + 1 < len(m) and _letter_or_number(m[j + 1])):
                out.append(replace(m[i + 1:j]))
                i = j + 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _held_key(i: int) -> str:
    s = ""
    while True:
        s = chr(97 + i % 26) + s
        i = i // 26 - 1
        if i < 0:
            return s


def _passes(m: str) -> bool:
    """Prong's own check of a friction message: no email address, URL, @handle or digit, and every quoted span "..."
    or a name."""
    if _EMAIL.search(m) or _URL.search(m) or _HANDLE.search(m) or any(_digit(c) for c in m):
        return False
    if m.count('"') % 2:
        return False
    return all(inner == "..." or _is_name(inner) for inner in re.findall(r'"([^"]*)"', m))


def argument_values(args: Any, names: Iterable[str] = ()) -> list[str] | None:
    """The strings in a call's arguments, its objects' keys among them but for those in names (the schema's), longest
    first, which a failure's message may echo: clean_message takes them out wherever they appear, quoted or not, and any
    16 characters in a row of them. None when the arguments hold more than it reads (200 strings, 20,000 characters,
    100 items in an array or object, 8 levels): a message could then echo what it didn't read, so has to be left
    out."""
    keep = set(names)
    out: dict[str, None] = {}
    chars = 0
    whole = True

    def add(s: str) -> None:
        nonlocal chars, whole
        t = s.strip(_SPACE)
        if _utf16_len(t) < 2 or t in out:
            return
        out[t] = None
        chars += _utf16_len(t)
        if len(out) > 200 or chars > 20_000:
            whole = False

    def walk(v: Any, depth: int) -> None:
        nonlocal whole
        if not whole:
            return
        if depth > 8:
            whole = False
        elif isinstance(v, str):
            add(v)
        elif isinstance(v, (list, tuple)):
            if len(v) > 100:
                whole = False
            else:
                for x in v:
                    walk(x, depth + 1)
        elif _is_obj(v):
            if len(v) > 100:
                whole = False
            else:
                for k, x in v.items():
                    # A map's keys can be data as much as its values.
                    if k not in keep:
                        add(str(k))
                    walk(x, depth + 1)

    walk(args, 0)
    return sorted(out, key=_utf16_len, reverse=True) if whole else None


# A long value may come back cut short, or only in part: any run this long of one is taken as the value.
_ECHO_RUN = 16


def _fold(s: str) -> str:
    # Lower case that keeps every offset: a character whose lower case is longer (Turkish dotted I) stays as it is,
    # so a match in the folded message is a match at the same place in the message.
    return "".join(low if len(low := c.lower()) == 1 else c for c in s)


def _echoes(m: str, values: list[str]) -> list[list[int]]:
    runs: set[str] = set()
    for v in values:
        lower = _fold(v)
        for i in range(len(lower) - _ECHO_RUN + 1):
            runs.add(lower[i:i + _ECHO_RUN])
    if not runs:
        return []
    lower = _fold(m)
    spans: list[list[int]] = []
    for i in range(len(lower) - _ECHO_RUN + 1):
        if lower[i:i + _ECHO_RUN] not in runs:
            continue
        if spans and spans[-1][1] >= i:
            spans[-1][1] = i + _ECHO_RUN
        else:
            spans.append([i, i + _ECHO_RUN])
    for span in spans:
        while span[0] < span[1] and m[span[0]] in _SPACE:
            span[0] += 1
        while span[1] > span[0] and m[span[1] - 1] in _SPACE:
            span[1] -= 1
    return spans


def _simple_fold(s: str) -> str:
    # Unicode's simple case folding, which a case-blind JavaScript match uses: one character for one, so offsets keep.
    # Python's re.IGNORECASE goes further (it takes dotless i for i).
    out = []
    for c in s:
        f = c.casefold()
        if len(f) != 1:
            f = c.lower() if len(c.lower()) == 1 else c
        out.append(f)
    return "".join(out)


def _take_out(m: str, v: str, hold: Any) -> str:
    # A short value is also part of many words: take it out only where it stands alone.
    alone = _utf16_len(v) < 4
    folded, value = _simple_fold(m), _simple_fold(v)
    out: list[str] = []
    pos = start = 0
    while (a := folded.find(value, pos)) >= 0:
        b = a + len(value)
        if alone and ((a > 0 and _letter_or_number(m[a - 1])) or (b < len(m) and _letter_or_number(m[b]))):
            pos = a + 1
            continue
        out.append(m[start:a])
        out.append(hold('"..."'))
        pos = start = b
    out.append(m[start:])
    return "".join(out)


def clean_message(message: str, names: Iterable[str] = (), values: Iterable[str] = ()) -> str | None:
    """A failure's message as it may leave the host, or None when it can't be made safe: each of values (the call's own
    strings, from argument_values) and each quoted span becomes "...", unless the span is one of names (the tool's name
    and its schema's keys); each word with an email address, a URL, an @handle or a digit becomes <email>, <url>,
    <handle> or #; whitespace runs become a space; and it's cut to 200 characters.

        clean_message("Invalid value 'jane@acme.com' for 'email': at most 50 characters", ["email"])
        # 'Invalid value "..." for "email": at most # characters'
    """
    known = {n for n in names if _is_name(n)}
    spans: list[str] = []

    def hold(span: str) -> str:
        spans.append(span)
        return f"\ue000{_held_key(len(spans) - 1)}\ue001"

    m = message[:4000].replace("\ue000", "").replace("\ue001", "")
    vs = list(values)
    for a, b in reversed(_echoes(m, vs)):
        m = m[:a] + hold('"..."') + m[b:]
    for v in vs:
        if v:
            m = _take_out(m, v, hold)

    def quote(inner: str) -> str:
        # A value already taken out, quoted: one span, not two.
        if _HELD_ONLY.fullmatch(inner):
            return inner
        return hold(f'"{inner}"' if inner in known else '"..."')

    m = _quoted(m, quote).replace('"', "")
    words = []
    for word in _SPACES.split(m):
        if "@" in word:
            word = _EMAIL.sub("<email>", word)
        if _URL.search(word):
            lead = len(word) - len(word.lstrip(_URL_LEAD))
            rest = word[lead:]
            end = len(rest) - len(rest.rstrip(_URL_END))
            word = f"{word[:lead]}<url>{rest[len(rest) - end:]}"
        words.append(word)
    m = _digit_words(_HANDLE.sub(r"\1<handle>", " ".join(words))).strip(_SPACE)

    def restore(found: re.Match[str]) -> str:
        i = 0
        for c in found.group(1):
            i = i * 26 + (ord(c) - 96)
        return spans[i - 1] if 0 < i <= len(spans) else ""

    m = _HELD.sub(restore, m)
    if len(m) > _MAX_MESSAGE:
        m = m[:_MAX_MESSAGE - 1] + "\u2026"
        if m.count('"') % 2:
            m = m[:m.rfind('"')] + "\u2026"
    return m if m and _passes(m) else None


def _not_json(constant: str) -> Any:
    # NaN and Infinity, which Python reads and JSON doesn't have.
    raise ValueError(constant)


def failure_message(result: Any = None, error: BaseException | None = None) -> str | None:
    """The message a failed call came back with, as the server wrote it: an is_error result's first text (its message
    or error, when the text is a JSON object), or a JSON-RPC error's. A timeout, a broken connection or a result's data
    has none. Clean it with clean_message before it goes anywhere."""
    if error is not None:
        if not any(c.__name__ in ("MCPError", "McpError") for c in type(error).__mro__):
            return None
        m = getattr(error, "message", None)
        if not isinstance(m, str):
            m = getattr(getattr(error, "error", None), "message", None)
        return m if isinstance(m, str) else None
    content = result.get("content") if isinstance(result, Mapping) else getattr(result, "content", None)
    text = None
    for c in _list(content):
        kind = c.get("type") if isinstance(c, Mapping) else getattr(c, "type", None)
        t = c.get("text") if isinstance(c, Mapping) else getattr(c, "text", None)
        if kind == "text" and isinstance(t, str):
            text = t.strip(_SPACE)
            break
    if not text:
        return None
    if not text.startswith(("{", "[")):
        return text
    try:
        j = json.loads(text, parse_constant=_not_json)
    except ValueError:
        return text
    if not isinstance(j, dict):
        return None
    e = j.get("error")
    m = j.get("message")
    if m is None:
        m = e.get("message") if isinstance(e, dict) else e
    return m if isinstance(m, str) else None


@dataclass(frozen=True)
class FrictionCall:
    """One call as FrictionLog takes it: what was sent, and how it came back.

    server is the plan's key for the tool's server, and tool its name. args are the call's arguments: FrictionLog reads
    their shape as it's called, and keeps none of them. input_schema is the tool's, from tools/list, if the host has
    it. message is a failure's message, as failure_message gives it; FrictionLog cleans it, or leaves it out.
    """

    server: str
    tool: str
    args: Any
    ok: bool
    input_schema: Any = None
    error_code: str | int | None = None
    message: str | None = None


_CODE = re.compile(r"-?[A-Za-z0-9][A-Za-z0-9._:/-]*")


@dataclass
class _Plugin:
    use: PluginUse
    pending: dict[tuple[str, str], list[Attempt]] = field(default_factory=dict)
    entries: list[Friction] = field(default_factory=list)


def _copy(f: Friction) -> Friction:
    return {**f, "attempts": [{**a, **({"mismatch": list(a["mismatch"])} if "mismatch" in a else {})}
                              for a in f["attempts"]]}  # type: ignore[typeddict-item]


class FrictionLog:
    """Collects one session's friction evidence, per plugin, from the calls it's told of: a tool whose calls failed and
    then, later in the session, worked (recovered), and a call whose arguments the tool's input schema rejects
    (offSchema). It keeps each call's shape, code, cleaned message and mismatches, never its arguments or result.
    Telemetry keeps one per session for you. messages=False leaves failures' messages out, cleaned or not."""

    def __init__(self, *, messages: bool = True) -> None:
        self._plugins: dict[str, _Plugin] = {}
        self._messages = messages

    def call(self, use: PluginUse, call: FrictionCall) -> None:
        """Records a call to a plugin's tool that reached its server: one the host stopped itself isn't the plugin's."""
        p = self._plugin(use)
        args = {} if call.args is None else call.args
        attempt: Attempt = {"shape": argument_shape(args, call.input_schema)}
        mismatch = [] if call.input_schema is None else schema_mismatches(args, call.input_schema)
        key = (call.server, call.tool)
        failures = p.pending.get(key, [])
        if not call.ok:
            attempt["failed"] = True
            c = "" if call.error_code is None else str(call.error_code)
            if len(c) <= 64 and _CODE.fullmatch(c):
                attempt["errorCode"] = c
            names = set() if call.input_schema is None else schema_names(call.input_schema)
            values = argument_values(args, names) if self._messages and call.message else None
            m = clean_message(call.message, [call.tool, *names], values) if values is not None and call.message else None
            if m:
                attempt["message"] = m
        if mismatch:
            attempt["mismatch"] = mismatch
        if not call.ok:
            # The first failure is what the description led to, and the last ones what came nearest.
            if len(failures) == _MAX_FAILURES:
                del failures[1]
            failures.append(attempt)
            p.pending[key] = failures
            return
        p.pending.pop(key, None)
        if failures:
            self._add(p, {"server": call.server, "tool": call.tool, "kind": "recovered",
                          "attempts": [*failures, attempt]})
        elif mismatch:
            self._add(p, {"server": call.server, "tool": call.tool, "kind": "offSchema", "attempts": [attempt]})

    def friction(self, use: PluginUse) -> list[Friction]:
        """A plugin's evidence so far, at most MAX_FRICTION entries, each once, for its install alone. A failure the
        schema rejects that nothing recovered from is there as offSchema."""
        p = self._plugins.get(use.name)
        if p is None or p.use.install_id != use.install_id or p.use.seq != use.seq:
            return []
        out = list(p.entries)
        for (server, tool), failures in p.pending.items():
            for a in failures:
                if "mismatch" not in a:
                    continue
                f: Friction = {"server": server, "tool": tool, "kind": "offSchema", "attempts": [a]}
                if len(out) < MAX_FRICTION and f not in out:
                    out.append(f)
        return [_copy(f) for f in out]

    def __len__(self) -> int:
        """How many entries the log holds, across plugins, not counting failures nothing recovered from yet."""
        return sum(len(p.entries) for p in self._plugins.values())

    def _add(self, p: _Plugin, f: Friction) -> None:
        if len(p.entries) < MAX_FRICTION and f not in p.entries:
            p.entries.append(f)

    def _plugin(self, use: PluginUse) -> _Plugin:
        p = self._plugins.get(use.name)
        if p is not None and p.use.install_id == use.install_id and p.use.seq == use.seq:
            return p
        # A new install of the plugin starts its evidence again, as the tally starts its counts.
        fresh = _Plugin(PluginUse(use.name, use.seq, use.install_id))
        self._plugins[use.name] = fresh
        return fresh
