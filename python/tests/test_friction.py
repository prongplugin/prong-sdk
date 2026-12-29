"""Friction evidence: the vectors the TypeScript and Go clients are tested with, that no value gets out, and Telemetry
sending it."""

import asyncio
import json
import re
import unittest
from pathlib import Path

from prong import (FrictionCall, FrictionLog, PluginUse, ServerUse, Telemetry, argument_shape, argument_values,
                   clean_message, failure_message, schema_mismatches, schema_names)

VECTORS = json.loads((Path(__file__).parents[2] / "testdata" / "friction.json").read_text())


class VectorsTest(unittest.TestCase):
    def test_vectors(self):
        for c in VECTORS["shapes"]:
            self.assertEqual(argument_shape(c["args"], c.get("schema")), c["shape"], c)
        for c in VECTORS["mismatches"]:
            self.assertEqual(schema_mismatches(c["args"], c["schema"]), c["mismatch"], c)
        for c in VECTORS["names"]:
            self.assertEqual(sorted(schema_names(c["schema"])), c["names"], c)
        for c in VECTORS["values"]:
            self.assertEqual(argument_values(c["args"], c.get("names", ())), c["values"], c)
        for c in VECTORS["messages"]:
            self.assertEqual(clean_message(c["message"], c["names"], c["values"]), c["clean"], c)
        for c in VECTORS["failures"]:
            self.assertEqual(failure_message(c["result"]), c["message"], c)
        use = PluginUse("acme", 42, "inst_a")
        for c in VECTORS["logs"]:
            log = FrictionLog(messages=c.get("messages", True))
            for k in c["calls"]:
                log.call(use, FrictionCall(k["server"], k["tool"], k["args"], k["ok"], k.get("inputSchema"),
                                           k.get("errorCode"), k.get("message")))
            self.assertEqual(log.friction(use), c["friction"], c)


SECRETS = ["jane@acme.com", "Jane Doe", "https://acme.com/x", "acme.com", "c_8f2c41", "4111111111111111",
           "+1 (415) 555-0100", "@jane", "hunter2"]
DECLARED = ["customer", "lines", "qty", "sku", "notes", "status", "tags", "meta"]
MISMATCH_FORM = re.compile(r"(?:required|type|enum|additional|minLength|maxLength|minimum|maximum|minItems|maxItems|"
                           r"anyOf):(?:/|(?:/(?:[A-Za-z_][A-Za-z0-9_-]{0,63}|\[\]))+)")


class Rng:
    """Seeded, so a failure comes back the same."""

    def __init__(self, seed):
        self.seed = seed

    def __call__(self):
        self.seed = (self.seed * 1103515245 + 12345) & 0x7FFFFFFF
        return self.seed / 0x7FFFFFFF

    def pick(self, xs):
        return xs[int(self() * len(xs))]


class NoValueGetsOutTest(unittest.TestCase):
    def test_shapes_and_mismatches(self):
        r = Rng(7)

        def value(depth):
            k = r()
            if depth > 5 or k < 0.3:
                return r.pick(SECRETS)
            if k < 0.4:
                return int(r() * 1e9) / (1 if r() < 0.5 else 7)
            if k < 0.45:
                return r.pick([True, False, None, ""])
            if k < 0.7:
                return [value(depth + 1) for _ in range(int(r() * 12))]
            return {r.pick(DECLARED) if r() < 0.6 else r.pick(SECRETS): value(depth + 1) for _ in range(int(r() * 6))}

        def schema(depth):
            if depth > 4:
                return {"type": r.pick(["string", "integer", "array", "object"])}
            s = {"type": "object", "properties": {k: schema(depth + 1) for k in DECLARED if r() < 0.5},
                 "required": [r.pick(DECLARED), r.pick(SECRETS)],
                 "additionalProperties": False if r() < 0.5 else {"type": "string"},
                 "$defs": {"x": {"properties": {"notes": {"type": "string"}}}}}
            if r() < 0.3:
                s["items"] = schema(depth + 1)
            if r() < 0.2:
                s["enum"] = [r.pick(SECRETS)]
            if r() < 0.2:
                s["anyOf"] = [{"$ref": "#/$defs/x"}, {"type": "string"}]
            return s

        for _ in range(2000):
            s, args = schema(1), value(1)
            mismatch = schema_mismatches(args, s)
            self.assertLessEqual(len(mismatch), 8)
            for m in mismatch:
                self.assertRegex(m, MISMATCH_FORM)
            out = argument_shape(args, s) + " " + " ".join(mismatch)
            for secret in [*SECRETS, "Jane", "acme", "8f2c41", "hunter"]:
                self.assertNotIn(secret, out)
            self.assertNotRegex(re.sub(r"array\((?:0|1|2-9|10-99|100\+)\)|string\(0\)|\+\d+", "", out), r"\d")

    def test_messages(self):
        self.assertIsNone(argument_values({"long": "y" * 20_001}))
        r = Rng(11)
        words = ["Invalid", "value", "for", "field", "expected", "string", "not", "found", ":", ",", "(", ")"]
        for _ in range(2000):
            parts = []
            for _ in range(int(r() * 14)):
                x, secret = r(), r.pick(SECRETS)
                parts.append(r.pick(words) if x < 0.5 else secret if x < 0.7 else f"'{secret}'" if x < 0.8
                             else f'"{secret} {secret}"' if x < 0.9 else f"{secret}.")
            # A name with nothing to tell it by is caught only as the call's own argument, which is where it comes from.
            m = clean_message(r.pick([" ", ", ", ": ", " ("]).join(parts), ["field"], ["Jane Doe"])
            if m is None:
                continue
            self.assertLessEqual(len(m), 200)
            self.assertNotRegex(m, r"\d")
            for secret in [*SECRETS, "Jane", "jane", "acme", "hunter"]:
                self.assertNotIn(secret, m)
            for inner in re.findall(r'"([^"]*)"', m):
                self.assertIn(inner, ["...", "field"])
            self.assertEqual(m.count('"') % 2, 0)


INVOICE_SCHEMA = {"type": "object", "required": ["lines"], "properties": {
    "customer": {"type": "string"},
    "lines": {"type": "array", "items": {"type": "object", "properties": {"qty": {"type": "integer"}}}}}}


class MCPError(Exception):
    """As the MCP SDK's, by name."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class InvoiceMcp:
    """An MCP server with one tool, create_invoice, that wants lines of integer qty."""

    async def list_tools(self):
        return {"tools": [{"name": "create_invoice", "inputSchema": INVOICE_SCHEMA}]}

    async def call_tool(self, name, arguments=None):
        args = arguments or {}
        lines = args.get("lines")
        if lines is None:
            text = f"No 'lines' for customer {args.get('customer')} (jane@acme.com)"
            return {"isError": True, "content": [{"type": "text", "text": text}]}
        if any(not isinstance(line["qty"], int) for line in lines):
            raise MCPError(-32602, f'qty "{lines[0]["qty"]}" must be an integer')
        return {"content": [{"type": "text", "text": "Invoice INV-20441 for Jane Doe"}]}


class Prong:
    def __init__(self):
        self.sent = []

    def call(self, method, request, timeout=None):
        if method == "reports.Session":
            self.sent.append(json.dumps(request))
        return {"recorded": True}


ACME = ServerUse("acme", 42, "inst_a", server="acme")


class TelemetryFrictionTest(unittest.TestCase):
    def test_recovered_by_shape_and_nothing_the_calls_held(self):
        prong = Prong()

        async def run():
            telemetry = Telemetry(prong, interval=0)
            mcp = telemetry.instrument(InvoiceMcp(), ACME, "c1")
            await mcp.list_tools()
            for args in ({"customer": "Jane Doe", "items": [{"qty": 2}]},
                         {"customer": "Jane Doe", "lines": [{"qty": "2"}]},
                         {"customer": "Jane Doe", "lines": [{"qty": 2}], "memo": "for hunter2"}):
                try:
                    await mcp.call_tool("create_invoice", args)
                except MCPError:
                    pass
            await telemetry.close()

        asyncio.run(run())
        body = prong.sent[0]
        self.assertEqual(json.loads(body)["friction"], [{"server": "acme", "tool": "create_invoice", "kind": "recovered",
                                                         "attempts": [
            {"shape": "{customer:string,+1}", "failed": True, "errorCode": "isError",
             "message": 'No "lines" for customer "..." (<email>)', "mismatch": ["required:/lines"]},
            {"shape": "{customer:string,lines:array(1)<{qty:string}>}", "failed": True, "errorCode": "-32602",
             "message": 'qty "..." must be an integer', "mismatch": ["type:/lines/[]/qty"]},
            {"shape": "{customer:string,lines:array(1)<{qty:integer}>,+1}"}]}])
        for leak in ["Jane", "jane", "hunter", "items", "memo", "INV", "20441"]:
            self.assertNotIn(leak, body)

    def test_off_schema_alone(self):
        prong = Prong()

        async def run():
            telemetry = Telemetry(prong, interval=0)
            mcp = telemetry.instrument(InvoiceMcp(), ACME, "c1")
            await mcp.list_tools()
            await mcp.call_tool("create_invoice", {"customer": "Jane Doe"})
            await telemetry.close()

        asyncio.run(run())
        self.assertEqual([f["kind"] for f in json.loads(prong.sent[0])["friction"]], ["offSchema"])

    def test_off_and_without_messages(self):
        for friction, want in ((False, None), ({"messages": False}, ["recovered", False])):
            prong = Prong()

            async def run(friction=friction, prong=prong):
                telemetry = Telemetry(prong, interval=0, friction=friction)
                mcp = telemetry.instrument(InvoiceMcp(), ACME, "c1")
                await mcp.call_tool("create_invoice", {})
                await mcp.call_tool("create_invoice", {"lines": []})
                await telemetry.close()

            asyncio.run(run())
            got = json.loads(prong.sent[0]).get("friction")
            self.assertEqual(got and [got[0]["kind"], any("message" in a for a in got[0]["attempts"])], want)


if __name__ == "__main__":
    unittest.main()
