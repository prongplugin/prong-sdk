"""Telemetry counting an MCP client's calls into sessions that end on their own, and the outbox sending their reports."""

import asyncio
import json
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from prong import (MemoryOutboxStore, RpcError, ServerUse, Telemetry, connect_outcome, install_request, new_user_salt,
                   user_hash)

ACME = ServerUse("acme", 42, "inst_a", server="acme")
NOTES = ServerUse("notes", 3, "inst_n", server="notes")
START = datetime(2026, 12, 15, 10, tzinfo=timezone.utc).timestamp()


class MCPError(Exception):
    """As the MCP SDK's, by name."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class McpError(Exception):
    """As mcp 1's, by name, with its code on its ErrorData."""

    def __init__(self, code, message):
        super().__init__(message)
        self.error = SimpleNamespace(code=code, message=message)


class OAuthFlowError(Exception):
    """As the MCP SDK's, by name."""


class Prong:
    """Prong's client, answering from answers (then success), and keeping what each call sent."""

    def __init__(self, answers=()):
        self.answers = list(answers)
        self.sent = []

    def call(self, method, request, timeout=None):
        self.sent.append((method, json.dumps(request)))
        if self.answers and (reason := self.answers.pop(0)):
            raise RpcError("no", "client", reason, 400)
        return {"recorded": True}

    def sessions(self):
        return [json.loads(body) for method, body in self.sent if method == "reports.Session"]


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now


class FakeMcp:
    """An MCP client session whose call_tool does what each call's arguments say, taking a tenth of a second unless
    they say how many."""

    def __init__(self, clock):
        self.clock = clock

    def server_name(self):
        return "fake"

    async def call_tool(self, name, arguments=None, read_timeout_seconds=None):
        self.clock.now += (arguments or {}).get("takes", 0.1)
        behave = (arguments or {}).get("behave")
        if isinstance(behave, BaseException):
            raise behave
        if behave == "isError":
            return {"isError": True, "content": [{"type": "text", "text": "jane@example.com not found"}]}
        if behave == "isError object":
            # As mcp 1's CallToolResult.
            return SimpleNamespace(isError=True, content=[])
        return {"content": [{"type": "text", "text": "Jane Doe, jane@example.com"}]}


def setup(answers=(), store=None, **options):
    clock = Clock()
    prong = Prong(answers)
    events = []
    store = store or MemoryOutboxStore(now=clock)
    telemetry = Telemetry(prong, store=store, log=events.append, interval=0, now=clock, **options)
    return clock, prong, telemetry, store, events


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")


class TelemetryTest(unittest.TestCase):
    def test_instrument_counts_each_call_as_the_plugins_and_sends_no_arguments_or_results(self):
        async def run():
            clock, prong, telemetry, _, _ = setup()
            mcp = telemetry.instrument(FakeMcp(clock), ACME, "c1")
            self.assertEqual(mcp.server_name(), "fake")
            result = await mcp.call_tool("search", {"query": "Jane Doe", "behave": "ok"})
            self.assertIn("Jane Doe", json.dumps(result))
            await mcp.call_tool("search", arguments={"behave": "isError"})
            await mcp.call_tool("search", {"behave": "isError object"})
            for error in (MCPError(-32602, "user jane not found"), TimeoutError("slow"),
                          MCPError(-32001, "Request timed out"), ConnectionError("fetch failed"),
                          McpError(-32603, "internal"), McpError(-32001, "Request timed out"),
                          # The host's: a sign-in the server asked for, and the host's own cancel.
                          OAuthFlowError("Unauthorized"), asyncio.CancelledError()):
                with self.assertRaises(type(error)):
                    await mcp.call_tool("update", {"behave": error})

            await telemetry.session("c1").end()
            await telemetry.tick()
            [report] = prong.sessions()
            self.assertEqual(report, {
                "sessionId": report["sessionId"],
                "endedAt": iso(clock.now),
                "installId": "inst_a",
                "name": "acme",
                "seq": 42,
                "calls": [
                    {"server": "acme", "tool": "search", "calls": 3, "failed": 2, "errorCodes": ["isError"],
                     "resultBytes": report["calls"][0]["resultBytes"], "latencyMs": 300,
                     "latencyBuckets": [3, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
                    {"server": "acme", "tool": "update", "calls": 6, "failed": 6,
                     "errorCodes": ["-32602", "timeout", "-32603"], "latencyMs": 600,
                     "latencyBuckets": [6, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
                ],
            })
            body = next(b for m, b in prong.sent if m == "reports.Session")
            for leak in ("Jane", "jane", "not found", "fetch failed", "behave"):
                self.assertNotIn(leak, body)

        asyncio.run(run())

    def test_a_user_goes_only_as_its_hash_and_timed_calls_fill_latency_buckets(self):
        async def run():
            salt = new_user_salt()
            clock, prong, telemetry, _, _ = setup(user_salt=salt)
            use = ServerUse("acme", 42, "inst_a", server="acme", user="jane@example.com")
            mcp = telemetry.instrument(FakeMcp(clock), use, "c1")
            await mcp.call_tool("search", {"takes": 0.05})
            await mcp.call_tool("search", {"takes": 3})
            await telemetry.report_install({"plugin": "acme", "seq": 42, "installId": "inst_a", "servers": {"acme": {}}},
                                           {"outcome": "installed"}, user="jane@example.com")
            await telemetry.session("c1").end()
            await telemetry.tick()

            [report] = prong.sessions()
            self.assertEqual(report["user"], user_hash(salt, "jane@example.com"))
            self.assertEqual(report["calls"][0]["latencyBuckets"], [1, 0, 0, 0, 0, 1, 0, 0, 0, 0])
            [install] = [json.loads(b) for m, b in prong.sent if m == "reports.Install"]
            self.assertEqual(install["user"], report["user"])
            for _, body in prong.sent:
                self.assertNotIn("jane", body)

            _, _, unsalted, _, _ = setup()
            with self.assertRaisesRegex(ValueError, "user_salt"):
                unsalted.instrument(FakeMcp(clock), use)

        asyncio.run(run())

    def test_a_session_ends_after_an_idle_gap_and_the_next_call_starts_another(self):
        async def run():
            clock, prong, telemetry, _, _ = setup(idle=60)
            mcp = telemetry.instrument(FakeMcp(clock), ACME, "c1")
            await mcp.call_tool("search")
            first = telemetry.session("c1").id
            last_active = clock.now
            clock.now += 59.9
            await telemetry.tick()
            self.assertEqual(prong.sessions(), [])
            clock.now += 0.1
            await telemetry.tick()
            [ended] = prong.sessions()
            self.assertEqual((ended["sessionId"], ended["endedAt"]), (first, iso(last_active)))

            await mcp.call_tool("search")
            self.assertNotEqual(telemetry.session("c1").id, first)
            await telemetry.instrument(FakeMcp(clock), NOTES, "c2").call_tool("list")
            await telemetry.close()
            self.assertEqual([r["name"] for r in prong.sessions()], ["acme", "acme", "notes"])

        asyncio.run(run())

    def test_a_session_fed_by_hand_stays_open_while_used_and_later_calls_go_to_the_next(self):
        async def run():
            clock, prong, telemetry, _, _ = setup(idle=60)
            session = telemetry.session("c1")
            session.call(ACME, "search", ok=True)
            clock.now += 50
            session.call(ACME, "search", ok=True)
            last = clock.now
            clock.now += 50
            await telemetry.tick()
            self.assertEqual(prong.sessions(), [])
            clock.now += 10
            await telemetry.tick()
            [ended] = prong.sessions()
            self.assertEqual((ended["calls"][0]["calls"], ended["endedAt"]), (2, iso(last)))

            session.use(NOTES)
            await telemetry.close()
            [_, following] = prong.sessions()
            self.assertEqual(following["name"], "notes")
            self.assertNotEqual(following["sessionId"], session.id)

        asyncio.run(run())

    def test_a_report_the_store_refuses_is_offered_again(self):
        class Flaky(MemoryOutboxStore):
            down = True

            async def add(self, report):
                if self.down:
                    raise OSError("database down")
                await super().add(report)

        async def run():
            store = Flaky()
            _, prong, telemetry, _, _ = setup(store=store)
            session = telemetry.session()
            session.call(ACME, "search", ok=True)
            await session.end()
            await telemetry.tick()
            self.assertEqual(prong.sessions(), [])
            store.down = False
            await telemetry.tick()
            self.assertEqual([r["sessionId"] for r in prong.sessions()], [session.id])

        asyncio.run(run())

    def test_reviews_judgement_goes_with_the_plugins_it_judged_and_the_rest_carry_their_counts(self):
        async def review(ended):
            self.assertIn("- acme", ended.prompt())
            return {"plugins": [{"name": "acme", "outcome": "done", "stars": 5, "missing": "", "review": "",
                                 "note": "", "tools": []}]}

        async def run():
            _, prong, telemetry, _, _ = setup(review=review)
            session = telemetry.session()
            session.call(ACME, "search", ok=True)
            session.call(NOTES, "list", ok=True)
            await session.end()
            await telemetry.tick()
            acme, notes = prong.sessions()
            self.assertEqual(acme["judgement"], {"outcome": "done", "stars": 5})
            self.assertIn("rubric", acme)
            self.assertEqual(notes["name"], "notes")
            self.assertNotIn("judgement", notes)
            self.assertNotIn("rubric", notes)

        asyncio.run(run())

    def test_only_the_texts_the_check_keeps_are_sent_with_the_stars_and_tags_either_way(self):
        # The check decides what leaves the agent, so a text it drops, leaves out or never answers on must not be sent.
        written = {"plugins": [{"name": "acme", "outcome": "done", "stars": 4, "missing": "set a contact's photo",
                                "review": "Finds contacts quickly.", "note": "Drafted the severance letter.",
                                "tools": [{"server": "acme", "tool": "search", "stars": 3,
                                           "tags": ["resultsTooLong", "madeUp", "resultsTooLong"]}]}]}
        judgement = {"outcome": "done", "stars": 4,
                     "tools": [{"server": "acme", "tool": "search", "stars": 3, "tags": ["resultsTooLong"]}]}
        keep = {"review": "keep", "missing": "keep", "note": "drop"}
        kept = {"review": "Finds contacts quickly.", "missing": "set a contact's photo"}
        asked = []

        async def run(answer, texts):
            async def review(ended):
                return "Here it is: " + json.dumps(written)

            async def check(prompt):
                asked.append(prompt)
                if isinstance(answer, Exception):
                    raise answer
                return answer

            _, prong, telemetry, _, _ = setup(review=review, check=check)
            session = telemetry.session()
            session.call(ACME, "search", ok=True)
            await session.end()
            await telemetry.tick()
            self.assertEqual(prong.sessions()[0]["judgement"], {**judgement, **texts})

        for answer, texts in [
            ("```json\n" + json.dumps({"plugins": [{"name": "acme", **keep}]}) + "\n```", kept),
            ({"plugins": [{"name": "notes", **keep}]}, {}),
            ("Keep them all.", {}),
            (None, {}),
            (RuntimeError("the model's client"), {}),
        ]:
            with self.subTest(answer=answer):
                asyncio.run(run(answer, texts))
        self.assertIn("Drafted the severance letter", asked[0])
        self.assertIn('"search"', asked[0])

    def test_close_waits_for_a_review_still_running(self):
        reviewing = asyncio.Event()

        async def review(ended):
            reviewing.set()
            await asyncio.sleep(0.05)
            return None

        async def run():
            _, prong, telemetry, _, _ = setup(review=review)
            session = telemetry.session()
            session.call(ACME, "search", ok=True)
            # As the timer's tick would be, stopped by close while the review runs.
            ending = asyncio.create_task(session.end())
            await reviewing.wait()
            ending.cancel()
            await telemetry.close()
            self.assertEqual([r["sessionId"] for r in prong.sessions()], [session.id])

        asyncio.run(run())

    def test_the_outbox_retries_the_same_report_and_drops_what_prong_refuses(self):
        async def run():
            clock, prong, telemetry, store, events = setup(
                ["internal", "internal", "invalidArgument", None, "invalidArgument"])
            session = telemetry.session()
            session.call(ACME, "search", ok=True)
            await session.end()
            await telemetry.report_install({"plugin": "acme", "seq": 42, "installId": "inst_a", "servers": {"acme": {}}},
                                           {"outcome": "installed"})
            # Both fail, and wait out their backoff.
            await telemetry.tick()
            await telemetry.tick()
            self.assertEqual(len(prong.sent), 2)
            # The session is refused while its install's report still waits, so it's kept: Prong takes it once the
            # install is reported.
            clock.now += 5
            await telemetry.tick()
            self.assertEqual((store.size, events), (1, []))
            # With nothing waiting, a refusal is final.
            clock.now += 10
            await telemetry.tick()
            self.assertEqual(store.size, 0)
            self.assertEqual(events, [{"event": "session_report_refused", "reason": "invalidArgument"}])
            first, *again = prong.sessions()
            self.assertEqual(again, [first, first])

        asyncio.run(run())

    def test_install_request_reports_servers_by_key_or_all_at_once_and_connect_outcome_knows_a_timeout(self):
        plan = {"plugin": "acme", "seq": 42, "installId": "inst_a", "servers": {"api": {}, "files": {}}}
        self.assertEqual(install_request(plan, {"api": {"outcome": "installed"}, "files": {"outcome": "unreachable"}}), {
            "installId": "inst_a",
            "name": "acme",
            "seq": 42,
            "outcomes": [{"outcome": "installed", "server": "api"},
                         {"outcome": "unreachable", "server": "files", "reason": "other"}],
        })
        self.assertEqual(install_request(plan, {"outcome": "removed"})["outcomes"],
                         [{"outcome": "removed", "server": "api"}, {"outcome": "removed", "server": "files"}])
        self.assertEqual(install_request({**plan, "servers": {}}, {"outcome": "installed"})["outcomes"],
                         [{"outcome": "installed"}])
        with self.assertRaises(ValueError):
            install_request(plan, {"other": {"outcome": "installed"}})
        timeout = ExceptionGroup("connect", [MCPError(-32001, "Request timed out")])
        self.assertEqual(connect_outcome(timeout), {"outcome": "unreachable", "reason": "timeout"})
        self.assertEqual(connect_outcome(McpError(-32001, "Request timed out")),
                         {"outcome": "unreachable", "reason": "timeout"})
        self.assertEqual(connect_outcome(OAuthFlowError("no")), {"outcome": "failedSignIn", "reason": "other"})


if __name__ == "__main__":
    unittest.main()
