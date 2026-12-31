import { expect, test } from "bun:test";

import latency from "../../testdata/latency.json";
import users from "../../testdata/userhash.json";
import {
  Client,
  connectOutcome,
  installRequest,
  latencyBoundsMs,
  latencyBucket,
  MemoryOutboxStore,
  newUserSalt,
  type OutboxEvent,
  type reports,
  Telemetry,
  type TelemetryOptions,
  userHash,
} from "../src";

const acme = { name: "acme", seq: 42, installId: "inst_a", server: "acme" };
const notes = { name: "notes", seq: 3, installId: "inst_n", server: "notes" };

class McpError extends Error {
  override name = "McpError";
  constructor(
    readonly code: number,
    message: string
  ) {
    super(message);
  }
}
// As the MCP SDK's: it keeps Error's name.
class UnauthorizedError extends Error {}

type Answer = { status: number; body: unknown };
const ok = (result: unknown = { recorded: true }): Answer => ({
  status: 200,
  body: { status: "success", result },
});
const refuse = (reason: string, status = 400): Answer => ({
  status,
  body: { status: "error", error: { message: "no", origin: "client", metadata: { reason } } },
});

// A Prong that answers from answers (then ok), and keeps what each call sent.
function prong(answers: Answer[] = []) {
  const sent: { method: string; body: string }[] = [];
  const fetch = (async (url: string | URL, init?: RequestInit) => {
    sent.push({ method: String(url).split("/").pop()!, body: String(init?.body) });
    const a = answers.shift() ?? ok();
    return new Response(JSON.stringify(a.body), {
      status: a.status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof globalThis.fetch;
  return { sent, client: new Client({ key: "prong_test_k", fetch, verify: false }) };
}

function setup(answers: Answer[] = [], options: Partial<TelemetryOptions> = {}) {
  const clock = { now: Date.parse("2026-12-15T10:00:00Z") };
  const now = () => clock.now;
  const p = prong(answers);
  const events: OutboxEvent[] = [];
  const store = new MemoryOutboxStore({ now });
  const telemetry = new Telemetry({
    client: p.client,
    intervalMs: 0,
    now,
    store,
    log: (e) => events.push(e),
    ...options,
  });
  const sessions = () =>
    p.sent
      .filter((s) => s.method === "reports.Session")
      .map((s) => JSON.parse(s.body) as reports.SessionRequest);
  return { clock, telemetry, store, events, sessions, ...p };
}

// An MCP client whose callTool does what each call's arguments say, a millisecond clock tick per call.
class FakeMcp {
  constructor(private clock: { now: number }) {}
  serverName() {
    return "fake";
  }
  async callTool(
    params: { name: string; arguments?: Record<string, unknown> },
    _schema?: unknown,
    _options?: { signal?: AbortSignal }
  ): Promise<unknown> {
    this.clock.now += 100;
    const behave = params.arguments?.behave;
    if (behave instanceof Error || behave instanceof DOMException) throw behave;
    if (behave === "isError")
      return { isError: true, content: [{ type: "text", text: "jane@example.com not found" }] };
    return { content: [{ type: "text", text: "Jane Doe, jane@example.com" }] };
  }
}

test("instrument counts each call as the plugin's, and sends no arguments or results", async () => {
  const t = setup();
  const mcp = t.telemetry.instrument(new FakeMcp(t.clock), acme, "c1");
  expect(mcp.serverName()).toBe("fake");
  const secret = { query: "Jane Doe", behave: "ok" };
  const result = await mcp.callTool({ name: "search", arguments: secret });
  expect(JSON.stringify(result)).toContain("Jane Doe");
  await mcp.callTool({ name: "search", arguments: { behave: "isError" } });
  const fail = (behave: unknown, options?: { signal?: AbortSignal }) =>
    expect(
      mcp.callTool({ name: "update", arguments: { behave } }, undefined, options)
    ).rejects.toBeDefined();
  await fail(new McpError(-32602, "user jane not found"));
  await fail(new DOMException("slow", "TimeoutError"));
  await fail(new McpError(-32001, "Request timed out"));
  await fail(new TypeError("fetch failed"));
  // The host's: a sign-in the server asked for, and the host's own cancel.
  await fail(new UnauthorizedError("Unauthorized"));
  const cancel = new AbortController();
  cancel.abort();
  await fail(new DOMException("cancelled", "AbortError"), { signal: cancel.signal });

  await t.telemetry.session("c1").end();
  await t.telemetry.tick();
  const [report, ...rest] = t.sessions();
  expect(rest).toEqual([]);
  expect(report).toEqual({
    sessionId: expect.any(String),
    endedAt: new Date(t.clock.now).toISOString(),
    installId: "inst_a",
    name: "acme",
    seq: 42,
    calls: [
      {
        server: "acme",
        tool: "search",
        calls: 2,
        failed: 1,
        errorCodes: ["isError"],
        resultBytes: expect.any(Number),
        latencyMs: 200,
        latencyBuckets: [2, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      },
      {
        server: "acme",
        tool: "update",
        calls: 4,
        failed: 4,
        errorCodes: ["-32602", "timeout"],
        latencyMs: 400,
        latencyBuckets: [4, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      },
    ],
  });
  const body = t.sent.find((s) => s.method === "reports.Session")!.body;
  for (const leak of ["Jane", "jane", "not found", "fetch failed", "behave"])
    expect(body).not.toContain(leak);
});

test("a session ends after an idle gap, and the next call starts another", async () => {
  const t = setup([], { idleMs: 60_000 });
  const mcp = t.telemetry.instrument(new FakeMcp(t.clock), acme, "c1");
  await mcp.callTool({ name: "search" });
  const first = t.telemetry.session("c1").id;
  const lastActive = t.clock.now;
  t.clock.now += 59_999;
  await t.telemetry.tick();
  expect(t.sessions()).toEqual([]);
  t.clock.now += 1;
  await t.telemetry.tick();
  const [ended] = t.sessions();
  expect(ended?.sessionId).toBe(first);
  expect(ended?.endedAt).toBe(new Date(lastActive).toISOString());

  await mcp.callTool({ name: "search" });
  expect(t.telemetry.session("c1").id).not.toBe(first);
  // Other keys are other sessions.
  t.telemetry.instrument(new FakeMcp(t.clock), notes, "c2");
  await t.telemetry.instrument(new FakeMcp(t.clock), notes, "c2").callTool({ name: "list" });
  await t.telemetry.close();
  expect(t.sessions().map((r) => r.name)).toEqual(["acme", "acme", "notes"]);
});

test("a session kept and fed by hand stays open while it's used, and later calls go to the next", async () => {
  const t = setup([], { idleMs: 60_000 });
  const session = t.telemetry.session("c1");
  session.call(acme, "search", { ok: true });
  t.clock.now += 50_000;
  session.call(acme, "search", { ok: true });
  const last = t.clock.now;
  t.clock.now += 50_000;
  await t.telemetry.tick();
  expect(t.sessions()).toEqual([]);
  t.clock.now += 10_000;
  await t.telemetry.tick();
  const [ended] = t.sessions();
  expect(ended?.calls?.[0]?.calls).toBe(2);
  expect(ended?.endedAt).toBe(new Date(last).toISOString());

  session.use(notes);
  await t.telemetry.close();
  const [, next] = t.sessions();
  expect(next?.name).toBe("notes");
  expect(next?.sessionId).not.toBe(session.id);
});

test("a report the store refuses is offered again, not lost with its session", async () => {
  let down = true;
  class Flaky extends MemoryOutboxStore {
    override add(report: Parameters<MemoryOutboxStore["add"]>[0]) {
      return down ? Promise.reject(new Error("database down")) : super.add(report);
    }
  }
  const t = setup([], { store: new Flaky() });
  const session = t.telemetry.session();
  session.call(acme, "search", { ok: true });
  await session.end();
  await t.telemetry.tick();
  expect(t.sessions()).toEqual([]);
  down = false;
  await t.telemetry.tick();
  expect(t.sessions().map((r) => r.sessionId)).toEqual([session.id]);
});

test("review's judgement goes with the plugins it judged, and the rest carry their counts", async () => {
  const t = setup([], {
    review: async (s) => {
      expect(s.prompt()).toContain("- acme");
      return {
        plugins: [
          {
            name: "acme",
            outcome: "done",
            stars: 5,
            missing: "",
            review: "",
            note: "",
            tools: [],
          },
        ],
      };
    },
  });
  const session = t.telemetry.session();
  session.call(acme, "search", { ok: true });
  session.call(notes, "list", { ok: true });
  await session.end();
  await t.telemetry.tick();
  const [a, n] = t.sessions();
  expect(a?.judgement).toEqual({ outcome: "done", stars: 5 });
  expect(a?.rubric).toBeDefined();
  expect(n?.name).toBe("notes");
  expect(n?.judgement).toBeUndefined();
  expect(n?.rubric).toBeUndefined();
});

test("the outbox retries the same report, and drops what Prong refuses", async () => {
  const t = setup([
    refuse("internal", 500),
    refuse("internal", 500),
    refuse("invalidArgument"),
    ok(),
    refuse("invalidArgument"),
  ]);
  const session = t.telemetry.session();
  session.call(acme, "search", { ok: true });
  await session.end();
  await t.telemetry.reportInstall(
    { plugin: "acme", seq: 42, installId: "inst_a", servers: { acme: {} as never } },
    { outcome: "installed" }
  );
  // Both fail, and wait out their backoff.
  await t.telemetry.tick();
  await t.telemetry.tick();
  expect(t.sent.length).toBe(2);
  // The session is refused while its install's report still waits, so it's kept: Prong takes it once the install is
  // reported.
  t.clock.now += 5000;
  await t.telemetry.tick();
  expect(t.store.size).toBe(1);
  expect(t.events).toEqual([]);
  // With nothing waiting, a refusal is final.
  t.clock.now += 10_000;
  await t.telemetry.tick();
  expect(t.store.size).toBe(0);
  expect(t.events).toEqual([{ event: "session_report_refused", reason: "invalidArgument" }]);
  // Each try sent the same report, under the same session id, which Prong takes once.
  const [first, ...again] = t.sessions();
  expect(again).toEqual([first!, first!]);
});

test("installRequest reports a plan's servers by key, or all at once, and connectOutcome knows a timeout", () => {
  const plan = {
    plugin: "acme",
    seq: 42,
    installId: "inst_a",
    servers: { api: {} as never, files: {} as never },
  };
  expect(
    installRequest(plan, { api: { outcome: "installed" }, files: { outcome: "unreachable" } })
  ).toEqual({
    installId: "inst_a",
    name: "acme",
    seq: 42,
    outcomes: [
      { server: "api", outcome: "installed" },
      { server: "files", outcome: "unreachable", reason: "other" },
    ],
  });
  expect(installRequest(plan, { outcome: "removed" }).outcomes).toEqual([
    { server: "api", outcome: "removed" },
    { server: "files", outcome: "removed" },
  ]);
  expect(installRequest({ ...plan, servers: {} }, { outcome: "installed" }).outcomes).toEqual([
    { outcome: "installed" },
  ]);
  expect(() => installRequest(plan, { other: { outcome: "installed" } })).toThrow();
  expect(connectOutcome(new McpError(-32001, "Request timed out"))).toEqual({
    outcome: "unreachable",
    reason: "timeout",
  });
});

test("userHash and latencyBucket agree with the other clients on the shared vectors", async () => {
  for (const v of users.hashes) expect(await userHash(v.salt, v.userId)).toBe(v.user);
  for (const v of users.refused) await expect(userHash(v.salt, v.userId)).rejects.toThrow();
  expect(latencyBoundsMs).toEqual(latency.boundsMs);
  for (const v of latency.buckets) expect([v.ms, latencyBucket(v.ms)]).toEqual([v.ms, v.bucket]);
});

test("a user goes to Prong only as its hash under the salt", async () => {
  const userSalt = newUserSalt();
  const t = setup([], { userSalt });
  const use = { ...acme, user: "jane@example.com" };
  await t.telemetry.instrument(new FakeMcp(t.clock), use, "c1").callTool({ name: "search" });
  await t.telemetry.reportInstall(
    { plugin: "acme", seq: 42, installId: "inst_a", servers: { acme: {} } } as never,
    { outcome: "installed" },
    use.user
  );
  await t.telemetry.session("c1").end();
  await t.telemetry.tick();
  const hash = await userHash(userSalt, use.user);
  expect(t.sessions().map((s) => s.user)).toEqual([hash]);
  const install = t.sent.find((s) => s.method === "reports.Install")!;
  expect((JSON.parse(install.body) as reports.InstallRequest).user).toBe(hash);
  for (const s of t.sent) expect(s.body).not.toContain("jane");

  const unsalted = setup();
  expect(() => unsalted.telemetry.instrument(new FakeMcp(unsalted.clock), use)).toThrow(/userSalt/);
  expect(() => unsalted.telemetry.session().call(use, "search", { ok: true })).toThrow(/userSalt/);
});

// The check decides what leaves the agent, so a text it drops, leaves out or never answers on must not be sent.
test("only the texts the check keeps are sent, with the stars and tags either way", async () => {
  const written = {
    plugins: [
      {
        name: "acme",
        outcome: "done",
        stars: 4,
        missing: "set a contact's photo",
        review: "Finds contacts quickly.",
        note: "Drafted the severance letter without trouble.",
        tools: [
          {
            server: "acme",
            tool: "search",
            stars: 3,
            tags: ["resultsTooLong", "madeUp", "resultsTooLong"],
          },
        ],
      },
    ],
  };
  const judgement = {
    outcome: "done",
    stars: 4,
    tools: [{ server: "acme", tool: "search", stars: 3, tags: ["resultsTooLong"] }],
  };
  const keep = { review: "keep", missing: "keep", note: "drop" };
  const kept = { review: "Finds contacts quickly.", missing: "set a contact's photo" };
  const asked: string[] = [];
  const cases: [() => Promise<string | undefined>, object][] = [
    [
      async () => "```json\n" + JSON.stringify({ plugins: [{ name: "acme", ...keep }] }) + "\n```",
      kept,
    ],
    [async () => JSON.stringify({ plugins: [{ name: "notes", ...keep }] }), {}],
    [async () => "Keep them all.", {}],
    [async () => undefined, {}],
    [() => Promise.reject(new Error("the model's client")), {}],
  ];
  for (const [check, texts] of cases) {
    const t = setup([], {
      review: async () => "Here it is: " + JSON.stringify(written),
      check: (prompt) => {
        asked.push(prompt);
        return check();
      },
    });
    const session = t.telemetry.session();
    session.call(acme, "search", { ok: true });
    await session.end();
    await t.telemetry.tick();
    expect(t.sessions()[0]?.judgement as object).toEqual({ ...judgement, ...texts });
  }
  expect(asked[0]).toContain("Drafted the severance letter");
  expect(asked[0]).toContain('"search"');
});
