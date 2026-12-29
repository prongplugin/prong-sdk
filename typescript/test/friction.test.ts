import { expect, test } from "bun:test";

import vectors from "../../testdata/friction.json";
import {
  argumentShape,
  argumentValues,
  cleanMessage,
  Client,
  failureMessage,
  type FrictionCall,
  FrictionLog,
  MemoryOutboxStore,
  type reports,
  schemaMismatches,
  schemaNames,
  Telemetry,
  type TelemetryOptions,
} from "../src";

// Prong's own reading of a shape (go/prong/signals' ValidShape), so what the client writes is what Prong keeps.
function validShape(s: string): boolean {
  let i = 0;
  const take = (tok: string) => (s.startsWith(tok, i) ? ((i += tok.length), true) : false);
  const shape = (depth: number): boolean => {
    if (depth > 5) return false;
    if (take("...")) return true;
    if (["string(0)", "string", "integer", "number", "boolean", "null", "mixed"].some(take))
      return true;
    if (take("array(")) {
      if (!["0)", "1)", "2-9)", "10-99)", "100+)"].some(take)) return false;
      return take("<") ? shape(depth + 1) && take(">") : true;
    }
    if (!take("{")) return false;
    let prev = "";
    for (let n = 0; ; n++) {
      if (take("}")) return true;
      if (n > 0 && !take(",")) return false;
      const plus = /^\+([1-9]\d?)\}/.exec(s.slice(i));
      if (plus) return ((i += plus[0].length), true);
      const key = /^[A-Za-z_][A-Za-z0-9_-]{0,63}/.exec(s.slice(i))?.[0];
      if (!key || key <= prev || /\d{6}/.test(key)) return false;
      i += key.length;
      prev = key;
      if (!take(":") || !shape(depth + 1)) return false;
    }
  };
  return s.length <= 1024 && shape(1) && i === s.length;
}

const mismatchForm =
  /^(?:required|type|enum|additional|minLength|maxLength|minimum|maximum|minItems|maxItems|anyOf):(?:\/|(?:\/(?:[A-Za-z_][A-Za-z0-9_-]{0,63}|\[\]))+)$/;

// Seeded, so a failure comes back the same.
function rng(seed: number) {
  return () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
}

const secrets = [
  "jane@acme.com",
  "Jane Doe",
  "https://acme.com/x",
  "acme.com",
  "c_8f2c41",
  "4111111111111111",
  "+1 (415) 555-0100",
  "@jane",
  "hunter2",
];
const declaredKeys = ["customer", "lines", "qty", "sku", "notes", "status", "tags", "meta"];

test("no value, and no key the schema doesn't declare, gets into a shape or a mismatch", () => {
  const r = rng(7);
  const pick = <T>(xs: T[]) => xs[Math.floor(r() * xs.length)]!;
  const value = (depth: number): unknown => {
    const k = r();
    if (depth > 5 || k < 0.3) return pick(secrets);
    if (k < 0.4) return Math.floor(r() * 1e9) / (r() < 0.5 ? 1 : 7);
    if (k < 0.45) return pick([true, false, null, ""]);
    if (k < 0.7) return Array.from({ length: Math.floor(r() * 12) }, () => value(depth + 1));
    const o: Record<string, unknown> = {};
    for (let n = Math.floor(r() * 6); n > 0; n--)
      o[r() < 0.6 ? pick(declaredKeys) : pick(secrets)] = value(depth + 1);
    return o;
  };
  const schema = (depth: number): unknown => {
    if (depth > 4) return { type: pick(["string", "integer", "array", "object"]) };
    const props: Record<string, unknown> = {};
    for (const k of declaredKeys) if (r() < 0.5) props[k] = schema(depth + 1);
    return {
      type: "object",
      properties: props,
      required: [pick(declaredKeys), pick(secrets)],
      additionalProperties: r() < 0.5 ? false : { type: "string" },
      ...(r() < 0.3 ? { items: schema(depth + 1) } : {}),
      ...(r() < 0.2 ? { enum: [pick(secrets)] } : {}),
      ...(r() < 0.2 ? { anyOf: [{ $ref: "#/$defs/x" }, { type: "string" }] } : {}),
      $defs: { x: { properties: { notes: { type: "string" } } } },
    };
  };
  for (let n = 0; n < 2000; n++) {
    const s = schema(1);
    const args = value(1);
    const shape = argumentShape(args, s);
    const mismatch = schemaMismatches(args, s);
    expect(validShape(shape)).toBe(true);
    expect(mismatch.length).toBeLessThanOrEqual(8);
    for (const m of mismatch) expect(m).toMatch(mismatchForm);
    const out = shape + " " + mismatch.join(" ");
    for (const secret of [...secrets, "Jane", "acme", "8f2c41", "hunter"])
      expect(out).not.toContain(secret);
    expect(out.replace(/array\((?:0|1|2-9|10-99|100\+)\)|\+\d+/g, "")).not.toMatch(/\d/);
  }
});

type Vectors = {
  shapes: { args: unknown; schema?: unknown; shape: string }[];
  mismatches: { args: unknown; schema: unknown; mismatch: string[] }[];
  names: { schema: unknown; names: string[] }[];
  values: { args: unknown; names?: string[]; values: string[] | null }[];
  messages: { message: string; names: string[]; values: string[]; clean: string | null }[];
  failures: { result: unknown; message: string | null }[];
  logs: { messages?: boolean; calls: FrictionCall[]; friction: reports.Friction[] }[];
};

test("friction evidence agrees with the Python and Go clients on the shared vectors", () => {
  const v = vectors as unknown as Vectors;
  for (const c of v.shapes) expect(argumentShape(c.args, c.schema)).toBe(c.shape);
  for (const c of v.mismatches) expect(schemaMismatches(c.args, c.schema)).toEqual(c.mismatch);
  for (const c of v.names) expect([...schemaNames(c.schema)].sort()).toEqual(c.names);
  for (const c of v.values) expect(argumentValues(c.args, c.names) ?? null).toEqual(c.values);
  for (const c of v.messages)
    expect(cleanMessage(c.message, c.names, c.values) ?? null).toBe(c.clean);
  for (const c of v.failures) expect(failureMessage(c.result) ?? null).toBe(c.message);
  const use = { name: "acme", seq: 42, installId: "inst_a" };
  for (const c of v.logs) {
    const log = new FrictionLog({ messages: c.messages ?? true });
    for (const call of c.calls) log.call(use, call);
    expect(log.friction(use)).toEqual(c.friction);
  }
});

test("no secret, digit or stray quoted span survives cleanMessage", () => {
  // Arguments past what argumentValues reads can't be vouched for.
  expect(argumentValues({ long: "y".repeat(20_001) })).toBeUndefined();

  const r = rng(11);
  const words = [
    "Invalid",
    "value",
    "for",
    "field",
    "expected",
    "string",
    "not",
    "found",
    ":",
    ",",
    "(",
    ")",
  ];
  for (let n = 0; n < 2000; n++) {
    const parts: string[] = [];
    for (let k = Math.floor(r() * 14); k > 0; k--) {
      const x = r();
      const secret = secrets[Math.floor(r() * secrets.length)]!;
      if (x < 0.5) parts.push(words[Math.floor(r() * words.length)]!);
      else if (x < 0.7) parts.push(secret);
      else if (x < 0.8) parts.push(`'${secret}'`);
      else if (x < 0.9) parts.push(`"${secret} ${secret}"`);
      else parts.push(`${secret}.`);
    }
    // A name with nothing to tell it by is caught only as the call's own argument, which is where it comes from.
    const m = cleanMessage(
      parts.join([" ", ", ", ": ", " ("][Math.floor(r() * 4)]),
      ["field"],
      ["Jane Doe"]
    );
    if (m === undefined) continue;
    expect([...m].length).toBeLessThanOrEqual(200);
    expect(m).not.toMatch(/\d/);
    for (const secret of [...secrets, "Jane", "jane", "acme", "hunter"])
      expect(m).not.toContain(secret);
    for (const [, inner] of m.matchAll(/"([^"]*)"/g)) expect(["...", "field"]).toContain(inner!);
    expect((m.match(/"/g)?.length ?? 0) % 2).toBe(0);
  }
});

// An MCP server with one tool, create_invoice, that wants lines of integer qty.
const invoiceSchema = {
  type: "object",
  required: ["lines"],
  properties: {
    customer: { type: "string" },
    lines: { type: "array", items: { type: "object", properties: { qty: { type: "integer" } } } },
  },
};

class InvoiceMcp {
  async listTools() {
    return { tools: [{ name: "create_invoice", inputSchema: invoiceSchema }] };
  }
  async callTool(params: { name: string; arguments?: Record<string, unknown> }): Promise<unknown> {
    const args = params.arguments ?? {};
    const lines = args.lines as { qty: unknown }[] | undefined;
    if (!lines)
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `No 'lines' for customer ${String(args.customer)} (jane@acme.com)`,
          },
        ],
      };
    if (lines.some((l) => typeof l.qty !== "number")) {
      const e = new Error(`MCP error -32602: qty "${String(lines[0]?.qty)}" must be an integer`);
      e.name = "McpError";
      Object.assign(e, { code: -32602 });
      throw e;
    }
    return { content: [{ type: "text", text: "Invoice INV-20441 for Jane Doe" }] };
  }
}

function setup(options: Partial<TelemetryOptions> = {}) {
  const sent: string[] = [];
  const fetch = (async (url: string | URL, init?: RequestInit) => {
    if (String(url).endsWith("reports.Session")) sent.push(String(init?.body));
    return new Response(JSON.stringify({ status: "success", result: { recorded: true } }), {
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof globalThis.fetch;
  const telemetry = new Telemetry({
    client: new Client({ key: "prong_test_k", fetch, verify: false }),
    intervalMs: 0,
    store: new MemoryOutboxStore(),
    ...options,
  });
  return { telemetry, sent };
}

const acme = { name: "acme", seq: 42, installId: "inst_a", server: "acme" };

test("Telemetry sends a recovered tool's attempts by shape, and nothing the calls held", async () => {
  const { telemetry, sent } = setup();
  const mcp = telemetry.instrument(new InvoiceMcp(), acme, "c1");
  await mcp.listTools();
  const call = (args: Record<string, unknown>) =>
    mcp.callTool({ name: "create_invoice", arguments: args }).catch(() => undefined);
  await call({ customer: "Jane Doe", items: [{ qty: 2 }] });
  await call({ customer: "Jane Doe", lines: [{ qty: "2" }] });
  await call({ customer: "Jane Doe", lines: [{ qty: 2 }], memo: "for hunter2" });
  await telemetry.close();
  const body = sent[0]!;
  const report = JSON.parse(body) as reports.SessionRequest;
  expect(report.friction).toEqual([
    {
      server: "acme",
      tool: "create_invoice",
      kind: "recovered",
      attempts: [
        {
          shape: "{customer:string,+1}",
          failed: true,
          errorCode: "isError",
          message: 'No "lines" for customer "..." (<email>)',
          mismatch: ["required:/lines"],
        },
        {
          shape: "{customer:string,lines:array(1)<{qty:string}>}",
          failed: true,
          errorCode: "-32602",
          message: 'qty "..." must be an integer',
          mismatch: ["type:/lines/[]/qty"],
        },
        { shape: "{customer:string,lines:array(1)<{qty:integer}>,+1}" },
      ],
    },
  ]);
  for (const leak of ["Jane", "jane", "hunter", "items", "memo", "INV", "20441"])
    expect(body).not.toContain(leak);
});

test("Telemetry's friction can be left out, or its messages", async () => {
  const cases: [TelemetryOptions["friction"], (reports.FrictionKind | boolean)[] | undefined][] = [
    [false, undefined],
    [{ messages: false }, ["recovered", false]],
  ];
  for (const [friction, want] of cases) {
    const { telemetry, sent } = setup({ friction });
    const mcp = telemetry.instrument(new InvoiceMcp(), acme, "c1");
    await mcp.callTool({ name: "create_invoice", arguments: {} });
    await mcp.callTool({ name: "create_invoice", arguments: { lines: [] } });
    await telemetry.close();
    const report = JSON.parse(sent[0]!) as reports.SessionRequest;
    expect(
      report.friction && [
        report.friction[0]!.kind,
        report.friction[0]!.attempts.some((a) => a.message),
      ]
    ).toEqual(want);
  }
});
