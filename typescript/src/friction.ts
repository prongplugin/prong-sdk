// Friction evidence: how a plugin's tools gave the agent trouble, by the arguments' shapes and how each call came
// back, never what the arguments or results held. Telemetry makes it from each call instrument sees; the pieces are
// here for a host that tallies its own calls. Not generated.

import type { Attempt, Friction } from "./reports.js";
import type { PluginUse } from "./session.js";

/** ToolSchema is a tool as the MCP server's tools/list gives it: its name and its inputSchema. */
export interface ToolSchema {
  name: string;
  inputSchema?: unknown;
}

/** The most Prong takes: entries in a report, attempts in one, and the lengths of a shape and a message. */
export const maxFriction = 16;
const maxFailures = 3;
const maxShape = 1024;
const maxMessage = 200;
const maxMismatches = 8;
const shapeDepth = 4;

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

const keyName = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;

/**
 * isName says a key may be named in evidence: a name as the schema's author would write one, not data. Prong refuses
 * a run of six digits, and a phone number's seven in groups, so six digits anywhere is too many.
 */
function isName(key: string): boolean {
  return keyName.test(key) && (key.match(/\d/g)?.length ?? 0) < 6;
}

function resolve(schema: unknown, root: unknown, hops = 0): Obj | undefined {
  if (!isObj(schema)) return undefined;
  const ref = schema.$ref;
  if (typeof ref !== "string") return schema;
  if (!ref.startsWith("#/") || hops > 8) return undefined;
  let node: unknown = root;
  for (const part of ref.slice(2).split("/"))
    node = isObj(node) ? node[part.replace(/~1/g, "/").replace(/~0/g, "~")] : undefined;
  return resolve(node, root, hops + 1);
}

// A schema and the ones it's made of (allOf, anyOf, oneOf), whose properties it may declare.
function branches(s: Obj, root: unknown): Obj[] {
  const out = [s];
  for (const k of ["allOf", "anyOf", "oneOf"])
    for (const b of list(s[k])) {
      const r = resolve(b, root);
      if (r) out.push(r);
    }
  return out;
}

function declared(s: Obj | undefined, root: unknown, key: string): { schema: unknown } | undefined {
  if (!s) return undefined;
  for (const b of branches(s, root))
    if (isObj(b.properties) && Object.hasOwn(b.properties, key)) return { schema: b.properties[key] };
  return undefined;
}

function itemsOf(s: Obj | undefined, root: unknown): unknown {
  if (!s) return undefined;
  for (const b of branches(s, root)) if (isObj(b.items)) return b.items;
  return undefined;
}

function bucket(n: number): string {
  if (n <= 1) return String(n);
  if (n < 10) return "2-9";
  if (n < 100) return "10-99";
  return "100+";
}

function render(v: unknown, schema: unknown, root: unknown, depth: number, max: number): string {
  if (depth > max) return "...";
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return "boolean";
  if (typeof v === "bigint") return "integer";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  if (typeof v === "string") return v === "" ? "string(0)" : "string";
  const s = resolve(schema, root);
  if (Array.isArray(v)) {
    const head = `array(${bucket(v.length)})`;
    if (!v.length) return head;
    const items = itemsOf(s, root);
    let shape: string | undefined;
    for (const item of v.slice(0, 20)) {
      const r = render(item, items, root, depth + 1, max);
      if (shape === undefined) shape = r;
      else if (r !== shape) {
        shape = "mixed";
        break;
      }
    }
    return `${head}<${shape}>`;
  }
  if (typeof v !== "object") return "null";
  const named: [string, unknown][] = [];
  let other = 0;
  for (const key of Object.keys(v)) {
    const d = isName(key) ? declared(s, root, key) : undefined;
    if (d) named.push([key, d.schema]);
    else other++;
  }
  named.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const parts = named.map(([k, ks]) => `${k}:${render((v as Obj)[k], ks, root, depth + 1, max)}`);
  if (other) parts.push(`+${Math.min(other, 99)}`);
  return `{${parts.join(",")}}`;
}

/**
 * argumentShape is the shape of a tool call's arguments, with no value in it: each value's type (string, with
 * string(0) for an empty one, integer, number, boolean, null), an array's length in a bucket (0, 1, 2-9, 10-99, 100+)
 * with its items' shape (mixed when they differ), and an object's keys, sorted, named only where inputSchema (the
 * tool's) declares them and they're names, any other only counted, as +n: a key that isn't the schema's may be data.
 * Four levels at most, then "...", in at most 1024 characters.
 *
 *   argumentShape({ lines: [{ sku: "A1", qty: 2 }], x: 1 }, schema) // "{lines:array(1)<{qty:integer,sku:string}>,+1}"
 */
export function argumentShape(args: unknown, inputSchema?: unknown): string {
  for (let max = shapeDepth; max > 0; max--) {
    const s = render(args, inputSchema, inputSchema, 1, max);
    if (s.length <= maxShape) return s;
  }
  return "...";
}

function typeIs(v: unknown, t: unknown): boolean {
  switch (t) {
    case "string":
      return typeof v === "string";
    case "integer":
      return (typeof v === "number" && Number.isInteger(v)) || typeof v === "bigint";
    case "number":
      return typeof v === "number" || typeof v === "bigint";
    case "boolean":
      return typeof v === "boolean";
    case "null":
      return v === null;
    case "array":
      return Array.isArray(v);
    case "object":
      return isObj(v);
  }
  return true;
}

// JSON equality: arrays in order, objects whatever their keys' order.
function same(a: unknown, b: unknown, depth = 0): boolean {
  if (a === b) return true;
  if (depth > 32 || typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b))
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((x, i) => same(x, b[i], depth + 1))
    );
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  return (
    ka.length === kb.length &&
    ka.every((k) => Object.hasOwn(b, k) && same((a as Obj)[k], (b as Obj)[k], depth + 1))
  );
}

function patternAllows(s: Obj, key: string): boolean {
  if (!isObj(s.patternProperties)) return false;
  return Object.keys(s.patternProperties).some((p) => {
    try {
      return new RegExp(p, "u").test(key);
    } catch {
      // A pattern this engine can't read: not ours to call the key wrong.
      return true;
    }
  });
}

function check(v: unknown, schema: unknown, root: unknown, path: string, out: Set<string>, depth: number): void {
  if (out.size >= maxMismatches || depth > 16 || path.length > 200) return;
  const s = resolve(schema, root);
  if (!s) return;
  const at = path || "/";
  const add = (rule: string, where = at) => {
    if (out.size < maxMismatches) out.add(`${rule}:${where}`);
  };
  if (s.type !== undefined) {
    const types = Array.isArray(s.type) ? s.type : [s.type];
    if (!types.some((t) => typeIs(v, t))) return add("type");
  }
  if (Array.isArray(s.enum) && !s.enum.some((e) => same(e, v))) add("enum");
  if ("const" in s && !same(s.const, v)) add("enum");
  if (typeof v === "string") {
    const n = [...v].length;
    if (typeof s.minLength === "number" && n < s.minLength) add("minLength");
    if (typeof s.maxLength === "number" && n > s.maxLength) add("maxLength");
  }
  if (typeof v === "number") {
    if (
      (typeof s.minimum === "number" && v < s.minimum) ||
      (typeof s.exclusiveMinimum === "number" && v <= s.exclusiveMinimum)
    )
      add("minimum");
    if (
      (typeof s.maximum === "number" && v > s.maximum) ||
      (typeof s.exclusiveMaximum === "number" && v >= s.exclusiveMaximum)
    )
      add("maximum");
  }
  if (Array.isArray(v)) {
    if (typeof s.minItems === "number" && v.length < s.minItems) add("minItems");
    if (typeof s.maxItems === "number" && v.length > s.maxItems) add("maxItems");
    if (s.items !== undefined)
      for (const item of v.slice(0, 100)) check(item, s.items, root, `${path}/[]`, out, depth + 1);
  } else if (isObj(v)) {
    for (const r of list(s.required))
      if (typeof r === "string" && !Object.hasOwn(v, r))
        add("required", isName(r) && declared(s, root, r) ? `${path}/${r}` : at);
    const props = isObj(s.properties) ? s.properties : {};
    for (const [k, value] of Object.entries(v)) {
      if (Object.hasOwn(props, k)) {
        if (isName(k)) check(value, props[k], root, `${path}/${k}`, out, depth + 1);
      } else if (s.additionalProperties === false && !patternAllows(s, k)) add("additional");
    }
  }
  for (const b of list(s.allOf)) check(v, b, root, path, out, depth + 1);
  for (const k of ["anyOf", "oneOf"]) {
    const bs = list(s[k]);
    const fits = (b: unknown) => {
      const o = new Set<string>();
      check(v, b, root, path, o, depth + 1);
      return o.size === 0;
    };
    if (bs.length && !bs.some(fits)) add("anyOf");
  }
}

/**
 * schemaMismatches is each rule of inputSchema (the tool's) that the arguments break, and where by the schema's own
 * keys, at most 8: required:/customer, type:/lines/[]/qty, enum:/status, additional:/ (a key the schema doesn't
 * allow), minLength, maxLength, minimum, maximum, minItems, maxItems, anyOf. Not pattern or format, which are about a
 * string's content. Empty when the arguments fit, or there's no schema.
 */
export function schemaMismatches(args: unknown, inputSchema?: unknown): string[] {
  const out = new Set<string>();
  check(args ?? {}, inputSchema, inputSchema, "", out, 0);
  return [...out].sort();
}

/** schemaNames is every property name inputSchema declares, at any depth: the names a message may quote. */
export function schemaNames(inputSchema: unknown): Set<string> {
  const out = new Set<string>();
  const seen = new Set<unknown>();
  const walk = (schema: unknown, depth: number) => {
    const s = resolve(schema, inputSchema);
    if (!s || seen.has(s) || depth > 8 || out.size > 500) return;
    seen.add(s);
    if (isObj(s.properties))
      for (const [k, sub] of Object.entries(s.properties)) {
        if (isName(k)) out.add(k);
        walk(sub, depth + 1);
      }
    if (s.items !== undefined) walk(s.items, depth + 1);
    for (const k of ["allOf", "anyOf", "oneOf"]) for (const b of list(s[k])) walk(b, depth + 1);
  };
  walk(inputSchema, 0);
  return out;
}

const emailRe = /[^\s@<>()[\],;:"']+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
const commonTLDs =
  "com|net|org|io|ai|app|dev|co|info|biz|xyz|gov|edu|me|us|uk|ca|au|de|fr|es|it|nl|se|ch|jp|in|eu|cloud|so|sh";
// Prong's fixed check's: a scheme's "//", a www. host, a dotted host with a path, or a bare host under a common TLD.
const urlRe = new RegExp(
  String.raw`\b[a-z][a-z0-9+.-]*://\S|\bwww\.[a-z0-9-]+\.[a-z]|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/|` +
    String.raw`\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:${commonTLDs})(?:[^a-z0-9-]|$)`,
  "i"
);
const handleRe = /(^|[^\w@])@[A-Za-z0-9_]+/g;
const digitWord = /[\p{L}\p{N}_.:/\\+-]*\p{N}[\p{L}\p{N}_.:/\\+-]*/gu;
const quoted =
  /"([^"]*)"|\u201c([^\u201d]*)\u201d|\u2018([^\u2019\n]*)\u2019|`([^`\n]*)`|(?<![\p{L}\p{N}])'([^'\n]*)'(?![\p{L}\p{N}])/gu;
// Spans already cleaned are held behind private-use characters, so no later rule reads into them.
const held = /\uE000([a-z]+)\uE001/g;
const heldOnly = /^\uE000[a-z]+\uE001$/;
const urlEdges = /^([("'[<]*).*?([.,;:!?)"'\]>]*)$/;

function heldKey(i: number): string {
  let s = "";
  do {
    s = String.fromCharCode(97 + (i % 26)) + s;
    i = Math.floor(i / 26) - 1;
  } while (i >= 0);
  return s;
}

/**
 * passes is Prong's own check of a friction message: no email address, URL, @handle or digit, and every quoted span
 * "..." or a name.
 */
function passes(m: string): boolean {
  emailRe.lastIndex = 0;
  handleRe.lastIndex = 0;
  if (emailRe.test(m) || urlRe.test(m) || handleRe.test(m) || /\p{Nd}/u.test(m)) return false;
  if ((m.match(/"/g)?.length ?? 0) % 2) return false;
  for (const [, inner] of m.matchAll(/"([^"]*)"/g)) if (inner !== "..." && !isName(inner!)) return false;
  return true;
}

/**
 * argumentValues are the strings in a call's arguments, its objects' keys among them but for those in names (the
 * schema's), longest first, which a failure's message may echo: cleanMessage takes them out wherever they appear,
 * quoted or not, and any 16 characters in a row of them. Undefined when the arguments hold more than it reads (200
 * strings, 20,000 characters, 100 items in an array or object, 8 levels): a message could then echo what it didn't
 * read, so has to be left out.
 */
export function argumentValues(args: unknown, names: Iterable<string> = []): string[] | undefined {
  const keep = new Set(names);
  const out = new Set<string>();
  let chars = 0;
  let whole = true;
  const add = (s: string) => {
    const t = s.trim();
    if (t.length < 2 || out.has(t)) return;
    out.add(t);
    chars += t.length;
    if (out.size > 200 || chars > 20_000) whole = false;
  };
  const walk = (v: unknown, depth: number) => {
    if (!whole) return;
    if (depth > 8) whole = false;
    else if (typeof v === "string") add(v);
    else if (Array.isArray(v)) {
      if (v.length > 100) whole = false;
      else for (const x of v) walk(x, depth + 1);
    } else if (isObj(v)) {
      const entries = Object.entries(v);
      if (entries.length > 100) whole = false;
      else
        for (const [k, x] of entries) {
          // A map's keys can be data as much as its values.
          if (!keep.has(k)) add(k);
          walk(x, depth + 1);
        }
    }
  };
  walk(args, 0);
  return whole ? [...out].sort((a, b) => b.length - a.length) : undefined;
}

// A long value may come back cut short, or only in part: any run this long of one is taken as the value.
const echoRun = 16;

// Lower case that keeps every offset: a character whose lower case is longer (Turkish dotted I) stays as it is, so a
// match in the folded message is a match at the same place in the message.
function fold(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const l = s[i]!.toLowerCase();
    out += l.length === 1 ? l : s[i];
  }
  return out;
}

function echoes(m: string, values: string[]): [number, number][] {
  const runs = new Set<string>();
  for (const v of values) {
    const lower = fold(v);
    for (let i = 0; i + echoRun <= lower.length; i++) runs.add(lower.slice(i, i + echoRun));
  }
  if (!runs.size) return [];
  const lower = fold(m);
  const spans: [number, number][] = [];
  for (let i = 0; i + echoRun <= lower.length; i++) {
    if (!runs.has(lower.slice(i, i + echoRun))) continue;
    const last = spans[spans.length - 1];
    if (last && last[1] >= i) last[1] = i + echoRun;
    else spans.push([i, i + echoRun]);
  }
  for (const span of spans) {
    while (span[0] < span[1] && /\s/.test(m[span[0]]!)) span[0]++;
    while (span[1] > span[0] && /\s/.test(m[span[1] - 1]!)) span[1]--;
  }
  return spans;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * cleanMessage is a failure's message as it may leave the host, or undefined when it can't be made safe: each of
 * values (the call's own strings, from argumentValues) and each quoted span becomes "...", unless the span is one of
 * names (the tool's name and its schema's keys); each word with an email address, a URL, an @handle or a digit
 * becomes <email>, <url>, <handle> or #; whitespace runs become a space; and it's cut to 200 characters.
 *
 *   cleanMessage("Invalid value 'jane@acme.com' for 'email': at most 50 characters", ["email"])
 *   // 'Invalid value "..." for "email": at most # characters'
 */
export function cleanMessage(
  message: string,
  names: Iterable<string> = [],
  values: Iterable<string> = []
): string | undefined {
  const known = new Set([...names].filter(isName));
  const spans: string[] = [];
  const hold = (span: string) => {
    spans.push(span);
    return `\uE000${heldKey(spans.length - 1)}\uE001`;
  };
  let m = message.slice(0, 4000).replace(/[\uE000\uE001]/g, "");
  const vs = [...values];
  for (const [from, to] of echoes(m, vs).reverse()) m = m.slice(0, from) + hold(`"..."`) + m.slice(to);
  for (const v of vs) {
    // A short value is also part of many words: take it out only where it stands alone.
    const re = v.length < 4 ? `(?<![\\p{L}\\p{N}])${escapeRe(v)}(?![\\p{L}\\p{N}])` : escapeRe(v);
    m = m.replace(new RegExp(re, "giu"), () => hold(`"..."`));
  }
  m = m.replace(quoted, (...g: unknown[]) => {
    const inner = (g.slice(1, 6).find((x) => typeof x === "string") as string | undefined) ?? "";
    // A value already taken out, quoted: one span, not two.
    if (heldOnly.test(inner)) return inner;
    return hold(known.has(inner) ? `"${inner}"` : `"..."`);
  });
  m = m.replace(/"/g, "");
  m = m
    .split(/\s+/)
    .map((word) => {
      if (word.includes("@")) word = word.replace(emailRe, "<email>");
      if (!urlRe.test(word)) return word;
      const [, lead, end] = urlEdges.exec(word)!;
      return `${lead}<url>${end}`;
    })
    .join(" ");
  m = m.replace(handleRe, "$1<handle>").replace(digitWord, "#").trim();
  m = m.replace(held, (_, k: string) => {
    let i = 0;
    for (const c of k) i = i * 26 + (c.charCodeAt(0) - 96);
    return spans[i - 1] ?? "";
  });
  const chars = [...m];
  if (chars.length > maxMessage) {
    m = chars.slice(0, maxMessage - 1).join("") + "\u2026";
    if ((m.match(/"/g)?.length ?? 0) % 2) m = m.slice(0, m.lastIndexOf('"')) + "\u2026";
  }
  return m && passes(m) ? m : undefined;
}

function nameOf(v: unknown): unknown {
  return typeof v === "object" && v !== null ? (v as { name?: unknown }).name : undefined;
}

/**
 * failureMessage is the message a failed call came back with, as the server wrote it: an isError result's first text
 * (its message or error, when the text is a JSON object), or a JSON-RPC error's. A timeout, a broken connection or a
 * result's data has none. Clean it with cleanMessage before it goes anywhere.
 */
export function failureMessage(result?: unknown, error?: unknown): string | undefined {
  if (error !== undefined) {
    if (nameOf(error) !== "McpError") return undefined;
    const m = (error as { message?: unknown }).message;
    return typeof m === "string" ? m.replace(/^MCP error -?\d+:\s*/, "") : undefined;
  }
  const content = isObj(result) ? result.content : undefined;
  const first = list(content).find((c) => isObj(c) && c.type === "text" && typeof c.text === "string");
  const text = (first as { text?: string } | undefined)?.text?.trim();
  if (!text) return undefined;
  if (!text.startsWith("{") && !text.startsWith("[")) return text;
  try {
    const j: unknown = JSON.parse(text);
    if (!isObj(j)) return undefined;
    const e = j.error;
    const m = j.message ?? (isObj(e) ? e.message : e);
    return typeof m === "string" ? m : undefined;
  } catch {
    return text;
  }
}

/** FrictionCall is one call as FrictionLog takes it: what was sent, and how it came back. */
export interface FrictionCall {
  /** server is the plan's key for the tool's server, and tool its name. */
  server: string;
  tool: string;
  /** args are the call's arguments. FrictionLog reads their shape as it's called, and keeps none of them. */
  args: unknown;
  /** inputSchema is the tool's, from tools/list, if the host has it. */
  inputSchema?: unknown;
  ok: boolean;
  errorCode?: string | number;
  /** message is a failure's message, as failureMessage gives it; FrictionLog cleans it, or leaves it out. */
  message?: string;
}

const code = /^-?[A-Za-z0-9][A-Za-z0-9._:/-]*$/;

interface Plugin {
  use: PluginUse;
  pending: Map<string, Attempt[]>;
  entries: Friction[];
}

/**
 * FrictionLog collects one session's friction evidence, per plugin, from the calls it's told of: a tool whose calls
 * failed and then, later in the session, worked (recovered), and a call whose arguments the tool's inputSchema
 * rejects (offSchema). It keeps each call's shape, code, cleaned message and mismatches, never its arguments or
 * result. Telemetry keeps one per session for you.
 */
export class FrictionLog {
  private plugins = new Map<string, Plugin>();
  private messages: boolean;

  /** messages false leaves failures' messages out, cleaned or not. */
  constructor(options: { messages?: boolean } = {}) {
    this.messages = options.messages ?? true;
  }

  /** call records a call to a plugin's tool that reached its server: one the host stopped itself isn't the plugin's. */
  call(use: PluginUse, call: FrictionCall): void {
    const p = this.plugin(use);
    const args = call.args ?? {};
    const attempt: Attempt = { shape: argumentShape(args, call.inputSchema) };
    const mismatch = call.inputSchema === undefined ? [] : schemaMismatches(args, call.inputSchema);
    const key = JSON.stringify([call.server, call.tool]);
    const failures = p.pending.get(key) ?? [];
    if (!call.ok) {
      attempt.failed = true;
      const c = call.errorCode === undefined ? "" : String(call.errorCode);
      if (c.length <= 64 && code.test(c)) attempt.errorCode = c;
      const names = call.inputSchema === undefined ? new Set<string>() : schemaNames(call.inputSchema);
      const values = this.messages && call.message ? argumentValues(args, names) : undefined;
      const m = values && cleanMessage(call.message!, [call.tool, ...names], values);
      if (m) attempt.message = m;
    }
    if (mismatch.length) attempt.mismatch = mismatch;
    if (!call.ok) {
      // The first failure is what the description led to, and the last ones what came nearest.
      if (failures.length === maxFailures) failures.splice(1, 1);
      failures.push(attempt);
      p.pending.set(key, failures);
      return;
    }
    p.pending.delete(key);
    if (failures.length)
      this.add(p, { server: call.server, tool: call.tool, kind: "recovered", attempts: [...failures, attempt] });
    else if (mismatch.length) this.add(p, { server: call.server, tool: call.tool, kind: "offSchema", attempts: [attempt] });
  }

  /**
   * friction is a plugin's evidence so far, at most maxFriction entries, each once, for its install alone. A failure
   * the schema rejects that nothing recovered from is there as offSchema.
   */
  friction(use: PluginUse): Friction[] {
    const p = this.plugins.get(use.name);
    if (!p || p.use.installId !== use.installId || p.use.seq !== use.seq) return [];
    const out = [...p.entries];
    const seen = new Set(out.map((f) => JSON.stringify(f)));
    for (const [key, failures] of p.pending) {
      const [server, tool] = JSON.parse(key) as [string, string];
      for (const a of failures) {
        if (!a.mismatch) continue;
        const f: Friction = { server, tool, kind: "offSchema", attempts: [{ ...a }] };
        const k = JSON.stringify(f);
        if (out.length < maxFriction && !seen.has(k)) {
          seen.add(k);
          out.push(f);
        }
      }
    }
    return out.map((f) => ({ ...f, attempts: f.attempts.map((a) => ({ ...a })) }));
  }

  /** size is how many entries the log holds, across plugins, not counting failures nothing recovered from yet. */
  get size(): number {
    let n = 0;
    for (const p of this.plugins.values()) n += p.entries.length;
    return n;
  }

  private add(p: Plugin, f: Friction): void {
    if (p.entries.length >= maxFriction) return;
    const k = JSON.stringify(f);
    if (!p.entries.some((e) => JSON.stringify(e) === k)) p.entries.push(f);
  }

  private plugin(use: PluginUse): Plugin {
    const p = this.plugins.get(use.name);
    if (p && p.use.installId === use.installId && p.use.seq === use.seq) return p;
    // A new install of the plugin starts its evidence again, as the tally starts its counts.
    const fresh = { use: { ...use }, pending: new Map<string, Attempt[]>(), entries: [] };
    this.plugins.set(use.name, fresh);
    return fresh;
  }
}
