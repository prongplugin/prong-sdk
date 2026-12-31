// The session report's host side: a tally the host keeps as it calls each plugin's tools, the rubric for the agent's
// model with the tally after it, and the reports to send, from the model's answer or with the counts alone. Not
// generated.

import type { SessionOutcome, SessionRequest, ToolCalls, ToolStars } from "./reports.js";
import { judgementSchema, rubric, rubricVersion, textCheck, textCheckSchema } from "./rubric.js";

export { judgementSchema, rubric, rubricVersion, textCheck, textCheckSchema };

/** A plugin installed through Prong, as the host knows it: the plan's name, release and installId. */
export interface PluginUse {
  name: string;
  seq: number;
  installId: string;
  /**
   * user is your own stable id for the user the plugin was installed for. Telemetry sends only its hash under your
   * userSalt (see userHash), so Prong counts people across reinstalls and devices without learning who they are.
   * Without it, each install counts as a user of its own.
   */
  user?: string;
}

/** How one tool call came back. ok is false for a protocol error or a result with isError. */
export interface CallResult {
  ok: boolean;
  /** The error's code (a JSON-RPC code, an OAuth error, "timeout"), never its message. */
  errorCode?: string | number;
  /**
   * The result's size as the server sent it, in bytes of UTF-8 JSON, before the host cut it down for the model: how
   * much the call pulls into an agent's context. Leave it out for a call with no result, such as a protocol error.
   */
  resultBytes?: number;
  /** How long the call took, in milliseconds, from sending it to its answer. Leave it out if you don't time calls. */
  latencyMs?: number;
}

/** The model's answer to the rubric, in judgementSchema's shape. */
export interface Judgements {
  plugins: PluginJudgement[];
}

/** The model's judgement of one plugin. */
export interface PluginJudgement {
  name: string;
  outcome: SessionOutcome;
  missing: string;
  stars: number;
  tools: ToolStars[];
  review: string;
  note: string;
}

/** The answer to the check of a judgement's texts, in textCheckSchema's shape. */
export interface TextVerdicts {
  plugins: { name: string; review: Verdict; missing: Verdict; note: Verdict }[];
}

/** Whether a text may be sent. */
export type Verdict = "keep" | "drop";

/** What Prong takes in one report: more tools, or more calls to one, and the plugin gets no report. */
export const maxTools = 64;
export const maxToolCalls = 10000;

const maxReview = 200;
const maxMissing = 200;
const maxNote = 300;
const maxCodes = 8;
// The most Prong takes per call: a bigger result counts as this much.
const maxResultBytes = 128 << 20;
// The longest Prong takes per call: a slower one counts as this long.
const maxLatencyMs = 3_600_000;
const code = /^-?[A-Za-z0-9][A-Za-z0-9._:/-]*$/;

/**
 * latencyBoundsMs are the upper bounds of a report's latencyBuckets, in milliseconds: a call as long as a bound counts in
 * its bucket, and a tenth bucket holds the calls slower than the last.
 */
export const latencyBoundsMs: readonly number[] = [100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000];

/** latencyBucket is the index in latencyBuckets of a call that took ms milliseconds. */
export function latencyBucket(ms: number): number {
  const i = latencyBoundsMs.findIndex((bound) => ms <= bound);
  return i < 0 ? latencyBoundsMs.length : i;
}
const tags = new Set<string>(
  judgementSchema.properties.plugins.items.properties.tools.items.properties.tags.items.enum
);
const texts = ["review", "missing", "note"] as const;
const outcomes = new Set<string>(["done", "partly", "notDone", "notApplicable"]);

const isStars = (n: unknown): n is number =>
  Number.isInteger(n) && (n as number) >= 1 && (n as number) <= 5;

interface Used {
  use: PluginUse;
  tools: Map<string, ToolCalls>;
}

/**
 * SessionTally counts one session's calls to Prong plugins' tools, as the host makes them. Record a call only once it
 * was sent to the server: a call the host stopped itself (sign-in needed, arguments it refused) isn't the plugin's
 * doing. A plugin is one install in a session: if its install changes partway (reinstalled, or updated to a new
 * release), the tally keeps only the calls to the latest.
 */
export class SessionTally {
  private used = new Map<string, Used>();

  /** use records that the session used a plugin, with or without a call: a skills-only plugin has none. */
  use(use: PluginUse): void {
    this.entry(use);
  }

  /** call records one call to a tool on a server of the plugin, by the plan's server key. */
  call(use: PluginUse, server: string, tool: string, result: CallResult): void {
    const u = this.entry(use);
    const key = JSON.stringify([server, tool]);
    let t = u.tools.get(key);
    if (!t) {
      t = { server, tool, calls: 0, failed: 0 };
      u.tools.set(key, t);
    }
    t.calls++;
    const size = result.resultBytes;
    if (size !== undefined && Number.isSafeInteger(size) && size > 0)
      t.resultBytes = (t.resultBytes ?? 0) + Math.min(size, maxResultBytes);
    const ms = result.latencyMs;
    if (ms !== undefined && Number.isFinite(ms) && ms > 0)
      t.latencyMs = (t.latencyMs ?? 0) + Math.min(Math.round(ms), maxLatencyMs);
    if (ms !== undefined && Number.isFinite(ms) && ms >= 0) {
      t.latencyBuckets ??= new Array<number>(latencyBoundsMs.length + 1).fill(0);
      t.latencyBuckets[latencyBucket(Math.min(ms, maxLatencyMs))]!++;
    }
    if (!result.ok) {
      t.failed++;
      const c = result.errorCode === undefined ? "" : String(result.errorCode);
      if (
        c.length <= 64 &&
        code.test(c) &&
        !t.errorCodes?.includes(c) &&
        (t.errorCodes?.length ?? 0) < maxCodes
      )
        t.errorCodes = [...(t.errorCodes ?? []), c];
    }
  }

  private entry(use: PluginUse): Used {
    const u = this.used.get(use.name);
    if (u && u.use.installId === use.installId && u.use.seq === use.seq) {
      if (use.user !== undefined) u.use.user = use.user;
      return u;
    }
    // A new install of a plugin already in the tally: its calls start again, under the new install.
    if (u) this.used.delete(use.name);
    const fresh = { use: { ...use }, tools: new Map<string, ToolCalls>() };
    this.used.set(use.name, fresh);
    return fresh;
  }

  /** plugins is what the session used. */
  get plugins(): PluginUse[] {
    return [...this.used.values()].map((u) => ({ ...u.use }));
  }

  /**
   * prompt is the rubric with judgementSchema and the host's counts after it, for the agent's model. The schema is in
   * the text so that you needn't set it as the call's output format, which clears some providers' prompt caches.
   */
  prompt(): string {
    const lines = [...withSchema(rubric, judgementSchema), "## The plugins", ""];
    for (const u of this.used.values()) {
      lines.push(`- ${u.use.name}${u.tools.size ? "" : ": no tool calls"}`);
      for (const t of u.tools.values())
        lines.push(`  - server ${t.server}, tool ${t.tool}: ${t.calls} calls, ${t.failed} failed`);
    }
    return lines.join("\n") + "\n";
  }

  /**
   * checkPrompt asks whether the answer's texts may be sent: a second call to a model, given this alone and nothing of
   * the session, so it can tell a text that needs the session to make sense. Undefined when there are no texts to check.
   */
  checkPrompt(answer: Judgements | string): string | undefined {
    const written = parsed<Judgements>(answer).plugins.flatMap((p) => {
      const u = this.used.get(p.name);
      const found = texts.flatMap((f) => (isText(p[f]) ? [[f, p[f].trim()]] : []));
      if (!u || !found.length) return [];
      return [{ name: p.name, tools: [...u.tools.values()].map((t) => t.tool), ...Object.fromEntries(found) }];
    });
    if (!written.length) return undefined;
    return [...withSchema(textCheck, textCheckSchema), "## The texts", "", JSON.stringify(written, null, 2), ""].join("\n");
  }

  /** checked is the answer without the texts the check didn't say to keep: all of them, when it gave no answer. */
  checked(answer: Judgements | string, check: TextVerdicts | string | undefined): Judgements {
    let verdicts: TextVerdicts["plugins"] = [];
    try {
      if (check !== undefined) verdicts = parsed<TextVerdicts>(check).plugins;
    } catch {
      // An answer that can't be read keeps nothing.
    }
    return {
      plugins: parsed<Judgements>(answer).plugins.map((p) => {
        const said = verdicts.filter((v) => v?.name === p.name);
        const kept = (f: (typeof texts)[number]) => (said.length === 1 && said[0]![f] === "keep" ? p[f] : "");
        return { ...p, review: kept("review"), missing: kept("missing"), note: kept("note") };
      }),
    };
  }

  /**
   * reports turns the model's answer (JSON, or its parse) into one report per plugin it judged, to send with reports.Session. Gets no
   * report: a plugin the model left out or judged outside the rubric (an unknown outcome, or no whole stars from 1 to
   * 5 on an outcome that needs them), and one whose tally is more than Prong takes (maxTools, maxToolCalls). One the
   * task wasn't for (notApplicable) carries only the host's counts and any review. A tool rating outside the rubric,
   * and a text too long for Prong, are left out rather than changed. The reports are copies: later calls don't change
   * them.
   */
  reports(sessionId: string, endedAt: Date, answer: Judgements | string): SessionRequest[] {
    const { plugins } = parsed<Judgements>(answer);
    const out: SessionRequest[] = [];
    for (const u of this.used.values()) {
      const j = plugins.find((p) => p.name === u.use.name);
      if (!j || !outcomes.has(j.outcome) || tooMuch(u)) continue;
      const applicable = j.outcome !== "notApplicable";
      if (applicable && !isStars(j.stars)) continue;
      const rated = new Set<string>();
      const tools: ToolStars[] = [];
      for (const t of applicable && Array.isArray(j.tools) ? j.tools : []) {
        const key = JSON.stringify([t.server, t.tool]);
        if (!isStars(t.stars) || !u.tools.has(key) || rated.has(key)) continue;
        rated.add(key);
        const said = Array.isArray(t.tags) ? [...new Set(t.tags)].filter((tag) => tags.has(tag)) : [];
        tools.push({ server: t.server, tool: t.tool, stars: t.stars, ...(said.length ? { tags: said } : {}) });
      }
      out.push({
        ...counted(sessionId, endedAt, u),
        rubric: rubricVersion,
        judgement: {
          outcome: j.outcome,
          ...(applicable ? { stars: j.stars } : {}),
          ...(applicable ? text("missing", j.missing, maxMissing) : {}),
          ...text("review", j.review, maxReview),
          ...text("narrative", j.note, maxNote),
          ...(tools.length ? { tools } : {}),
        },
      });
    }
    return out;
  }

  /**
   * counts is one report per plugin the session used with the host's counts alone, for an agent that doesn't ask its
   * model: Prong adds them to each plugin's totals, with no stars. Gets no report: a plugin whose tally is more than
   * Prong takes (maxTools, maxToolCalls). The reports are copies: later calls don't change them.
   */
  counts(sessionId: string, endedAt: Date): SessionRequest[] {
    return [...this.used.values()].filter((u) => !tooMuch(u)).map((u) => counted(sessionId, endedAt, u));
  }
}

function withSchema(prompt: string, schema: unknown): string[] {
  return [prompt, "## The schema", "", JSON.stringify(schema), ""];
}

/** parsed is a model's answer: JSON, perhaps with a fence or a few words around it, or its parse. */
function parsed<T extends { plugins: unknown[] }>(answer: T | string): T {
  const v =
    typeof answer === "string"
      ? (JSON.parse(answer.slice(answer.indexOf("{"), answer.lastIndexOf("}") + 1)) as T)
      : answer;
  if (!Array.isArray(v?.plugins)) throw new Error("The model's answer has no plugins");
  return v;
}

const isText = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";

function tooMuch(u: Used): boolean {
  return u.tools.size > maxTools || [...u.tools.values()].some((t) => t.calls > maxToolCalls);
}

function counted(sessionId: string, endedAt: Date, u: Used): SessionRequest {
  return {
    sessionId,
    endedAt: endedAt.toISOString(),
    installId: u.use.installId,
    name: u.use.name,
    seq: u.use.seq,
    calls: [...u.tools.values()].map((t) => ({
      ...t,
      ...(t.errorCodes ? { errorCodes: [...t.errorCodes] } : {}),
      ...(t.latencyBuckets ? { latencyBuckets: [...t.latencyBuckets] } : {}),
    })),
  };
}

function text(field: string, value: unknown, max: number): Record<string, string> {
  const v = typeof value === "string" ? value.trim() : "";
  return v && [...v].length <= max ? { [field]: v } : {};
}
