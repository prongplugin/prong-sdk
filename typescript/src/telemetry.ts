// What an agent's host reports to Prong without asking its model: each call to a plugin's tools, counted as the host
// makes it, in sessions that end on their own; how installs went; all sent through an Outbox. Not generated, and with
// no dependency on the MCP SDK: instrument takes the TypeScript SDK's Client by its shape.

import type { Client } from "./core.js";
import { failureMessage, FrictionLog, type ToolSchema } from "./friction.js";
import { Outbox, type OutboxOptions, type OutboxReport } from "./outbox.js";
import type { Plan } from "./plan.js";
import type { InstallRequest, Outcome, SessionRequest } from "./reports.js";
import { type CallResult, type Judgements, type PluginUse, SessionTally, type TextVerdicts } from "./session.js";

/**
 * ServerUse is one server of a plugin installed through Prong: the plan's plugin, release and installId, and the
 * server's key in the plan.
 */
export interface ServerUse extends PluginUse {
  server: string;
}

/**
 * ToolCaller is the part of the MCP SDK's Client that instrument watches: callTool(params, resultSchema, options), and
 * listTools, whose answers give it the tools' input schemas.
 */
export interface ToolCaller {
  callTool(params: { name: string }, ...rest: never[]): Promise<unknown>;
}

/**
 * ObservedCall is one call as instrument saw it, handed to TelemetryOptions.observe in your own process. It holds what
 * the host sent and what came back, which never go to Prong: look at them there, or derive what you may send (an
 * argument's shape, an error's code) from them.
 */
export interface ObservedCall {
  session: Session;
  server: ServerUse;
  tool: string;
  /** params is what the host passed to callTool, arguments and all. */
  params: unknown;
  /** result is what came back, or error what the call threw. */
  result?: unknown;
  error?: unknown;
  /** counted is the call as the session's tally took it; undefined for a failure that was the host's, not counted. */
  counted?: CallResult;
}

/** EndedSession is a session that ended, as TelemetryOptions.review sees it. */
export interface EndedSession {
  /** key is the one you gave Telemetry.session, and id the session's own, which the reports carry. */
  key: string;
  id: string;
  /** endedAt is the session's last activity. */
  endedAt: Date;
  /** plugins is what the session used. */
  plugins: PluginUse[];
  /** prompt is the rubric with judgementSchema and the host's counts after it, for your model. */
  prompt(): string;
  /**
   * friction is how many pieces of friction evidence the session has: tools that failed and then worked, or that
   * were called off their schema. Ask your model only when it's more than 0, if that's all you ask it for.
   */
  friction: number;
}

/** TelemetryOptions are Telemetry's settings. Only client is required. */
export interface TelemetryOptions extends OutboxOptions {
  /** client sends the reports. Session reports need your backend's secret key (or a sandbox key while you build). */
  client: Client;
  /** idleMs is how long a session may go without activity before it ends: sessionIdle, 30 minutes. */
  idleMs?: number;
  /**
   * intervalMs is how often Telemetry ends idle sessions and sends what's queued: every 5 seconds. Its timer doesn't
   * keep a process alive. 0 turns it off, for a host that calls tick on its own schedule.
   */
  intervalMs?: number;
  /**
   * review is the optional judgement by your own model. Leave it out and each report carries the host's counts alone,
   * which Prong adds to the plugin's totals with no stars. Given, it's called once a session ends: give your model the
   * session with session.prompt() as one more message, and return its answer: the JSON as text, or its parse. A plugin
   * it leaves out or judges outside the rubric, and every plugin when it throws or returns undefined, is reported with
   * its counts alone. Telemetry never calls a model itself.
   */
  review?: (session: EndedSession) => Promise<Judgements | string | undefined>;
  /**
   * check has a model look at the texts review wrote before anything is sent. Give it the prompt alone, never the
   * session: it's there to drop a text that says something of the session, and a fresh reader can tell. Return its
   * answer, as review does. Only the texts it says to keep are sent; when it throws or returns undefined, none are, and
   * the stars and counts still go. It isn't called for a review with no texts. We recommend it wherever you use review.
   */
  check?: (prompt: string) => Promise<TextVerdicts | string | undefined>;
  /**
   * observe hears each call instrument saw, with what was sent and what came back, in your process. Nothing it sees is
   * sent to Prong. What it throws is ignored.
   */
  observe?: (call: ObservedCall) => void;
  /**
   * friction is whether each session's reports carry friction evidence (see FrictionLog): the shapes of the calls to a
   * tool that failed and then worked, or that its schema rejects, with their codes and cleaned messages, never a
   * value. On unless false; {messages: false} leaves the messages out.
   */
  friction?: boolean | { messages?: boolean };
  /** now is the clock, in milliseconds since the epoch: Date.now unless given. */
  now?: () => number;
  /**
   * userSalt is the secret your reports' users are hashed under (see userHash), which a PluginUse with a user needs.
   * Make it once with newUserSalt and keep it like a secret, the same for every instance of your backend. Never change
   * it: a new salt makes every user new to Prong, and starts each plugin's retention again.
   */
  userSalt?: string;
}

const minSalt = 16;

/**
 * userHash is how a report names your user to Prong: the first 22 characters of base64url(HMAC-SHA256(salt, userId)),
 * from your own stable id for the user and your userSalt. Prong takes nothing else as a user, and keys it again under a
 * secret of its own before keeping it. Telemetry does it for you; call it to send reports.Install or reports.Session
 * yourself, or to set prong.user on your traces.
 */
export async function userHash(salt: string, userId: string): Promise<string> {
  if (salt.length < minSalt) throw new Error(`A user salt is at least ${minSalt} characters: make one with newUserSalt`);
  if (!userId) throw new Error("userHash needs your id for the user");
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(salt), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(userId)));
  return base64url(mac).slice(0, 22);
}

/** newUserSalt makes a user salt: 32 random bytes in base64url. Make one once, and keep it (see userSalt). */
export function newUserSalt(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

function base64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** sessionIdle is how long a session may go without activity before it ends, unless TelemetryOptions say otherwise. */
export const sessionIdle = 30 * 60 * 1000;

const maxUnqueued = 10_000;

interface State {
  session: Session;
  tally: SessionTally;
  friction?: FrictionLog;
  lastActive: number;
  inFlight: number;
  ended?: Promise<void>;
}

const states = new WeakMap<Session, State>();

/**
 * Telemetry reports how Prong's plugins do in your agent, without your model: wrap each MCP client with instrument
 * and it counts every call, sends a session's counts once the session ends, and reports the installs you give it. It
 * keeps no arguments, results or messages: per tool, only how many calls, how many failed and with what codes, how big
 * the results were and how long the calls took.
 *
 *   const telemetry = new Telemetry({ client: new Client({ key: process.env.PRONG_KEY }) });
 *   const use = { name: plan.plugin, seq: plan.seq, installId: plan.installId, server: "acme" };
 *   const mcp = telemetry.instrument(mcpClient, use, conversationId);
 *   await mcp.callTool({ name: "search_contacts", arguments: { query } });
 *   // At exit, so a short-lived process sends what's left:
 *   await telemetry.close();
 */
export class Telemetry {
  readonly outbox: Outbox;
  /** now is the clock Telemetry runs on. */
  readonly now: () => number;
  private sessions = new Map<string, State>();
  private idleMs: number;
  private review?: TelemetryOptions["review"];
  private check?: TelemetryOptions["check"];
  private observe?: TelemetryOptions["observe"];
  private friction?: { messages?: boolean };
  private userSalt?: string;
  private schemas = new Map<string, Map<string, unknown>>();
  private timer?: ReturnType<typeof setInterval>;
  private pending = new Set<Promise<void>>();
  private unqueued: OutboxReport[] = [];

  constructor(options: TelemetryOptions) {
    this.outbox = new Outbox(options.client, options);
    this.idleMs = options.idleMs ?? sessionIdle;
    this.review = options.review;
    this.check = options.check;
    this.observe = options.observe;
    if (options.friction !== false)
      this.friction = typeof options.friction === "object" ? options.friction : {};
    this.now = options.now ?? Date.now;
    if (options.userSalt !== undefined && options.userSalt.length < minSalt)
      throw new Error(`userSalt is at least ${minSalt} characters: make one with newUserSalt`);
    this.userSalt = options.userSalt;
    const interval = options.intervalMs ?? 5000;
    if (interval > 0) {
      this.timer = setInterval(() => void this.tick().catch(() => {}), interval);
      (this.timer as { unref?: () => void }).unref?.();
    }
  }

  /**
   * session is the session under key (a conversation's id, say), marked active now. One idle for idleMs ends first,
   * and a new one, with a new id, starts in its place.
   */
  session(key = ""): Session {
    return this.current(key).session;
  }

  /**
   * instrument wraps an MCP client for one server of a plugin installed through Prong: the same client, whose
   * callTool calls are counted in the session under key, whichever is current when each is made. A call counts as
   * failed when it returns isError or throws: a JSON-RPC error with its code, a timeout as "timeout", and a connection
   * that broke with no code. A call that failed because of the host isn't the plugin's and isn't counted: one the
   * host's own signal aborted, or one the server wanted a sign-in for (the MCP SDK's UnauthorizedError, HTTP 401 or
   * 403). The tools its listTools answers with give friction evidence their input schemas: list them through the
   * wrapped client, or give them to tools.
   */
  instrument<C extends ToolCaller>(client: C, server: ServerUse, key = ""): C {
    this.salted(server.user);
    const use = { ...server };
    return new Proxy(client, {
      get: (target, prop) => {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") return value;
        const method = value as (...a: unknown[]) => unknown;
        if (prop === "listTools")
          return (...args: unknown[]) => {
            const out = method.apply(target, args);
            void Promise.resolve(out).then(
              (r) => this.tools(use, (r as { tools?: unknown } | undefined)?.tools as ToolSchema[]),
              () => {}
            );
            return out;
          };
        if (prop !== "callTool") return method.bind(target);
        return (...args: unknown[]) => this.call(target, method, args, use, key);
      },
    });
  }

  /**
   * tools gives friction evidence the input schemas of a server's tools, as its tools/list answered: which keys an
   * argument's shape may name, and what a call's arguments are checked against. Each tool's latest schema counts.
   * instrument's client does it for you when you list tools through it.
   */
  tools(server: ServerUse, tools: ToolSchema[]): void {
    if (!Array.isArray(tools)) return;
    const key = JSON.stringify([server.installId, server.server]);
    const m = this.schemas.get(key) ?? new Map<string, unknown>();
    for (const t of tools)
      if (t && typeof t.name === "string" && typeof t.inputSchema === "object" && t.inputSchema !== null)
        m.set(t.name, t.inputSchema);
    this.schemas.set(key, m);
  }

  /**
   * reportInstall queues how an install went, as installRequest makes it: outcomes by the plan's server keys, or one
   * outcome for every server. user is your id for the user it was for, sent as its hash, as PluginUse.user is.
   */
  reportInstall(
    plan: Pick<Plan, "plugin" | "seq" | "installId" | "servers">,
    outcomes: ServerOutcome | Record<string, ServerOutcome>,
    user?: string
  ): Promise<void> {
    const request = installRequest(plan, outcomes);
    if (!this.salted(user)) return this.outbox.add({ kind: "install", request });
    return userHash(this.userSalt!, user!).then((hash) =>
      this.outbox.add({ kind: "install", request: { ...request, user: hash } })
    );
  }

  /** salted says there's a user to hash, and throws for one there's no userSalt for. */
  private salted(user: string | undefined): boolean {
    if (user === undefined) return false;
    if (this.userSalt === undefined)
      throw new Error("Prong takes a user only as its hash: give Telemetry a userSalt (see newUserSalt)");
    return true;
  }

  /**
   * tick ends the sessions that have been idle for idleMs, offers the store again any report it refused, and sends
   * what's queued. The timer calls it.
   */
  async tick(): Promise<void> {
    const now = this.now();
    for (const s of this.sessions.values())
      if (s.inFlight === 0 && now - s.lastActive >= this.idleMs) void this.finish(s);
    await Promise.all(this.pending);
    await this.requeue();
    await this.outbox.flush();
  }

  /** close ends every session, stops the timer and sends what's queued once. What Prong doesn't take stays queued. */
  async close(): Promise<void> {
    clearInterval(this.timer);
    for (const s of this.sessions.values()) void this.finish(s);
    await Promise.all(this.pending);
    await this.requeue();
    await this.outbox.flush();
  }

  private current(key: string): State {
    const now = this.now();
    let s = this.sessions.get(key);
    if (s && s.inFlight === 0 && now - s.lastActive >= this.idleMs) {
      void this.finish(s);
      s = undefined;
    }
    if (!s) {
      const session = new Session(
        key,
        (ended) => this.finish(states.get(ended)!),
        (user) => {
          this.salted(user);
          return this.current(key);
        }
      );
      s = {
        session,
        tally: new SessionTally(),
        friction: this.friction && new FrictionLog(this.friction),
        lastActive: now,
        inFlight: 0,
      };
      states.set(session, s);
      this.sessions.set(key, s);
    }
    s.lastActive = now;
    return s;
  }

  private async call(
    target: object,
    callTool: (...a: unknown[]) => unknown,
    args: unknown[],
    server: ServerUse,
    key: string
  ): Promise<unknown> {
    const state = this.current(key);
    state.inFlight++;
    const params = args[0];
    const tool = String((params as { name?: unknown } | undefined)?.name ?? "");
    const signal = (args[2] as { signal?: AbortSignal } | undefined)?.signal;
    const started = this.now();
    let result: unknown;
    let error: unknown;
    let failed = false;
    try {
      result = await (callTool.apply(target, args) as Promise<unknown>);
      return result;
    } catch (e) {
      error = e;
      failed = true;
      throw e;
    } finally {
      state.inFlight--;
      state.lastActive = this.now();
      const outcome = failed ? thrown(error, signal) : returned(result);
      const counted = outcome && { ...outcome, latencyMs: state.lastActive - started };
      if (counted && !state.ended) {
        state.tally.call(server, server.server, tool, counted);
        try {
          state.friction?.call(server, {
            server: server.server,
            tool,
            args: (params as { arguments?: unknown } | undefined)?.arguments,
            inputSchema: this.schemas.get(JSON.stringify([server.installId, server.server]))?.get(tool),
            ok: counted.ok,
            errorCode: counted.errorCode,
            message: counted.ok ? undefined : failureMessage(result, error),
          });
        } catch {
          // Arguments or a schema FrictionLog can't read mustn't change what the host's call returns.
        }
      }
      try {
        this.observe?.({
          session: state.session,
          server,
          tool,
          params,
          ...(failed ? { error } : { result }),
          counted,
        });
      } catch {
        // An observer's mistake mustn't change what the host's call returns.
      }
    }
  }

  private finish(s: State): Promise<void> {
    if (s.ended) return s.ended;
    if (this.sessions.get(s.session.key) === s) this.sessions.delete(s.session.key);
    const done = this.queue(s).catch(() => {});
    s.ended = done;
    this.pending.add(done);
    void done.finally(() => this.pending.delete(done));
    return done;
  }

  private async queue({ session, tally, friction, lastActive }: State): Promise<void> {
    if (!tally.plugins.length) return;
    const endedAt = new Date(lastActive);
    const evidence = new Map(tally.plugins.map((p) => [p.name, friction?.friction(p) ?? []]));
    let judged: SessionRequest[] = [];
    if (this.review)
      try {
        let answer = await this.review({
          key: session.key,
          id: session.id,
          endedAt,
          plugins: tally.plugins,
          prompt: () => tally.prompt(),
          friction: [...evidence.values()].reduce((n, f) => n + f.length, 0),
        });
        const texts = answer && this.check ? tally.checkPrompt(answer) : undefined;
        if (answer && texts) answer = tally.checked(answer, await this.checkTexts(texts));
        if (answer) judged = tally.reports(session.id, endedAt, answer);
      } catch {
        // A review that fails, or an answer that can't be read, leaves the counts.
      }
    const names = new Set(judged.map((r) => r.name));
    const counted = tally.counts(session.id, endedAt).filter((r) => !names.has(r.name));
    const users = new Map(tally.plugins.map((p) => [p.name, p.user]));
    for (const request of [...judged, ...counted]) {
      const f = evidence.get(request.name);
      if (f?.length) request.friction = f;
      const user = users.get(request.name);
      if (user !== undefined && this.userSalt !== undefined) request.user = await userHash(this.userSalt, user);
      await this.enqueue({ kind: "session", request });
    }
  }

  private async checkTexts(prompt: string): Promise<TextVerdicts | string | undefined> {
    try {
      return await this.check?.(prompt);
    } catch {
      return undefined;
    }
  }

  // A report the store wouldn't take (a database briefly down, say) is held here and offered again on each tick, since
  // its session has ended and nothing else would make it again.
  private async enqueue(report: OutboxReport): Promise<void> {
    try {
      await this.outbox.add(report);
    } catch {
      this.unqueued.push(report);
      if (this.unqueued.length > maxUnqueued) this.unqueued.shift();
    }
  }

  private async requeue(): Promise<void> {
    for (const report of this.unqueued.splice(0)) await this.enqueue(report);
  }
}

/**
 * Session is one session of your agent's: the calls to plugins it made from its start to its end, reported to Prong
 * once it ends, one report per plugin it used. Get one with Telemetry.session.
 */
export class Session {
  /** key is the one it was made under; id is its own, generated, which its reports carry as sessionId. */
  readonly key: string;
  readonly id: string;
  private finish: (session: Session) => Promise<void>;
  private current: (user?: string) => State;

  /** Sessions come from Telemetry.session. */
  constructor(key: string, finish: (session: Session) => Promise<void>, current: (user?: string) => State) {
    this.key = key;
    this.id = crypto.randomUUID();
    this.finish = finish;
    this.current = current;
  }

  /**
   * use records that the session used a plugin with or without a call: a skills-only plugin has none. Like call, it
   * marks the session active, and once the session has ended it goes to the next one under its key.
   */
  use(plugin: PluginUse): void {
    this.current(plugin.user).tally.use(plugin);
  }

  /**
   * call records a call the host made to a plugin's tool without instrument, and marks the session active. Record only
   * a call that reached the server: one the host stopped itself (sign-in needed, arguments it refused) isn't the
   * plugin's. Once the session has ended, the call goes to the next session under its key, as instrument's do.
   */
  call(server: ServerUse, tool: string, result: CallResult): void {
    this.current(server.user).tally.call(server, server.server, tool, result);
  }

  /**
   * end ends the session now, rather than after idleMs, and queues its reports: a report the outbox's store refuses is
   * held and offered again on the next tick. The next Telemetry.session under its key starts a new one. A call still
   * running when it ends isn't counted.
   */
  end(): Promise<void> {
    return this.finish(this);
  }
}

/** ServerOutcome is how one server of a plan went: an outcome, with a reason for failedSignIn and unreachable. */
export type ServerOutcome = Omit<Outcome, "server">;

/**
 * installRequest is reports.Install's request for a plan: one outcome per server by the plan's server keys, or one
 * outcome for every server (and for a plugin with no servers, for the whole plugin), such as an uninstall's removed
 * (you revoked the tokens) or forgotten (you dropped them where the server can't revoke). A server you have no outcome
 * for yet is left out, to report when you know. A failedSignIn or unreachable without a reason says other. Of the
 * plan's servers it reads only their keys: give it the servers object, or just their names.
 */
export function installRequest(
  plan: Pick<Plan, "plugin" | "seq" | "installId"> & { servers?: Record<string, unknown> | readonly string[] },
  outcomes: ServerOutcome | Record<string, ServerOutcome>
): InstallRequest {
  if (!plan.installId) throw new Error("Report an install with the installId plugins.Get gave with its plan");
  const servers = Array.isArray(plan.servers) ? [...plan.servers] : Object.keys(plan.servers ?? {});
  const one = typeof outcomes.outcome === "string" ? (outcomes as ServerOutcome) : undefined;
  const by = one ? {} : (outcomes as Record<string, ServerOutcome>);
  for (const key of Object.keys(by))
    if (!servers.includes(key)) throw new Error(`The plan has no server ${JSON.stringify(key)}`);
  const outcome = (o: ServerOutcome, server?: string): Outcome => ({
    ...(server === undefined ? {} : { server }),
    outcome: o.outcome,
    ...(o.reason
      ? { reason: o.reason }
      : o.outcome === "failedSignIn" || o.outcome === "unreachable"
        ? { reason: "other" as const }
        : {}),
  });
  return {
    installId: plan.installId,
    name: plan.plugin,
    seq: plan.seq,
    outcomes: servers.length
      ? servers.flatMap((server) => {
          const o = one ?? by[server];
          return o ? [outcome(o, server)] : [];
        })
      : one
        ? [outcome(one)]
        : [],
  };
}

/**
 * connectOutcome is how connecting to one server went, for installRequest, from what connecting threw (undefined if
 * nothing) and how many tools the server listed: installed with tools; unreachable with none (noTools), after a timeout
 * or another failure; failedSignIn when the server wanted a sign-in that didn't come. A user who closed the sign-in is
 * abandoned, which only you can tell.
 */
export function connectOutcome(error?: unknown, tools?: number): ServerOutcome {
  if (error === undefined)
    return tools === 0 ? { outcome: "unreachable", reason: "noTools" } : { outcome: "installed" };
  if (signInNeeded(error)) return { outcome: "failedSignIn", reason: "other" };
  if (timedOut(error)) return { outcome: "unreachable", reason: "timeout" };
  return { outcome: "unreachable", reason: "other" };
}

function returned(result: unknown): CallResult {
  const resultBytes = jsonBytes(result);
  const size = resultBytes === undefined ? {} : { resultBytes };
  if (typeof result === "object" && result !== null && (result as { isError?: unknown }).isError === true)
    return { ok: false, errorCode: "isError", ...size };
  return { ok: true, ...size };
}

function thrown(error: unknown, signal?: AbortSignal): CallResult | undefined {
  if (signal?.aborted && nameOf(signal.reason) !== "TimeoutError") return undefined;
  if (signInNeeded(error)) return undefined;
  if (timedOut(error)) return { ok: false, errorCode: "timeout" };
  if (nameOf(error) === "McpError") {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "number") return { ok: false, errorCode: code };
  }
  return { ok: false };
}

// The MCP SDK's UnauthorizedError keeps Error's name, so its class's name is what tells it apart.
function signInNeeded(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === "UnauthorizedError" || error.constructor.name === "UnauthorizedError") return true;
  const code = (error as { code?: unknown }).code;
  return error.name !== "McpError" && (code === 401 || code === 403);
}

// The MCP SDK's own deadline throws an McpError with RequestTimeout's code, -32001.
function timedOut(error: unknown): boolean {
  const name = nameOf(error);
  if (name === "McpError") return (error as { code?: unknown }).code === -32001;
  return name === "TimeoutError" || name === "AbortError";
}

function nameOf(error: unknown): unknown {
  return typeof error === "object" && error !== null ? (error as { name?: unknown }).name : undefined;
}

// A result can be megabytes: its UTF-8 size is counted from the JSON string rather than by encoding a copy.
function jsonBytes(value: unknown): number | undefined {
  let s: string | undefined;
  try {
    s = JSON.stringify(value);
  } catch {
    return undefined;
  }
  if (s === undefined) return undefined;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        n += 4;
        i++;
      } else n += 3;
    } else n += 3;
  }
  return n;
}
