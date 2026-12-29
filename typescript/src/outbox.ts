// Reports waiting to be sent to Prong, sent off the request path with retries. Not generated.

import { type Client, RpcError } from "./core.js";
import {
  type DroppedFriction,
  type DroppedText,
  Feedback,
  type FeedbackRequest,
  Install,
  type InstallRequest,
  Session,
  type SessionRequest,
} from "./reports.js";

/** OutboxReport is one report to send: a request for reports.Install, reports.Session or reports.Feedback. */
export type OutboxReport =
  | { kind: "install"; request: InstallRequest }
  | { kind: "session"; request: SessionRequest }
  | { kind: "feedback"; request: FeedbackRequest };

/** OutboxEntry is a queued report as its store holds it. */
export interface OutboxEntry {
  /** id is the store's own, for remove and later. */
  id: string | number;
  report: OutboxReport;
  /** attempts is how many times sending it has failed. */
  attempts: number;
}

/**
 * OutboxStore holds the reports an Outbox sends. MemoryOutboxStore is the default; keep them in your database instead
 * so reports outlive a restart and several instances of your backend share one queue. A session report may say how a
 * session went in the model's words (its review and narrative), so a store that writes to disk should seal it.
 */
export interface OutboxStore {
  /** add queues a report, due at once. */
  add(report: OutboxReport): Promise<void>;
  /** due is up to limit reports whose time has come, longest waiting first. */
  due(limit: number): Promise<OutboxEntry[]>;
  /** remove drops a report, sent or refused. */
  remove(entry: OutboxEntry): Promise<void>;
  /** later counts a failed attempt and puts the report off for delayMs. */
  later(entry: OutboxEntry, delayMs: number): Promise<void>;
  /** waitingInstall says an install report for installId is still queued. */
  waitingInstall(installId: string): Promise<boolean>;
}

/** OutboxEvent is something an Outbox reports to its log: what happened, never a report's contents or Prong's message. */
export type OutboxEvent =
  | {
      /** Prong didn't keep some of a session report's texts: a sign the prompt that wrote them let a specific through. */
      event: "session_texts_dropped";
      texts: DroppedText[];
    }
  | {
      /** Prong didn't keep some of a session report's friction evidence, or its messages, each with why. */
      event: "session_friction_dropped";
      friction: DroppedFriction[];
    }
  | {
      /** Prong refused a report, which sending again wouldn't change, so it was dropped. */
      event: "install_report_refused" | "session_report_refused" | "feedback_report_refused";
      reason: string;
    };

/** OutboxOptions are an Outbox's settings, each with a default. */
export interface OutboxOptions {
  /** store holds the queue: a MemoryOutboxStore unless given. */
  store?: OutboxStore;
  /** batch is the most reports one flush sends: 16. */
  batch?: number;
  /** timeoutMs is how long one report may take to send: 5 seconds. */
  timeoutMs?: number;
  /** log hears what happened to reports Prong took only in part, or refused. Nothing by default. */
  log?: (event: OutboxEvent) => void;
}

/**
 * Outbox sends reports to Prong from a queue, so your request path never waits on Prong. A report that fails is
 * tried again later, backing off from 5 seconds to an hour, or after Prong's Retry-After when rate limited. Sending a
 * report twice changes nothing at Prong (an install's outcomes and a session's report are each taken once), so a
 * retry after a send that timed out is safe. A report Prong refuses is dropped, but for a session report whose
 * install's own report is still queued: Prong takes a session report only once the install is reported.
 */
export class Outbox {
  readonly store: OutboxStore;
  private client: Client;
  private batch: number;
  private timeoutMs: number;
  private log: (event: OutboxEvent) => void;
  private running?: Promise<number>;

  constructor(client: Client, options: OutboxOptions = {}) {
    this.client = client;
    this.store = options.store ?? new MemoryOutboxStore();
    this.batch = options.batch ?? 16;
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.log = options.log ?? (() => {});
  }

  /** add queues a report, to go with the next flush. */
  add(report: OutboxReport): Promise<void> {
    return this.store.add(report);
  }

  /** flush sends the reports that are due, one batch, and says how many Prong took. Calls made while one runs share it. */
  flush(): Promise<number> {
    this.running ??= this.send().finally(() => {
      this.running = undefined;
    });
    return this.running;
  }

  private async send(): Promise<number> {
    let sent = 0;
    for (const entry of await this.store.due(this.batch)) {
      const { report } = entry;
      try {
        const options = { signal: AbortSignal.timeout(this.timeoutMs) };
        if (report.kind === "install") await this.client.call(Install, report.request, options);
        else if (report.kind === "feedback")
          await this.client.call(Feedback, report.request, options);
        else {
          const result = await this.client.call(Session, report.request, options);
          if (Array.isArray(result.textsDropped) && result.textsDropped.length)
            this.log({
              event: "session_texts_dropped",
              texts: result.textsDropped.map(({ field, reason }) => ({ field, reason })),
            });
          if (Array.isArray(result.frictionDropped) && result.frictionDropped.length)
            this.log({
              event: "session_friction_dropped",
              friction: result.frictionDropped.map(({ index, message, reason }) => ({
                index,
                ...(message ? { message } : {}),
                reason,
              })),
            });
        }
        await this.store.remove(entry);
        sent++;
      } catch (error) {
        if (
          error instanceof RpcError &&
          error.reason === "invalidArgument" &&
          !(report.kind === "session" && (await this.store.waitingInstall(report.request.installId)))
        ) {
          this.log({ event: `${report.kind}_report_refused`, reason: error.reason });
          await this.store.remove(entry);
          continue;
        }
        const seconds =
          error instanceof RpcError && error.reason === "rateLimited"
            ? Math.max(1, error.retryAfterSeconds ?? 60)
            : Math.min(3600, 5 * 2 ** Math.min(10, entry.attempts));
        await this.store.later(entry, seconds * 1000);
      }
    }
    return sent;
  }
}

/** MemoryOutboxStoreOptions are a MemoryOutboxStore's settings. */
export interface MemoryOutboxStoreOptions {
  /** max is the most reports it holds: past it, the longest waiting is dropped. 10,000 by default. */
  max?: number;
  /** now is the clock, in milliseconds since the epoch: Date.now unless given. */
  now?: () => number;
}

/** MemoryOutboxStore is an OutboxStore in this process's memory: what's queued is lost when the process ends. */
export class MemoryOutboxStore implements OutboxStore {
  private entries: (OutboxEntry & { id: number; dueAt: number })[] = [];
  private next = 0;
  private max: number;
  private now: () => number;

  constructor(options: MemoryOutboxStoreOptions = {}) {
    this.max = options.max ?? 10_000;
    this.now = options.now ?? Date.now;
  }

  /** size is how many reports are queued. */
  get size(): number {
    return this.entries.length;
  }

  add(report: OutboxReport): Promise<void> {
    this.entries.push({ id: ++this.next, report, attempts: 0, dueAt: this.now() });
    if (this.entries.length > this.max) this.entries.shift();
    return Promise.resolve();
  }

  due(limit: number): Promise<OutboxEntry[]> {
    const at = this.now();
    return Promise.resolve(
      this.entries
        .filter((e) => e.dueAt <= at)
        .sort((a, b) => a.dueAt - b.dueAt || a.id - b.id)
        .slice(0, limit)
        .map(({ id, report, attempts }) => ({ id, report, attempts }))
    );
  }

  remove(entry: OutboxEntry): Promise<void> {
    this.entries = this.entries.filter((e) => e.id !== entry.id);
    return Promise.resolve();
  }

  later(entry: OutboxEntry, delayMs: number): Promise<void> {
    const e = this.entries.find((e) => e.id === entry.id);
    if (e) {
      e.attempts++;
      e.dueAt = this.now() + delayMs;
    }
    return Promise.resolve();
  }

  waitingInstall(installId: string): Promise<boolean> {
    return Promise.resolve(
      this.entries.some((e) => e.report.kind === "install" && e.report.request.installId === installId)
    );
  }
}
