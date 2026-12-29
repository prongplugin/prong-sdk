// Everything the sample tells Prong goes through here, by @prong/client's Telemetry: how each install went, and for
// each run of call or chat, how many calls it made to each tool, how many failed and with what codes, how big the
// results were and how long they took. Never the arguments, the results or anything the user typed, and no model
// call. --no-telemetry turns all of it off.

import {
  type Client,
  MemoryOutboxStore,
  type plan,
  type ServerOutcome,
  type ServerUse,
  Telemetry,
  type ToolCaller,
} from "@prong/client";

export interface Reporting {
  /** reportInstall queues how each of an install's servers went, by the plan's server keys. */
  reportInstall(
    install: Pick<plan.Plan, "plugin" | "seq" | "installId" | "servers">,
    outcomes: Record<string, ServerOutcome>
  ): Promise<void>;
  /** instrument counts the calls made through an MCP client to one server of an installed plugin. */
  instrument<C extends ToolCaller>(client: C, server: ServerUse): C;
  /** close ends this run's session and sends what's queued before the process exits. */
  close(): Promise<void>;
}

export function reporting(prong: Client, on: boolean): Reporting {
  if (!on)
    return {
      reportInstall: async () => {},
      instrument: (client) => client,
      close: async () => {},
    };
  // A command line runs for seconds, so there's no timer: close sends everything once. A long-running agent keeps
  // the outbox in its database (an OutboxStore), so what Prong didn't take is sent after a restart.
  const store = new MemoryOutboxStore();
  const telemetry = new Telemetry({ client: prong, store, intervalMs: 0 });
  return {
    reportInstall: (install, outcomes) => telemetry.reportInstall(install, outcomes),
    instrument: (client, server) => telemetry.instrument(client, server),
    async close() {
      await telemetry.close();
      if (store.size)
        console.error(`${store.size} reports to Prong couldn't be sent, and are dropped.`);
    },
  };
}
