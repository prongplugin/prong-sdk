// A command-line agent that finds plugins in Prong's directory, installs them for its one user, and lets a model use
// their tools. See README.md.

import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";

import type { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import {
  Client,
  connectOutcome,
  plugins,
  revokeTokens,
  RpcError,
  type ServerOutcome,
} from "@prong/client";

import { allTools, connect, ConnectError } from "./connect";
import { conversation, type Tool, type ToolResult } from "./model";
import { authKey, LocalStore } from "./store";
import { type Reporting, reporting } from "./telemetry";

const usage = `Usage: bun src/main.ts [--no-browser] [--no-telemetry] [--server <key>=<url>] <command>

  search [words]                  find plugins
  install <plugin>                install one, signing in where it asks
  list                            the plugins installed
  call <plugin> <tool> [json]     call one of their tools (<server>__<tool> where it has several)
  chat                            talk to a model that can use their tools
  uninstall <plugin>              sign out and forget one

Set PRONG_KEY to your Prong key. See README.md for the rest.`;

const { values: flags, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    "no-browser": { type: "boolean" },
    "no-telemetry": { type: "boolean" },
    server: { type: "string", multiple: true },
  },
});
const [command, ...args] = positionals;

// The host profile Prong plans installs for: native, the built-in one for an agent on its user's machine, unless you've
// added your own.
const host = process.env.PRONG_HOST ?? "native";

async function main(): Promise<number> {
  const key = process.env.PRONG_KEY;
  if (!command || !key) {
    console.error(usage);
    return 2;
  }
  const prong = new Client({ key, baseUrl: process.env.PRONG_URL });
  const store = await LocalStore.open(
    process.env.PRONG_SAMPLE_HOME ?? join(homedir(), ".prong-cli-sample")
  );
  const reports = reporting(prong, !flags["no-telemetry"]);
  try {
    switch (command) {
      case "search":
        return await search(prong, args.join(" "));
      case "install":
        return await install(prong, store, reports, need(args[0], "install <plugin>"));
      case "list":
        return list(store);
      case "call": {
        const form = "call <plugin> <tool> [json]";
        return await call(store, reports, need(args[0], form), need(args[1], form), args[2]);
      }
      case "chat":
        return await chat(store, reports);
      case "uninstall":
        return await uninstall(store, reports, need(args[0], "uninstall <plugin>"));
    }
    console.error(usage);
    return 2;
  } finally {
    await reports.close();
  }
}

async function search(prong: Client, query: string): Promise<number> {
  const { plugins: cards } = await prong.call(plugins.Search, { query, host, limit: 10 });
  if (!cards.length) console.log("Nothing found.");
  for (const card of cards)
    console.log(
      `${card.name}  ${card.displayName}${card.demo ? " (demo)" : ""}\n    ${card.summary ?? ""}`
    );
  return 0;
}

async function install(
  prong: Client,
  store: LocalStore,
  reports: Reporting,
  name: string
): Promise<number> {
  const servers = Object.fromEntries(
    (flags.server ?? []).map((s) => [s.slice(0, s.indexOf("=")), s.slice(s.indexOf("=") + 1)])
  );
  const { plan } = await prong.call(plugins.Get, { name, host, servers });
  for (const [server, s] of Object.entries(plan.servers)) {
    if (!s.choices || servers[server]) continue;
    console.log(`${server} has other addresses. To use one, install again with --server:`);
    for (const c of s.choices)
      console.log(
        `  --server ${server}=${c.url}  ${c.default ? "(this one) " : ""}${c.title ?? ""} ${c.note ?? ""}`
      );
  }
  if (!plan.installable) {
    console.error(`${plan.plugin} can't be installed here:`);
    for (const b of plan.blockers ?? []) console.error(`  ${b.code}: ${b.detail}`);
    return 1;
  }
  const outcomes: Record<string, ServerOutcome> = {};
  for (const [server, s] of Object.entries(plan.servers)) {
    let mcp: McpClient | undefined;
    try {
      mcp = await connect(authKey(plan.plugin, server), s, store, {
        signIn: true,
        openBrowser: !flags["no-browser"],
      });
      const tools = await allTools(mcp);
      outcomes[server] = connectOutcome(undefined, tools.length);
      console.log(`${server}: ${tools.map((t) => t.name).join(", ") || "no tools"}`);
    } catch (e) {
      outcomes[server] = e instanceof ConnectError ? e.outcome : connectOutcome(e);
      console.error(`${server}: ${(e as Error).message}`);
    } finally {
      await mcp?.close();
    }
  }
  await reports.reportInstall(plan, outcomes);
  if (Object.values(outcomes).some((o) => o.outcome !== "installed")) return 1;
  await store.install({
    plugin: plan.plugin,
    seq: plan.seq,
    installId: plan.installId,
    servers: plan.servers,
  });
  console.log(`Installed ${plan.plugin}.`);
  for (const prompt of plan.verify.starterPrompts ?? []) console.log(`  Try: ${prompt}`);
  return 0;
}

function list(store: LocalStore): number {
  for (const i of store.installs()) console.log(`${i.plugin} (release ${i.seq})`);
  return 0;
}

interface ConnectedTool {
  mcp: McpClient;
  tool: string;
  description?: string;
  inputSchema: Record<string, unknown>;
}

/**
 * connectAll connects to every server of the installed plugins (or of one), each client counted by telemetry, and
 * gives their tools by the name the model sees: plugin__tool, or plugin__server__tool for a plugin with several
 * servers, whose tools may share names.
 */
async function connectAll(store: LocalStore, reports: Reporting, only?: string) {
  const tools = new Map<string, ConnectedTool>();
  const clients: McpClient[] = [];
  for (const installed of store.installs()) {
    if (only && installed.plugin !== only) continue;
    const servers = Object.entries(installed.servers);
    for (const [server, s] of servers) {
      const prefix = servers.length > 1 ? `${installed.plugin}__${server}` : installed.plugin;
      const key = authKey(installed.plugin, server);
      const connected = await connect(key, s, store, { signIn: false, openBrowser: false });
      clients.push(connected);
      const mcp = reports.instrument(connected, {
        name: installed.plugin,
        seq: installed.seq,
        installId: installed.installId!,
        server,
      });
      for (const t of await allTools(mcp))
        tools.set(`${prefix}__${t.name}`, {
          mcp,
          tool: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
        });
    }
  }
  return { tools, close: () => Promise.all(clients.map((c) => c.close())) };
}

async function callTool(mcp: McpClient, tool: string, input: unknown): Promise<ToolResult> {
  const result = await mcp.callTool({ name: tool, arguments: input as Record<string, unknown> });
  const content = (result.content ?? []) as { type: string; text?: string }[];
  const text = content.map((c) => (c.type === "text" ? c.text : JSON.stringify(c))).join("\n");
  return { text, isError: result.isError === true };
}

async function call(
  store: LocalStore,
  reports: Reporting,
  plugin: string,
  tool: string,
  json = "{}"
): Promise<number> {
  if (!store.installed(plugin)) {
    console.error(`${plugin} isn't installed.`);
    return 1;
  }
  const { tools, close } = await connectAll(store, reports, plugin);
  try {
    const found = tools.get(`${plugin}__${tool}`);
    if (!found) {
      console.error(`${plugin} has no tool ${tool}.`);
      return 1;
    }
    const result = await callTool(found.mcp, found.tool, JSON.parse(json));
    console.log(result.text);
    return result.isError ? 1 : 0;
  } finally {
    await close();
  }
}

async function chat(store: LocalStore, reports: Reporting): Promise<number> {
  const { tools, close } = await connectAll(store, reports);
  const offered: Tool[] = [...tools].map(([name, t]) => ({
    name,
    description: t.description,
    inputSchema: t.inputSchema,
  }));
  const convo = conversation(offered, (name, input) => {
    const t = tools.get(name);
    return t
      ? callTool(t.mcp, t.tool, input)
      : Promise.resolve({ text: `No tool ${name}`, isError: true });
  });
  const rl = createInterface({ input: process.stdin, output: process.stdout, prompt: "> " });
  console.log(
    `${offered.length} tools from ${store.installs().length} plugins. An empty line ends the chat.`
  );
  try {
    rl.prompt();
    for await (const line of rl) {
      if (!line.trim()) break;
      console.log(await convo.send(line));
      rl.prompt();
    }
    return 0;
  } finally {
    rl.close();
    await close();
  }
}

async function uninstall(store: LocalStore, reports: Reporting, plugin: string): Promise<number> {
  const installed = store.installed(plugin);
  if (!installed) {
    console.error(`${plugin} isn't installed.`);
    return 1;
  }
  const outcomes: Record<string, ServerOutcome> = {};
  for (const [server, { signIn }] of Object.entries(installed.servers))
    outcomes[server] = {
      outcome: await revokeTokens({ store, install: authKey(plugin, server), signIn }),
    };
  await store.uninstall(plugin);
  await reports.reportInstall(installed, outcomes);
  console.log(`Uninstalled ${plugin}.`);
  return 0;
}

function need(arg: string | undefined, form: string): string {
  if (arg) return arg;
  console.error(`Usage: ${form}`);
  process.exit(2);
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(
      e instanceof RpcError ? `Prong: ${e.message} (${e.reason})` : (e as Error).message
    );
    process.exit(1);
  }
);
