# @prong/client

Prong's TypeScript client for agent developers. [Prong](https://prong.com/docs/) is a directory of agent plugins (MCP
servers and skills), each tested against a common standard. With this client your agent searches it, gets an install
plan for its host, signs users in to a plugin's servers on the MCP TypeScript SDK, keeps installs current, and reports
how installs and tool calls went, without asking your model. Prong never sees your users' credentials.

The client is open source. It has no runtime dependencies, and works with `@modelcontextprotocol/sdk` 1.x without
depending on it.

## Install

```sh
npm install @prong/client   # or: bun add @prong/client
```

The package holds the TypeScript source, which Bun runs as is, and in `dist/` the JavaScript and type declarations
that Node.js, bundlers and TypeScript use.

## Use

You need a Prong key: a sandbox key (`prong_test_…`) while you build, from your agent's page on the
[dashboard](https://prong.com/dashboard/), and a secret key (`prong_sk_…`) on your backend in production.

```ts
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  Client,
  connectOutcome,
  memoryStore,
  oauthProvider,
  plugins,
  Telemetry,
} from "@prong/client";

const prong = new Client({ key: process.env.PRONG_KEY! });
const telemetry = new Telemetry({ client: prong });

const { plugins: found } = await prong.call(plugins.Search, { query: "notes" });
const { plan } = await prong.call(plugins.Get, { name: found[0]!.name, host: "agent-plugins" });
const [key, server] = Object.entries(plan.servers)[0]!;

const provider = oauthProvider({
  store: memoryStore(), // keep sign-ins in your own database, sealed, in production
  install: `${userId}:${key}`,
  signIn: server.signIn,
  redirectUrl: `https://agent.example/oauth/callback/${plan.plugin}`,
  clientMetadataUrl: "https://agent.example/oauth/client.json",
  clientMetadata: { client_name: "My agent" },
  redirectToAuthorization: (url) => sendUserTo(url),
});
const mcp = new McpClient({ name: "my-agent", version: "1.0.0" });
await mcp.connect(
  new StreamableHTTPClientTransport(new URL(server.remote.url), {
    authProvider: provider,
    fetch: provider.fetch,
  })
);
const { tools } = await mcp.listTools();
await telemetry.reportInstall(plan, { [key]: connectOutcome(undefined, tools.length) });

const counted = telemetry.instrument(mcp, {
  name: plan.plugin,
  seq: plan.seq,
  installId: plan.installId!,
  server: key,
});
await counted.callTool({ name: tools[0]!.name, arguments: {} });
await telemetry.close();
```

When the server wants a sign-in, `connect` throws the SDK's `UnauthorizedError` once the user has been sent to sign in.
At your redirect URL, check the state and finish:
`if (await provider.verifyState(state, iss)) await transport.finishAuth(code)`, with the `iss` parameter where there is
one. Give each plugin a redirect URL of its own, as here, and finish there only sign-ins to that plugin
([why](https://prong.com/docs/oauth#redirect)).

Some servers list their tools without a sign-in: where the plan's `signIn` is `oauth`, check `await provider.signedIn()`
before you report the plugin installed.

The provider refreshes an access token that expires within a minute; `refreshBeforeMs` widens that. A host that hands
the tokens to something else to call the server with, and refreshes them on a schedule, sets it to at least its
interval, or calls `provider.refresh()` to refresh now. Both run under the store's lock, and `refresh` throws a
`TokenError` whose `reconnect` is set when the refresh token is no good any more. When a refresh fails for another
reason, such as the network or a 5xx, the tokens stay, and once the access token has expired a request fails with that
reason: try later rather than ask the user to sign in.

## What's in it

| Module                                                                 |                                                                                                                    |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `Client`, `plugins`, `reports`, `setups`, `servers`, `embed`, `agents` | Prong's API, a method object per call: `prong.call(plugins.Search, {...})`. Generated from Prong's declarations    |
| `oauthProvider`, `revokeTokens`, `memoryStore`                         | Signing users in to the servers a plan names, as the MCP SDK's `OAuthClientProvider`, and revoking at an uninstall |
| `Telemetry`, `Outbox`, `installRequest`, `connectOutcome`              | Counting tool calls and reporting sessions and installs without your model, from a queue with retries              |
| `withAgentClient`, `unheld`, `exchangeCode`, `refreshTokens`           | Signing in with an OAuth client you registered yourself, and your backend's token requests with it                 |
| `fillUrl`                                                              | Filling in and checking a per-customer server's URL                                                                |
| `Verifier`, `SignatureError`                                           | Checking Prong's signatures, which `Client` does by default                                                        |

## Learn more

- [Quickstart](https://prong.com/docs/): every step, in order.
- [Signing users in](https://prong.com/docs/oauth) and [Reporting how plugins did](https://prong.com/docs/telemetry).
- [The CLI sample](examples/cli/README.md): a whole command-line agent on this client.
- [API reference](https://prong.com/docs/api).

## Development

The files in `src/` that start with `// Code generated` are written from Prong's API declarations, so change those
rather than the files. The rest are written by hand.

```sh
bun install
bun test
bun run check
```
