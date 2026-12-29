# Prong CLI sample

A small command-line agent that uses [Prong](https://prong.com/docs/) for its plugins. It searches Prong's directory,
installs a plugin for its one user (signing them in to the plugin's server through their browser), lets a model use the
plugin's tools, and tells Prong how the installs and tool calls went. It's a few hundred lines on `@prong/client`, the
MCP TypeScript SDK and the Anthropic SDK: copy it, and replace the parts your agent does its own way.

## What you need

- [Bun](https://bun.sh) 1.4 or later.
- A Prong sandbox key (`prong_test_…`). Make one on your agent's page in the [dashboard](https://prong.com/dashboard/),
  or have your coding agent sign up for one by following [skill.md](https://prong.com/docs/skill.md). A sandbox key
  sees Prong's [demo plugins](https://prong.com/docs/demo), and nothing it reports counts.
- For `chat` only, Claude API credentials: `ant auth login`, or set `ANTHROPIC_API_KEY`.

## Run it

```sh
bun install
export PRONG_KEY=prong_test_…

bun src/main.ts search demo
bun src/main.ts install prong-demo-notes        # opens your browser to sign in
bun src/main.ts call prong-demo-notes list_notes
bun src/main.ts call prong-demo-notes add_note '{"text": "hello"}'
bun src/main.ts chat                            # "add a demo note saying hi"
bun src/main.ts uninstall prong-demo-notes      # revokes the sign-in
```

`package.json` takes `@prong/client` from this repository (`link:../..`). When you copy the sample elsewhere, point
that at the published package, or at your copy of the client.

The other demo plugins fail on purpose, to show what the sample reports when a sign-in fails
(`prong-demo-broken-signin`), a tool never answers (`prong-demo-slow`) or a tool's results are wrong
(`prong-demo-bad-results`).

| Setting               | What it does                                                                                 |
| --------------------- | -------------------------------------------------------------------------------------------- |
| `PRONG_KEY`           | Your Prong key. Required.                                                                    |
| `PRONG_URL`           | Prong's API, `https://prong.com/v1/` unless set.                                             |
| `PRONG_HOST`          | The host profile Prong plans installs for: `native` unless set.                              |
| `PRONG_SAMPLE_HOME`   | Where the sample keeps what it installed and its sign-ins: `~/.prong-cli-sample` unless set. |
| `PRONG_REDIRECT_PORT` | The port on 127.0.0.1 your browser comes back to after signing in: 8976 unless set.          |
| `ANTHROPIC_MODEL`     | The model `chat` talks to: `claude-opus-5-5` unless set.                                     |
| `--no-browser`        | Print the sign-in URL without opening it, for a machine you reach over SSH.                  |
| `--no-telemetry`      | Send Prong nothing: no install reports, no counts of tool calls.                             |
| `--server KEY=URL`    | Install with a server at another of its addresses, such as the EU's. `install` lists them.   |

## What it sends to Prong

How each install went (installed, or why not, by server) and, for each run of `call` or `chat`, how many times it
called each tool, how many calls failed and with what error codes, how big the results were and how long the calls
took. Never the arguments, the results, what you typed or what the model said, and never a token: those stay on your
machine. `--no-telemetry` turns it all off.

## The files

| File               | What it does                                                                                                                                                                                                                                                                                     |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/main.ts`      | The commands. `install` gets the plugin's install plan from Prong, says why if it can't be installed here (its blockers), connects to each server and reports the outcome. `call` and `chat` connect to what's installed; `uninstall` revokes each sign-in with `revokeTokens` and reports that. |
| `src/connect.ts`   | Connecting to a server as the plan says. `oauthProvider` from `@prong/client` does the OAuth: registration, PKCE, the plan's scopes, and refreshing tokens. A server on 127.0.0.1 takes the browser's redirect back.                                                                             |
| `src/store.ts`     | The one JSON file the sample keeps, with what's installed and each sign-in. It's also the `OAuthStore` the provider keeps tokens in.                                                                                                                                                             |
| `src/telemetry.ts` | Everything sent to Prong, through `@prong/client`'s `Telemetry`: install reports, and the tool calls it counts on each MCP client.                                                                                                                                                               |
| `src/model.ts`     | The only file that knows the model is Claude. Rewrite it for another model's SDK and keep its shape.                                                                                                                                                                                             |

## What a real agent does differently

- **It seals tokens.** The sample writes tokens to `state.json` unencrypted (readable only by you), which is fine on
  your own machine and nowhere else. Keep them in your database, encrypted with a key you hold outside it.
- **It keys installs by user.** The sample has one user, so a sign-in is kept under `plugin/server`; an agent with users
  keeps one per user and server.
- **It may have its own host profile.** The sample plans for `native`, the built-in profile for an agent on its user's
  machine: DCR with a loopback redirect, and no CIMD, since it has no https URL to serve a client metadata document
  from ([Command-line and desktop agents](https://prong.com/docs/oauth#cli)). If your agent does more, add a profile on
  the dashboard so plans say what it can do ([Your own host profile](https://prong.com/docs/#profiles)): if you serve a
  client metadata document at an https URL, list `cimd` and pass its URL to `oauthProvider` as `clientMetadataUrl`.
- **It keeps its outbox.** The sample sends its reports as it exits, and drops any Prong didn't take. A long-running
  agent keeps them in its database (an `OutboxStore`), so they're sent after a restart.
- **It asks before running a tool that writes.** The plan's `approve` says what each tool may do. The sample's `chat`
  runs whatever the model asks for.
- **It keeps installs current.** Check `plugins.Updates` with the release you installed, and ask the user to sign in
  again when a release changes the connection
  ([Keep installs current](https://prong.com/docs/#current)).

## Where to go next

- [Prong for agent developers](https://prong.com/docs/): the whole API, in order.
- [Signing users in](https://prong.com/docs/oauth): every way a plan signs a user in, and what a store must do.
- [Reporting how plugins did](https://prong.com/docs/telemetry): what `Telemetry` sends, and what it never does.
- [The demo plugins](https://prong.com/docs/demo): what each one does and what to report.
- [The API reference](https://prong.com/docs/api).
