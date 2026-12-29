# Prong SDK

Clients for [Prong](https://prong.com/docs/), for agent developers. Prong is a directory of agent plugins (MCP servers
and skills), each tested against a common standard. With these clients your agent searches the directory, gets an
install plan for its host, signs its users in to a plugin's servers on the MCP SDK, keeps installs current, and reports
how installs and tool calls went, without asking your model. Tokens stay in your agent's storage: Prong never sees your
users' credentials, and reports carry counts, error codes, argument shapes and scrubbed error messages, never the
arguments, the results or the conversation.

| Directory                                              | Package                                                               | Needs                                   |
| ------------------------------------------------------ | --------------------------------------------------------------------- | --------------------------------------- |
| [`typescript/`](typescript/)                           | [`@prong/client`](https://www.npmjs.com/package/@prong/client) on npm | Bun, or Node.js; MCP TypeScript SDK 1.x |
| [`python/`](python/)                                   | [`prong`](https://pypi.org/project/prong/) on PyPI                    | Python 3.11+; `prong[mcp]` for sign-in  |
| [`go/`](go/)                                           | `github.com/prongplugin/prong-sdk/go`                                 | Go 1.27+                                |
| [`typescript/examples/cli/`](typescript/examples/cli/) | A command-line sample agent                                           | Bun                                     |

```sh
npm install @prong/client
pip install "prong[mcp]"
go get github.com/prongplugin/prong-sdk/go
```

Each client's README has a short example. The [CLI sample](typescript/examples/cli/) is a whole agent on the
TypeScript client: search, install with a browser sign-in, tool calls, uninstall, and the reports Prong gets. Copy it
and replace the parts your agent does its own way.

You need a Prong key: a sandbox key (`prong_test_…`) while you build, from your agent's page on the
[dashboard](https://prong.com/dashboard/), and a secret key (`prong_sk_…`) on your backend in production.

## Documentation

- [Quickstart](https://prong.com/docs/): every step, in order.
- [Signing users in](https://prong.com/docs/oauth) and [Reporting how plugins did](https://prong.com/docs/telemetry).
- [API reference](https://prong.com/docs/api).

Until Prong launches, its documentation is open only to people signed in to its dashboard.

## Releases

The clients are released from GitHub Actions, together at one version or one at a time, by
[`.github/workflows/release.yml`](.github/workflows/release.yml): to npm and PyPI with provenance, and as a tag for the
Go module. A release's tag, such as `typescript/v0.1.0`, is the commit it was built from.

## Contributing

This repository is a copy of the `clients/` directory of Prong's main repository, which holds the API's declarations
and the generator that writes much of each client; every change there is copied here as a commit. Files that start
with `Code generated` are written from those declarations. Issues and pull requests are welcome: we make accepted
changes in the main repository, and they arrive here from it.

The shared test cases in [`testdata/`](testdata/) are run by all three clients' tests.

## Licence

[MIT](LICENSE).
