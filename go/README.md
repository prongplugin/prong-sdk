# Prong's Go client

Prong's Go client for agent developers. [Prong](https://prong.com/docs/) is a directory of agent plugins (MCP servers
and skills), each tested against a common standard. With this client your agent searches it, gets an install plan for
its host, signs users in to a plugin's servers on the [MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk),
keeps installs current, and reports how installs and tool calls went, without asking your model. Prong never sees your
users' credentials.

The client is open source. It needs Go 1.27 or later, for `crypto/mldsa`, which checks Prong's signatures. Only
`telemetry` and `oauth` depend on anything outside the standard library: the MCP Go SDK and `golang.org/x/oauth2`.

## Install

```sh
go get github.com/prongplugin/prong-sdk/go
```

## Use

You need a Prong key: a sandbox key (`prong_test_…`) while you build, from your agent's page on the
[dashboard](https://prong.com/dashboard/), and a secret key (`prong_sk_…`) on your backend in production.

```go
c, err := prong.NewClient(os.Getenv("PRONG_KEY"), nil)
t := telemetry.New(telemetry.Options{Client: c, UserSalt: os.Getenv("PRONG_USER_SALT")})
defer t.Close(context.Background())

found, err := plugins.Search(ctx, c, &plugins.SearchRequest{Query: "notes"})
got, err := plugins.Get(ctx, c, &plugins.GetRequest{Name: found.Plugins[0].Name, Host: "agent-plugins"})
p := &got.Plan
server := p.Servers["notes"]

h, err := oauth.NewHandler(oauth.Options{
	Store: &oauth.MemoryStore{}, // keep sign-ins in your own database, sealed, in production
	Install: userID + ":notes", SignIn: &server.SignIn,
	RedirectURL: "http://127.0.0.1:8976/callback/" + p.Plugin, Redirect: openBrowserAndWait,
})
session, err := mcp.NewClient(&mcp.Implementation{Name: "my-agent", Version: "1.0.0"}, nil).
	Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.Remote.URL, OAuthHandler: h}, nil)
_ = t.ReportInstallFor(ctx, p, userID, map[string]telemetry.ServerOutcome{"notes": telemetry.ConnectOutcome(err, -1)})

use := telemetry.ServerUse{Server: "notes",
	PluginUse: telemetry.PluginUse{Name: p.Plugin, Seq: p.Seq, InstallID: p.InstallID, User: userID}}
tools := t.Instrument(session, use, conversationID)
res, err := tools.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes"})
```

`PluginUse.User`, and `ReportInstallFor`'s user, are your agent's own stable id for the user, so Prong counts people
across reinstalls and devices; without one, each install counts as a user of its own. Reports carry only
`telemetry.UserHash(UserSalt, id)`, never the id. Make `UserSalt` once with `telemetry.NewUserSalt()`, keep it as you
keep a secret, and never change it: a new salt makes every user new.

A call fails with a `*prong.Error`; act on its `Reason`. `plugins.Get`'s plan and document, and the change feed's,
updates' and content's entries, are checked against Prong's signatures before they're returned; an answer that doesn't
check out fails with a `*prong.SignatureError`.

Give each plugin a redirect URL of its own, as here, and finish there only sign-ins to that plugin
([why](https://prong.com/docs/oauth#redirect)). Some servers list their tools without a sign-in: where the plan's
`signIn` is `oauth`, check `Handler.SignedIn` before you report the plugin installed.

A backend that can't wait for the sign-in returns `nil` from `Redirect` after handing the URL to its UI; the connection
then fails with `oauth.ErrSignInStarted`, and its redirect URL calls `Handler.Finish`.

At an uninstall, `oauth.RevokeTokens` revokes the install's grant at the authorization server that issued its tokens,
and says which outcome to report for it; drop the sign-in from your store after it.

The handler refreshes an access token that expires within a minute; `Options.RefreshBefore` widens that. A host that
hands the tokens to something else to call the server with, and refreshes them on a schedule, sets it to at least its
interval, or calls `Handler.Refresh` to refresh now. Both run under the store's lock, and `Refresh` fails with a
`*oauth.TokenError` whose `Reconnect` is set when the refresh token is no good any more. When a refresh fails for another
reason, such as the network or a 5xx, the tokens stay, and once the access token has expired a request fails with that
reason: try later rather than ask the user to sign in.

## Packages

| Package                                                      |                                                                                                                                                                   |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `prong`                                                      | The client, its errors, and the signature checks                                                                                                                  |
| `plugins`, `reports`, `setups`, `servers`, `embed`, `agents` | A function per method of each group                                                                                                                               |
| `model`, `plan`, `plugin`                                    | The types they share: the plan and the plugin document are Prong's published formats. `plan.FillURL` fills in and checks a per-customer server's URL              |
| `telemetry`                                                  | Counts each call to a plugin's tools through an MCP Go SDK session, with friction evidence, and reports sessions and installs; your model's judgement is optional |
| `outbox`                                                     | Sends reports from a queue, off your request path, with retries                                                                                                   |
| `oauth`                                                      | Signs your users in to the servers a plan names, as the MCP Go SDK's `auth.OAuthHandler`                                                                          |

`oauth.MemoryStore` and `outbox.MemoryStore` are for tests and samples: keep sign-ins and queued reports in your own
database, sealing the tokens and secrets.

## Learn more

- [Quickstart](https://prong.com/docs/): every step, in order.
- [Signing users in](https://prong.com/docs/oauth) and [Reporting how plugins did](https://prong.com/docs/telemetry).
- [API reference](https://prong.com/docs/api).

## Development

Everything but `outbox`, `telemetry`, `oauth`, `plan/fillurl.go`, and `client.go` and `signatures.go` in the root, is
written from Prong's API declarations, so change those rather than the files.

```sh
go test ./...
golangci-lint run
```
