# prong

Prong's Python client for agent developers. [Prong](https://prong.com/docs/) is a directory of agent plugins (MCP
servers and skills), each tested against a common standard. With this client your agent searches it, gets an install
plan for its host, signs users in to a plugin's servers on the MCP Python SDK, keeps installs current, and reports how
installs and tool calls went, without asking your model. Prong never sees your users' credentials.

The client is open source. It needs Python 3.11 or later and `cryptography`, for checking Prong's signatures. The
`mcp` extra adds `prong.oauth`, the sign-in for the MCP Python SDK (version 2).

## Install

```sh
pip install "prong[mcp]"
```

## Use

You need a Prong key: a sandbox key (`prong_test_…`) while you build, from your agent's page on the
[dashboard](https://prong.com/dashboard/), and a secret key (`prong_sk_…`) on your backend in production.

```python
import httpx2
from mcp import Client as McpClient
from mcp.client.streamable_http import streamable_http_client
from prong import Client, ServerUse, Telemetry, connect_outcome
from prong.oauth import memory_store, oauth_provider

prong = Client(os.environ["PRONG_KEY"])
telemetry = Telemetry(prong)

found = prong.plugins.search({"query": "notes"})["plugins"]
plan = prong.plugins.get({"name": found[0]["name"], "host": "agent-plugins"})["plan"]
key, server = next(iter(plan["servers"].items()))
url = server["remote"]["url"]

provider = oauth_provider(
    url, memory_store(), f"{user_id}:{key}", sign_in=server["signIn"],  # keep sign-ins in your database, sealed
    redirect_url=f"https://agent.example/oauth/callback/{plan['plugin']}",
    client_metadata_url="https://agent.example/oauth/client.json",
    client_metadata={"client_name": "My agent"},
    redirect_to_authorization=send_user_to,  # your redirect URL calls: await provider.finish(state, code, iss)
)
async with McpClient(streamable_http_client(url, http_client=httpx2.AsyncClient(auth=provider))) as mcp:
    tools = (await mcp.list_tools()).tools
    await telemetry.report_install(plan, {key: connect_outcome(None, len(tools))})
    counted = telemetry.instrument(mcp, ServerUse(plan["plugin"], plan["seq"], plan["installId"], server=key))
    await counted.call_tool(tools[0].name, {})
await telemetry.close()
```

The API's methods are plain calls (`prong.plugins.search`), and `Telemetry` and `prong.oauth` are async. A sign-in
waits in the process that started it, for your redirect URL to call `provider.finish` there. Give each plugin a redirect
URL of its own, as here, and finish there only sign-ins to that plugin ([why](https://prong.com/docs/oauth#redirect)).

Some servers list their tools without a sign-in: where the plan's `signIn` is `oauth`, check
`await provider.signed_in()` before you report the plugin installed.

The provider refreshes an access token that expires within a minute; `refresh_before` (seconds) widens that. A host
that hands the tokens to something else to call the server with, and refreshes them on a schedule, sets it to at least
its interval, or calls `await provider.refresh()` to refresh now. Both run under the store's lock, and `refresh` raises
a `TokenError` whose `reconnect` is set when the refresh token is no good any more. When a refresh fails for another
reason, such as the network or a 5xx, the tokens stay, and once the access token has expired a request fails with that
reason: try later rather than ask the user to sign in.

To count people across reinstalls and devices rather than installs, give `Telemetry` a `user_salt` and give each
`ServerUse` (or `PluginUse`) and `report_install` your own stable id for the user, as `user=`. Reports carry only
`user_hash(user_salt, user)`, never the id. Make the salt once with `new_user_salt()`, store it like a secret and never
rotate it: a new salt makes every user new.

## What's in it

| Module                                                           |                                                                                                       |
| ---------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `Client`                                                         | Prong's API: `client.plugins.search({...})`, `client.reports.install({...})`. Generated               |
| `prong.oauth`: `oauth_provider`, `revoke_tokens`, `memory_store` | Signing users in to the servers a plan names on the MCP SDK, and revoking at an uninstall             |
| `Telemetry`, `Outbox`, `install_request`, `connect_outcome`      | Counting tool calls and reporting sessions and installs without your model, from a queue with retries |
| `user_hash`, `new_user_salt`                                     | De-identifying users, which `Telemetry` does for you with its `user_salt`                             |
| `FrictionLog`, `argument_shape`, `clean_message`                 | Friction evidence without values, which `Telemetry` collects for you                                  |
| `agent_client_auth`, `unheld`, `exchange_code`, `refresh_tokens` | Signing in with an OAuth client you registered yourself, and your backend's token requests with it    |
| `fill_url`                                                       | Filling in and checking a per-customer server's URL                                                   |
| `Verifier`, `SignatureError`                                     | Checking Prong's signatures, which `Client` does by default                                           |

## Learn more

- [Quickstart](https://prong.com/docs/): every step, in order.
- [Signing users in](https://prong.com/docs/oauth) and [Reporting how plugins did](https://prong.com/docs/telemetry).
- [API reference](https://prong.com/docs/api).

## Development

The modules that start with `# Code generated` are written from Prong's API declarations, so change those rather than
the modules. The rest are written by hand.

```sh
pip install -e ".[mcp]"
python -m unittest discover -s tests
```
