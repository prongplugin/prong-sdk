// Connecting to a plugin's server as its plan says, and signing the user in through their browser when the server
// asks: @prong/client's oauthProvider does the OAuth (registration, PKCE, tokens, refresh), and a small server on
// 127.0.0.1 takes the browser's redirect back.

import { spawn } from "node:child_process";
import { createServer } from "node:http";

import { auth, UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  connectOutcome,
  type OAuthProvider,
  oauthProvider,
  type OAuthStore,
  type plan,
  type ServerOutcome,
  SignInError,
} from "@prong/client";

/**
 * redirectPort is where the browser comes back to after sign-in. It's fixed, not picked at random each run, since a
 * client signs in only with the redirect URI it's registered with. An agent with users gives each plugin a path of its
 * own; this one keeps to one, which a client a plugin's developer registered for command-line agents may name.
 */
export const redirectPort = Number(process.env.PRONG_REDIRECT_PORT ?? 8976);
const redirectUrl = `http://127.0.0.1:${redirectPort}/callback`;
const signInTimeoutMs = 5 * 60_000;

/** ConnectError is a server the sample couldn't connect to, with the outcome to report for it. */
export class ConnectError extends Error {
  constructor(
    message: string,
    readonly outcome: ServerOutcome
  ) {
    super(message);
  }
}

export interface ConnectOptions {
  /** signIn lets connect send the user to sign in; without it, a server that wants a sign-in is an error. */
  signIn: boolean;
  /** openBrowser opens the sign-in page; without it, the URL is only printed. */
  openBrowser: boolean;
}

/**
 * connect connects to one server, under key in the store, and returns the MCP client. It throws a ConnectError when it
 * can't.
 */
export async function connect(
  key: string,
  server: plan.Server,
  store: OAuthStore,
  options: ConnectOptions
): Promise<McpClient> {
  if (server.signIn.type === "apiKey")
    throw new ConnectError("This server takes an API key, which this sample doesn't ask for.", {
      outcome: "failedSignIn",
      reason: "other",
    });
  let signInUrl: URL | undefined;
  const provider =
    server.signIn.type === "oauth"
      ? oauthProvider({
          store,
          install: key,
          signIn: server.signIn,
          redirectUrl,
          clientMetadata: { client_name: "Prong CLI sample" },
          redirectToAuthorization: (url) => {
            signInUrl = url;
          },
        })
      : undefined;

  const first = transport(server.remote, provider);
  try {
    const mcp = await open(first);
    if (!provider || !options.signIn || (await provider.signedIn())) return mcp;
    // This server lists its tools to anyone, and would ask for the sign-in only when one is called.
    await mcp.close();
    await auth(provider, {
      serverUrl: server.remote.url,
      scope: await provider.signInScope(),
      fetchFn: provider.fetch,
    });
    if (!signInUrl) throw new Error("the server didn't ask for a sign-in");
  } catch (e) {
    if (!(e instanceof UnauthorizedError && provider && signInUrl)) throw failed(e);
  }
  if (!options.signIn)
    throw new ConnectError(
      "You're signed out of this server. Install the plugin again to sign in.",
      {
        outcome: "failedSignIn",
        reason: "other",
      }
    );
  const code = await userSignsIn(signInUrl, provider, options.openBrowser);
  try {
    await first.finishAuth(code);
  } catch (e) {
    throw new ConnectError(`The sign-in failed: ${(e as Error).message}`, {
      outcome: "failedSignIn",
      reason: "tokenExchange",
    });
  }
  try {
    return await open(transport(server.remote, provider));
  } catch (e) {
    throw failed(e);
  }
}

/** transport is the plan's transport for the server, with its headers. */
function transport(remote: plan.Server["remote"], provider?: OAuthProvider) {
  const options = {
    requestInit: { headers: remote.headers },
    ...(provider && { authProvider: provider, fetch: provider.fetch }),
  };
  return remote.type === "sse"
    ? new SSEClientTransport(new URL(remote.url), options)
    : new StreamableHTTPClientTransport(new URL(remote.url), options);
}

async function open(t: SSEClientTransport | StreamableHTTPClientTransport): Promise<McpClient> {
  const client = new McpClient({ name: "prong-cli-sample", version: "1.0.0" });
  await client.connect(t);
  return client;
}

/** allTools lists a server's tools, every page of them. */
export async function allTools(mcp: McpClient) {
  const tools = [];
  let cursor: string | undefined;
  do {
    const page = await mcp.listTools(cursor === undefined ? undefined : { cursor });
    tools.push(...page.tools);
    cursor = page.nextCursor;
  } while (cursor);
  return tools;
}

function failed(e: unknown): ConnectError {
  if (e instanceof ConnectError) return e;
  const outcome: ServerOutcome =
    e instanceof SignInError ? { outcome: "failedSignIn", reason: "other" } : connectOutcome(e);
  const what =
    outcome.outcome === "failedSignIn" ? "The sign-in failed" : "Couldn't reach the server";
  return new ConnectError(`${what}: ${(e as Error).message ?? e}`, outcome);
}

/** userSignsIn sends the user to sign in, and waits for the browser to come back with the code. */
async function userSignsIn(
  url: URL,
  provider: OAuthProvider,
  openBrowser: boolean
): Promise<string> {
  const server = createServer();
  const back = new Promise<URLSearchParams>((resolve) =>
    server.on("request", (req, res) => {
      const at = new URL(req.url ?? "/", redirectUrl);
      if (at.pathname !== "/callback") {
        res.writeHead(404).end();
        return;
      }
      res
        .writeHead(200, { "Content-Type": "text/plain" })
        .end("Done. You can close this tab and go back to your terminal.");
      resolve(at.searchParams);
    })
  );
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(redirectPort, "127.0.0.1", resolve);
  });
  const gaveUp = new Promise<undefined>((resolve) => {
    const timer = setTimeout(resolve, signInTimeoutMs);
    server.once("close", () => clearTimeout(timer));
  });
  try {
    console.error(`Sign in, in your browser:\n  ${url.href}`);
    if (openBrowser) openInBrowser(url.href);
    const q = await Promise.race([back, gaveUp]);
    if (!q)
      throw new ConnectError("Nobody signed in within five minutes.", { outcome: "abandoned" });
    const error = q.get("error");
    if (error === "access_denied")
      throw new ConnectError("The sign-in was declined.", { outcome: "abandoned" });
    if (error)
      throw new ConnectError(`The sign-in failed: ${error}`, {
        outcome: "failedSignIn",
        reason: "other",
      });
    const known = await provider
      .verifyState(q.get("state") ?? "", q.get("iss") ?? undefined)
      .catch((e: unknown) => {
        throw failed(e);
      });
    if (!known)
      throw new ConnectError("The sign-in came back with a state it wasn't sent with.", {
        outcome: "failedSignIn",
        reason: "other",
      });
    return q.get("code") ?? "";
  } finally {
    server.close();
  }
}

function openInBrowser(url: string) {
  const command = { darwin: "open", win32: "explorer" }[process.platform as string] ?? "xdg-open";
  spawn(command, [url], { stdio: "ignore", detached: true })
    .on("error", () => {})
    .unref();
}
