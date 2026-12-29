import { expect, test } from "bun:test";
import { createHash } from "node:crypto";

import { auth, discoverOAuthServerInfo } from "@modelcontextprotocol/sdk/client/auth.js";

import {
  memoryStore,
  oauthProvider,
  type OAuthStore,
  revokeTokens,
  SignInError,
  TokenError,
} from "../src";
import type { plan } from "../src";

const serverUrl = "https://mcp.example/mcp";
const document = "https://agent.example/oauth/client.json";

/**
 * authorizationServer is an MCP server's authorization server, answering fetch in-process. A confidential one gives the
 * clients it registers a secret.
 */
function authorizationServer({ cimd = false, host = "as.example", confidential = false } = {}) {
  const issuer = `https://${host}`;
  const as = {
    registrations: 0,
    refreshes: 0,
    challenge: "",
    refreshToken: "",
    clients: [] as string[],
    secrets: [] as string[],
    revoked: [] as string[],
    refreshing: undefined as Promise<void> | undefined,
  };
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const fetch = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const form = new URLSearchParams(init?.body ? String(init.body) : "");
    const secret = form.get("client_secret");
    if (secret) as.secrets.push(secret);
    if (url.href === serverUrl)
      return new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": `Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp"`,
        },
      });
    if (url.pathname.startsWith("/.well-known/oauth-protected-resource"))
      return json({
        resource: serverUrl,
        authorization_servers: [issuer],
        scopes_supported: ["read", "write"],
      });
    if (url.pathname === "/.well-known/oauth-authorization-server")
      return json({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        registration_endpoint: `${issuer}/register`,
        revocation_endpoint: `${issuer}/revoke`,
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: [confidential ? "client_secret_post" : "none"],
        ...(cimd && { client_id_metadata_document_supported: true }),
      });
    if (url.pathname === "/register") {
      as.registrations++;
      return json(
        {
          ...JSON.parse(String(init?.body)),
          client_id: `registered-${as.registrations}`,
          ...(confidential && {
            client_secret: `secret-${host}-${as.registrations}`,
            token_endpoint_auth_method: "client_secret_post",
          }),
        },
        201
      );
    }
    if (url.pathname === "/revoke") {
      as.revoked.push(form.get("token") ?? "");
      return new Response(null, { status: 200 });
    }
    if (url.pathname === "/token") {
      as.clients.push(form.get("client_id") ?? "");
      if (form.get("grant_type") === "refresh_token") {
        if (form.get("refresh_token") !== as.refreshToken)
          return json({ error: "invalid_grant" }, 400);
        as.refreshes++;
        await as.refreshing;
      } else if (
        createHash("sha256").update(form.get("code_verifier")!).digest("base64url") !== as.challenge
      )
        return json({ error: "invalid_grant" }, 400);
      as.refreshToken = `refresh-${as.refreshes}`;
      return json({
        access_token: `access-${as.refreshes}`,
        refresh_token: as.refreshToken,
        token_type: "Bearer",
        expires_in: 3600,
        ...(form.get("grant_type") !== "refresh_token" && { scope: "read" }),
      });
    }
    return json({}, 404);
  };
  return { as, fetch };
}

function provider(
  store: OAuthStore,
  fetch: ReturnType<typeof authorizationServer>["fetch"],
  install: string,
  signIn: Pick<plan.SignIn, "use" | "scopes"> | undefined,
  redirectUrl = "http://127.0.0.1:8765/callback"
) {
  const sent: URL[] = [];
  const p = oauthProvider({
    store,
    install,
    signIn,
    redirectUrl,
    clientMetadataUrl: document,
    clientMetadata: { client_name: "Test agent" },
    redirectToAuthorization: (url) => {
      sent.push(url);
    },
    fetch,
  });
  return { p, sent };
}

/** signIn does what the transport and your redirect URL do: meet the challenge, send the user, finish with the code. */
async function signIn(p: ReturnType<typeof provider>["p"], sent: URL[], as: { challenge: string }) {
  await p.fetch(serverUrl);
  expect(await auth(p, { serverUrl, scope: await p.signInScope(), fetchFn: p.fetch })).toBe(
    "REDIRECT"
  );
  const url = sent.at(-1)!;
  as.challenge = url.searchParams.get("code_challenge")!;
  const state = url.searchParams.get("state")!;
  expect(await p.verifyState(state)).toBe(true);
  expect(await p.verifyState(state)).toBe(false);
  expect(await auth(p, { serverUrl, authorizationCode: "code", fetchFn: p.fetch })).toBe(
    "AUTHORIZED"
  );
  return url;
}

/** moving is an MCP server whose authorization server moves from a to b, each answering at its own host. */
function moving() {
  const a = authorizationServer({ host: "a.example", confidential: true });
  const b = authorizationServer({ host: "b.example", confidential: true });
  let at = a;
  const fetch = (input: string | URL | Request, init?: RequestInit) => {
    const host = new URL(String(input instanceof Request ? input.url : input)).host;
    return (host === "a.example" ? a : host === "b.example" ? b : at).fetch(input, init);
  };
  return {
    a: a.as,
    b: b.as,
    fetch,
    move() {
      at = b;
    },
  };
}

test("DCR registers once per authorization server and redirect URL, and asks for the plan's scopes with PKCE", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const dcr = { use: "dcr" as const, scopes: ["read"] };
  for (const install of ["first", "second"]) {
    const { p, sent } = provider(store, fetch, install, dcr);
    const url = await signIn(p, sent, as);
    expect(url.searchParams.get("client_id")).toBe("registered-1");
    expect(url.searchParams.get("scope")).toBe("read");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect((await p.tokens())?.access_token).toBe("access-0");
  }
  expect(as.registrations).toBe(1);
  const port = provider(store, fetch, "third", dcr, "http://127.0.0.1:9999/callback");
  expect((await signIn(port.p, port.sent, as)).searchParams.get("client_id")).toBe("registered-2");
});

test("CIMD offers the client document where the authorization server takes one, and fails where it doesn't", async () => {
  const taking = authorizationServer({ cimd: true });
  const { p, sent } = provider(memoryStore(), taking.fetch, "install", { use: "cimd" });
  expect((await signIn(p, sent, taking.as)).searchParams.get("client_id")).toBe(document);
  expect(taking.as.registrations).toBe(0);

  const refusing = authorizationServer();
  const other = provider(memoryStore(), refusing.fetch, "install", { use: "cimd" });
  await expect(auth(other.p, { serverUrl, fetchFn: other.p.fetch })).rejects.toBeInstanceOf(
    SignInError
  );
  expect(refusing.as.registrations).toBe(0);

  const none = oauthProvider({
    store: memoryStore(),
    install: "install",
    signIn: { use: "cimd" },
    redirectUrl: "http://127.0.0.1:8765/callback",
    clientMetadata: {},
    redirectToAuthorization: () => {},
    fetch: taking.fetch,
  });
  await expect(auth(none, { serverUrl, fetchFn: none.fetch })).rejects.toThrow(/clientMetadataUrl/);
});

test("a client's secret goes only to the authorization server it's registered with", async () => {
  const dcr = moving();
  const { p, sent } = provider(memoryStore(), dcr.fetch, "install", { use: "dcr" });
  await signIn(p, sent, dcr.a);
  dcr.move();
  await p.invalidateCredentials("discovery");
  expect((await signIn(p, sent, dcr.b)).searchParams.get("client_id")).toBe("registered-1");
  expect(dcr.b.secrets).toEqual(["secret-b.example-1"]);

  const customer = moving();
  const c = provider(memoryStore(), customer.fetch, "install", { use: "customerRegistered" });
  await c.p.setClient({
    client_id: "theirs",
    client_secret: "their-secret",
    issuer: "https://a.example",
  });
  await signIn(c.p, c.sent, customer.a);
  expect(customer.a.secrets).toEqual(["their-secret"]);
  customer.move();
  await c.p.invalidateCredentials("discovery");
  await expect(auth(c.p, { serverUrl, fetchFn: c.p.fetch })).rejects.toBeInstanceOf(SignInError);
  expect([customer.b.secrets, customer.b.registrations]).toEqual([[], 0]);

  // A client with a secret and no issuer could be sent anywhere: it's refused, and not used if stored regardless.
  const unbound = { client_id: "theirs", client_secret: "their-secret" };
  await expect(c.p.setClient(unbound)).rejects.toBeInstanceOf(SignInError);
  const anywhere = moving();
  const store = memoryStore();
  await store.set("install", "client", unbound);
  const u = provider(store, anywhere.fetch, "install", { use: "customerRegistered" });
  await expect(auth(u.p, { serverUrl, fetchFn: u.p.fetch })).rejects.toBeInstanceOf(SignInError);
  expect(anywhere.a.secrets).toEqual([]);
});

test("revokeTokens revokes the grant where it was issued, and nowhere else", async () => {
  const dcr = moving();
  const store = memoryStore();
  const { p, sent } = provider(store, dcr.fetch, "install", { use: "dcr" });
  await signIn(p, sent, dcr.a);
  const options = { store, install: "install", signIn: { use: "dcr" as const }, fetch: dcr.fetch };
  expect(await revokeTokens(options)).toBe("removed");
  expect([dcr.a.revoked, dcr.a.secrets.at(-1)]).toEqual([["refresh-0"], "secret-a.example-1"]);

  // Moved, with a sign-in at the new authorization server started and not finished.
  dcr.move();
  await p.invalidateCredentials("discovery");
  expect(await auth(p, { serverUrl, fetchFn: p.fetch })).toBe("REDIRECT");
  expect(await revokeTokens(options)).toBe("forgotten");
  expect([dcr.b.revoked, dcr.b.secrets]).toEqual([[], []]);
});

test("concurrent requests refresh an expiring token once, and keep the rotated refresh token", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const first = provider(store, fetch, "install", { use: "dcr" });
  await signIn(first.p, first.sent, as);
  const tokens = (await store.get("install", "tokens"))!;
  await store.set("install", "tokens", { ...tokens, expiresAt: Date.now() + 1000 });

  const second = provider(store, fetch, "install", { use: "dcr" });
  const release = Promise.withResolvers<void>();
  as.refreshing = release.promise;
  const both = Promise.all([first.p.tokens(), second.p.tokens()]);
  release.resolve();
  expect((await both).map((t) => t?.access_token)).toEqual(["access-1", "access-1"]);
  expect(as.refreshes).toBe(1);
  expect((await store.get("install", "tokens"))?.refresh_token).toBe("refresh-1");
  expect((await store.get("install", "tokens"))?.scope).toBe("read");
  expect(as.clients.at(-1)).toBe("registered-1");
});

test("a refresh the authorization server refuses for good deletes the tokens", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const { p, sent } = provider(store, fetch, "install", { use: "dcr" });
  await signIn(p, sent, as);
  const tokens = (await store.get("install", "tokens"))!;
  await store.set("install", "tokens", {
    ...tokens,
    refresh_token: "revoked",
    expiresAt: Date.now(),
  });
  expect(await p.tokens()).toBeUndefined();
  expect(await store.get("install", "tokens")).toBeUndefined();
});

test("refreshBeforeMs refreshes a token that expires within it", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const { p, sent } = provider(store, fetch, "install", { use: "dcr" });
  await signIn(p, sent, as);
  const tokens = (await store.get("install", "tokens"))!;
  await store.set("install", "tokens", { ...tokens, expiresAt: Date.now() + 5 * 60_000 });
  expect((await p.tokens())?.access_token).toBe("access-0");

  const wider = oauthProvider({
    store,
    install: "install",
    signIn: { use: "dcr" },
    redirectUrl: "http://127.0.0.1:8765/callback",
    clientMetadata: {},
    redirectToAuthorization: () => {},
    fetch,
    refreshBeforeMs: 10 * 60_000,
  });
  expect((await wider.tokens())?.access_token).toBe("access-1");
});

test("concurrent forced refreshes refresh once, and one refused for good throws for a reconnect", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const first = provider(store, fetch, "install", { use: "dcr" });
  await signIn(first.p, first.sent, as);
  const second = provider(store, fetch, "install", { use: "dcr" });
  const release = Promise.withResolvers<void>();
  as.refreshing = release.promise;
  const both = Promise.all([first.p.refresh(), second.p.refresh()]);
  release.resolve();
  expect((await both).map((t) => [t?.access_token, t?.scope])).toEqual([
    ["access-1", "read"],
    ["access-1", "read"],
  ]);
  expect(as.clients).toHaveLength(2);

  const tokens = (await store.get("install", "tokens"))!;
  await store.set("install", "tokens", { ...tokens, refresh_token: "revoked" });
  const refused = await first.p.refresh().catch((error: unknown) => error);
  expect(refused).toBeInstanceOf(TokenError);
  expect((refused as TokenError).reconnect).toBe(true);
  expect(await store.get("install", "tokens")).toBeUndefined();
});

test("adopt takes a sign-in made before Prong once, and a new sign-in takes the plan's client", async () => {
  const { as, fetch } = authorizationServer();
  as.refreshToken = "theirs";
  const store = memoryStore();
  const { p, sent } = provider(store, fetch, "install", { use: "dcr" });
  const adoption = {
    discovery: await discoverOAuthServerInfo(serverUrl, { fetchFn: fetch }),
    tokenEndpoint: "https://as.example/token",
    client: {
      client_id: "before",
      client_secret: "s",
      token_endpoint_auth_method: "client_secret_post",
    },
    tokens: {
      access_token: "old",
      token_type: "Bearer",
      refresh_token: "theirs",
    },
  };
  // A client and tokens go to no other endpoint than the one they were used at before.
  const moved = p.adopt({ ...adoption, tokenEndpoint: "https://old.example/token" });
  expect(await moved.catch((error: unknown) => error)).toBeInstanceOf(SignInError);

  expect(await p.adopt(adoption)).toBe(true);
  expect((await p.tokens())?.access_token).toBe("access-1");
  expect([as.clients, as.secrets]).toEqual([["before"], ["s"]]);
  // Run again, it doesn't put back the refresh token since rotated.
  expect(await p.adopt(adoption)).toBe(false);
  expect((await p.tokens())?.access_token).toBe("access-1");

  // A new sign-in is sent with the plan's client, since the old one may not have this redirect URL. The user abandons it,
  // and the server refuses their access token: it's still refreshed with the old client.
  expect(await auth(p, { serverUrl, fetchFn: p.fetch })).toBe("REDIRECT");
  expect(sent.at(-1)?.searchParams.get("client_id")).toBe("registered-1");
  await p.fetch(serverUrl, { headers: { Authorization: "Bearer access-1" } });
  expect((await p.tokens())?.access_token).toBe("access-2");
  expect(as.clients).toEqual(["before", "before"]);
  await signIn(p, sent, as);
  await p.refresh();
  expect(as.clients).toEqual(["before", "before", "registered-1", "registered-1"]);

  // Tokens another client was given can't be refreshed with the agent's own.
  const held = oauthProvider({
    store,
    install: "held",
    signIn: { use: "agentRegistered", clientId: "mine" },
    redirectUrl: "https://agent.example/callback",
    clientMetadata: {},
    redirectToAuthorization: () => {},
    agentClients: () => ({ issuer: "https://as.example" }),
    fetch,
  });
  expect(await held.adopt(adoption).catch((error: unknown) => error)).toBeInstanceOf(SignInError);
});
