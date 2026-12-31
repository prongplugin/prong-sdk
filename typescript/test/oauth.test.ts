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
    /** Answers replace what a path answers. */
    answers: {} as Record<string, () => Response>,
  };
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const fetch = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const form = new URLSearchParams(init?.body ? String(init.body) : "");
    const secret = form.get("client_secret");
    if (secret) as.secrets.push(secret);
    const answer = as.answers[url.pathname];
    if (answer) return answer();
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
  signIn: Pick<plan.SignIn, "use" | "scopes" | "clientId"> | undefined
) {
  const sent: URL[] = [];
  const p = oauthProvider({
    store,
    install,
    signIn,
    redirectUrl: "http://127.0.0.1:8765/callback",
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

// A server names whatever authorization server it likes, so a client shared between installs would let one plugin's
// server be given tokens on the strength of another's sign-in.
test("each install registers its own client, and asks for the plan's scopes with PKCE", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  for (const [install, client] of [
    ["first", "registered-1"],
    ["second", "registered-2"],
    ["first", "registered-1"],
  ] as const) {
    const { p, sent } = provider(store, fetch, install, { use: "dcr", scopes: ["read"] });
    expect(await p.signedIn()).toBe(install === "first" && as.registrations === 2);
    const url = await signIn(p, sent, as);
    expect(url.searchParams.get("client_id")).toBe(client);
    expect(url.searchParams.get("scope")).toBe("read");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect((await p.tokens())?.access_token).toBe("access-0");
    expect(await p.signedIn()).toBe(true);
  }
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

  const discovery = (await store.get("install", "discovery"))!;
  const revokingAt = (revocation_endpoint: string) =>
    store.set("install", "discovery", {
      ...discovery,
      authorizationServerMetadata: {
        ...discovery.authorizationServerMetadata!,
        revocation_endpoint,
      },
    });
  await revokingAt("http://a.example/revoke");
  expect([await revokeTokens(options), dcr.a.revoked.length]).toEqual(["forgotten", 1]);
  await revokingAt("http://127.0.0.1:9/revoke");
  expect(await revokeTokens(options)).toBe("removed");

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

/** unlisted has an authorization server publish no metadata. */
const unlisted = () => new Response(null, { status: 404 });

/** started sends the user to sign in, and gives the state they were sent with. */
async function started(
  p: ReturnType<typeof provider>["p"],
  sent: URL[],
  as: { challenge: string }
) {
  expect(await auth(p, { serverUrl, fetchFn: p.fetch })).toBe("REDIRECT");
  const url = sent.at(-1)!;
  as.challenge = url.searchParams.get("code_challenge")!;
  return url.searchParams.get("state")!;
}

test("iss must be where discovery found the authorization server, where it's there", async () => {
  const as = "https://as.example";
  const metadata = (more: object) => () =>
    Response.json({
      issuer: as,
      authorization_endpoint: `${as}/authorize`,
      token_endpoint: `${as}/token`,
      registration_endpoint: `${as}/register`,
      response_types_supported: ["code"],
      ...more,
    });
  const elsewhere = "https://elsewhere.example";
  const says = metadata({ authorization_response_iss_parameter_supported: true });
  for (const [answer, iss, ok] of [
    [metadata({}), elsewhere, false],
    [metadata({ issuer: elsewhere }), elsewhere, false],
    [says, undefined, false],
    [unlisted, elsewhere, false],
    [unlisted, `${as}/`, true],
  ] as const) {
    const server = authorizationServer();
    server.as.answers["/.well-known/oauth-authorization-server"] = answer;
    const { p, sent } = provider(memoryStore(), server.fetch, "install", { use: "dcr" });
    const checked = p.verifyState(await started(p, sent, server.as), iss);
    if (ok) expect(await checked).toBe(true);
    else await expect(checked).rejects.toBeInstanceOf(SignInError);
  }
});

test("an endpoint that isn't https, or on this machine, is sent nothing", async () => {
  for (const name of ["authorization_endpoint", "token_endpoint", "registration_endpoint"]) {
    for (const [endpoint, ok] of [
      ["http://as.example/x", false],
      ["http://127.0.0.1:9/x", true],
    ] as const) {
      const { as, fetch } = authorizationServer();
      as.answers["/.well-known/oauth-authorization-server"] = () =>
        Response.json({
          issuer: "https://as.example",
          authorization_endpoint: "https://as.example/authorize",
          token_endpoint: "https://as.example/token",
          response_types_supported: ["code"],
          [name]: endpoint,
        });
      as.answers["/x"] = () => Response.json({ client_id: "c" });
      const { p, sent } = provider(memoryStore(), fetch, "install", {
        use: "preregistered",
        clientId: "c",
      });
      const signing = auth(p, { serverUrl, fetchFn: p.fetch });
      if (ok) expect(await signing).toBe("REDIRECT");
      else await expect(signing).rejects.toBeInstanceOf(SignInError);
      expect(sent).toHaveLength(ok ? 1 : 0);
    }
  }
});

test("a new sign-in's tokens and a revocation wait for a refresh that's running", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const { p, sent } = provider(store, fetch, "install", { use: "dcr" });
  await signIn(p, sent, as);
  /** during runs fn while a refresh waits at the token endpoint, and gives how many tokens were revoked meanwhile. */
  const during = async <T>(fn: () => Promise<T>) => {
    const release = Promise.withResolvers<void>();
    as.refreshing = release.promise;
    const before = as.refreshes;
    const refresh = p.refresh();
    while (as.refreshes === before) await Bun.sleep(0);
    const done = fn();
    await Bun.sleep(5);
    const revoked = as.revoked.length;
    release.resolve();
    await refresh;
    await done;
    return revoked;
  };
  await during(() => p.saveTokens({ access_token: "new", token_type: "Bearer" }));
  expect((await p.tokens())?.access_token).toBe("new");

  await signIn(p, sent, as);
  const revoke = () => revokeTokens({ store, install: "install", signIn: { use: "dcr" }, fetch });
  expect(await during(revoke)).toBe(0);
  expect(as.revoked).toEqual([as.refreshToken]);
});

// The MCP SDK's own refresh takes no lock, so it's never given the refresh token.
test("requests the server refuses at once refresh the token once", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const { p, sent } = provider(store, fetch, "install", { use: "dcr" });
  await signIn(p, sent, as);
  expect(await p.tokens()).not.toHaveProperty("refresh_token");
  const refused = { headers: { Authorization: "Bearer access-0" } };
  await Promise.all([p.fetch(serverUrl, refused), p.fetch(serverUrl, refused)]);
  expect(as.refreshes).toBe(1);

  as.answers["/token"] = () => new Response("down", { status: 503 });
  const down = p.fetch(serverUrl, { headers: { Authorization: "Bearer access-1" } });
  expect(await down.catch((error: unknown) => error)).toMatchObject({ status: 503 });
});

// What an authorization server answers can hold a client's secret or a token, and errors end up in logs.
test("no error quotes an authorization server's answer", async () => {
  for (const [path, status, body, want] of [
    ["/register", 500, `{"client_secret":"s3cret"}`, "HTTP 500"],
    ["/register", 201, `s3cret`, "HTTP 201"],
    [
      "/register",
      400,
      `{"error":"invalid_redirect_uri","error_description":"s3cret"}`,
      "invalid_redirect_uri (HTTP 400)",
    ],
    ["/register", 400, `{"error":"no s3cret for you"}`, "HTTP 400"],
    ["/token", 502, `<p>s3cret</p>`, "http_502"],
    ["/token", 200, `s3cret`, "no_access_token"],
    ["/token", 400, `{"error":"invalid_request","error_description":"s3cret"}`, "invalid_request"],
    ["/token", 400, `{"error":"no s3cret for you"}`, "http_400"],
  ] as const) {
    const { as, fetch } = authorizationServer();
    as.answers[path] = () => new Response(body, { status });
    const { p, sent } = provider(memoryStore(), fetch, "install", { use: "dcr" });
    const signing = signIn(p, sent, as).catch((error: unknown) => error);
    const error = (await signing) as Error;
    expect(error.message).toContain(want);
    expect(Bun.inspect(error)).not.toContain("s3cret");
  }
});

// An authorization server that's down hasn't ended the sign-in: the user isn't asked to sign in again.
test("tokens throws why it couldn't refresh a token that has expired", async () => {
  const { as, fetch } = authorizationServer();
  const store = memoryStore();
  const { p, sent } = provider(store, fetch, "install", { use: "dcr" });
  await signIn(p, sent, as);
  const saved = (await store.get("install", "tokens"))!;
  as.answers["/token"] = () => new Response(null, { status: 503 });
  await store.set("install", "tokens", { ...saved, expiresAt: Date.now() + 30_000 });
  expect((await p.tokens())?.access_token).toBe("access-0");
  await store.set("install", "tokens", { ...saved, expiresAt: Date.now() });
  const down = await p.tokens().catch((error: unknown) => error);
  expect(down).toMatchObject({ name: "TokenError", status: 503, reconnect: false });
  delete as.answers["/token"];
  expect((await p.tokens())?.access_token).toBe("access-1");
});

/** transactional is a store whose lock is a transaction: what fn wrote is lost when it throws. */
function transactional(): OAuthStore {
  const store = memoryStore();
  const keys = ["client", "tokens", "verifier", "state", "discovery"] as const;
  return {
    ...store,
    lock: (install, fn) =>
      store.lock(install, async () => {
        const kept = await Promise.all(keys.map((key) => store.get(install, key)));
        try {
          return await fn();
        } catch (error) {
          for (const [i, key] of keys.entries()) await store.set(install, key, kept[i]);
          throw error;
        }
      }),
  };
}

test("a client the authorization server refuses is registered again, unless it was supplied", async () => {
  const theirs = { client_id: "theirs", client_secret: "s", issuer: "https://as.example" };
  for (const [use, supplied, clients] of [
    ["dcr", undefined, ["registered-1", "registered-2", "registered-3"]],
    ["customerRegistered", theirs, ["theirs", "theirs", "theirs"]],
    ["dcr", theirs, ["theirs", "theirs", "theirs"]],
  ] as const) {
    const { as, fetch } = authorizationServer();
    const store = transactional();
    const { p, sent } = provider(store, fetch, "install", { use });
    // As one saved before clients were marked as supplied.
    if (use === "customerRegistered") await store.set("install", "client", theirs);
    else if (supplied) await p.setClient(supplied);
    const refuse = () => Response.json({ error: "invalid_client" }, { status: 401 });

    as.answers["/token"] = refuse;
    const refused = await signIn(p, sent, as).catch((error: unknown) => error);
    expect(refused).toMatchObject({ error: "invalid_client", reconnect: !supplied });
    delete as.answers["/token"];
    await signIn(p, sent, as);

    as.answers["/token"] = refuse;
    const error = await p.refresh().catch((e: unknown) => e);
    expect(error).toMatchObject({ error: "invalid_client", reconnect: !supplied });
    expect(await p.signedIn()).toBe(!!supplied);
    delete as.answers["/token"];
    await signIn(p, sent, as);
    expect(sent.map((url) => url.searchParams.get("client_id"))).toEqual([...clients]);
  }
});
