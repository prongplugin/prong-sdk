import { expect, test } from "bun:test";

import {
  AgentClientError,
  authorizationUrl,
  basicAuth,
  exchangeCode,
  needsRefresh,
  refreshTokens,
  TokenError,
  type TokenServer,
  tokenServer,
} from "../src";

const zoom: TokenServer = {
  issuer: "https://zoom.us",
  authorization_endpoint: "https://zoom.us/oauth/authorize",
  token_endpoint: "https://zoom.us/oauth/token",
  token_endpoint_auth_methods_supported: ["client_secret_basic"],
};
const slack: TokenServer = {
  issuer: "https://mcp.slack.com",
  token_endpoint: "https://slack.com/api/oauth.v2.user.access",
  token_endpoint_auth_methods_supported: ["client_secret_post"],
};

/** answering is a fetch that records what it was sent and answers with body. */
function answering(body: string, status = 200) {
  const sent: { url: string; init: RequestInit; form: URLSearchParams }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    sent.push({ url, init, form: new URLSearchParams(init.body as URLSearchParams) });
    return new Response(body, { status });
  }) as unknown as typeof fetch;
  return { f, sent };
}

test("the code goes to the issuer's token endpoint, the secret as the endpoint takes it, never followed elsewhere", async () => {
  const { f, sent } = answering(
    JSON.stringify({ access_token: "at", refresh_token: "rt", expires_in: 3600, scope: "a b" })
  );
  const before = Date.now();
  const t = await exchangeCode({
    server: zoom,
    clientId: "zc",
    client: { issuer: "https://zoom.us/", secret: "s" },
    code: "c",
    redirectUri: "https://agent.example/cb",
    codeVerifier: "v",
    resource: "https://mcp.zoom.us/mcp/zoom/streamable",
    fetch: f,
  });
  expect(t).toMatchObject({ accessToken: "at", refreshToken: "rt", scope: "a b" });
  expect(t.expiresAt! - before).toBeGreaterThanOrEqual(3_600_000);
  const req = sent[0]!;
  expect(req.url).toBe(zoom.token_endpoint);
  expect(req.init.redirect).toBe("error");
  expect((req.init.headers as Record<string, string>).Authorization).toBe(basicAuth("zc", "s"));
  expect(Object.fromEntries(req.form)).toEqual({
    grant_type: "authorization_code",
    code: "c",
    redirect_uri: "https://agent.example/cb",
    code_verifier: "v",
    resource: "https://mcp.zoom.us/mcp/zoom/streamable",
  });

  const post = answering(JSON.stringify({ ok: true, access_token: "xoxp", token_type: "user" }));
  await exchangeCode({
    server: slack,
    clientId: "123.456",
    client: { issuer: slack.issuer, secret: "s" },
    code: "c",
    redirectUri: "https://agent.example/cb",
    fetch: post.f,
  });
  expect(post.sent[0]!.form.get("client_secret")).toBe("s");
  expect((post.sent[0]!.init.headers as Record<string, string>).Authorization).toBeUndefined();

  await expect(
    exchangeCode({
      server: slack,
      clientId: "x",
      client: { issuer: "https://zoom.us", secret: "s" },
      code: "c",
      redirectUri: "https://agent.example/cb",
      fetch: post.f,
    })
  ).rejects.toBeInstanceOf(AgentClientError);
});

test("errors in a 200, Slack's ok false, and a form-encoded answer", async () => {
  const github = {
    issuer: "https://github.com/login/oauth",
    token_endpoint: "https://github.com/login/oauth/access_token",
  };
  const client = { issuer: github.issuer, secret: "s" };
  const req = {
    server: github,
    clientId: "Ov23",
    client,
    code: "c",
    redirectUri: "http://127.0.0.1/cb",
  };
  const gone = answering(
    JSON.stringify({ error: "bad_verification_code", error_description: "expired" })
  );
  const err = await exchangeCode({ ...req, fetch: gone.f }).catch((e: unknown) => e);
  expect(err).toBeInstanceOf(TokenError);
  expect(err).toMatchObject({ error: "bad_verification_code", reconnect: true, status: 200 });

  const notOk = answering(JSON.stringify({ ok: false, error: "invalid_refresh_token" }));
  const err2 = await refreshTokens({
    ...req,
    tokens: { accessToken: "a", refreshToken: "r" },
    fetch: notOk.f,
  }).catch((e: unknown) => e);
  expect(err2).toMatchObject({ error: "invalid_refresh_token", reconnect: true });

  const busy = answering("upstream", 503);
  expect(await exchangeCode({ ...req, fetch: busy.f }).catch((e: unknown) => e)).toMatchObject({
    error: "http_503",
    reconnect: false,
  });

  const form = answering("access_token=gho_x&scope=repo&token_type=bearer");
  expect(await exchangeCode({ ...req, fetch: form.f })).toEqual({
    accessToken: "gho_x",
    scope: "repo",
  });
});

test("a rotated refresh token replaces the old; a provider that sends none keeps it", async () => {
  const client = { issuer: zoom.issuer, secret: "s" };
  const tokens = { accessToken: "old", refreshToken: "r1" };
  const rotated = answering(
    JSON.stringify({ access_token: "new", refresh_token: "r2", expires_in: 3600 })
  );
  expect(
    await refreshTokens({ server: zoom, clientId: "zc", client, tokens, fetch: rotated.f })
  ).toMatchObject({
    accessToken: "new",
    refreshToken: "r2",
  });
  expect(rotated.sent[0]!.form.get("refresh_token")).toBe("r1");
  const kept = answering(JSON.stringify({ access_token: "new", expires_in: 3600 }));
  expect(
    await refreshTokens({ server: zoom, clientId: "zc", client, tokens, fetch: kept.f })
  ).toMatchObject({
    refreshToken: "r1",
  });
  const scoped = { ...tokens, scope: "a b" };
  expect(
    (await refreshTokens({ server: zoom, clientId: "zc", client, tokens: scoped, fetch: kept.f }))
      .scope
  ).toBe("a b");
  expect(
    (
      await refreshTokens({
        server: zoom,
        clientId: "zc",
        client,
        tokens: scoped,
        scope: "a",
        fetch: kept.f,
      })
    ).scope
  ).toBe("a");
  const narrowed = answering(JSON.stringify({ access_token: "new", scope: "b" }));
  expect(
    (
      await refreshTokens({
        server: zoom,
        clientId: "zc",
        client,
        tokens: scoped,
        fetch: narrowed.f,
      })
    ).scope
  ).toBe("b");
  await expect(
    refreshTokens({
      server: zoom,
      clientId: "zc",
      client,
      tokens: { accessToken: "a" },
      fetch: kept.f,
    })
  ).rejects.toMatchObject({ error: "no_refresh_token", reconnect: true });
  expect(needsRefresh({ accessToken: "a", expiresAt: 100_000 }, 50_000)).toBe(true);
  expect(needsRefresh({ accessToken: "a", expiresAt: 200_000 }, 50_000)).toBe(false);
  expect(needsRefresh({ accessToken: "a" })).toBe(false);
});

test("the authorization URL has PKCE, the resource and what the provider needs besides", () => {
  const dropbox = {
    issuer: "https://www.dropbox.com",
    authorization_endpoint: "https://www.dropbox.com/oauth2/authorize",
    token_endpoint: "https://api.dropboxapi.com/oauth2/token",
  };
  const u = new URL(
    authorizationUrl({
      server: dropbox,
      clientId: "k",
      redirectUri: "https://agent.example/cb",
      state: "st",
      codeChallenge: "ch",
      scopes: ["files.metadata.read", "account_info.read"],
      resource: "https://mcp.dropbox.com/mcp",
    })
  );
  expect(Object.fromEntries(u.searchParams)).toEqual({
    response_type: "code",
    client_id: "k",
    redirect_uri: "https://agent.example/cb",
    state: "st",
    code_challenge: "ch",
    code_challenge_method: "S256",
    scope: "files.metadata.read account_info.read",
    resource: "https://mcp.dropbox.com/mcp",
    token_access_type: "offline",
  });
});

test("the metadata read is the client's issuer's own", async () => {
  const seen: string[] = [];
  const f = (async (url: string) => {
    seen.push(url);
    if (url === "https://github.com/.well-known/oauth-authorization-server/login/oauth")
      return Response.json({
        issuer: "https://github.com/login/oauth",
        token_endpoint: "https://github.com/login/oauth/access_token",
      });
    return new Response("", { status: 404 });
  }) as unknown as typeof fetch;
  expect((await tokenServer("https://github.com/login/oauth", f)).token_endpoint).toBe(
    "https://github.com/login/oauth/access_token"
  );
  const other = (async () =>
    Response.json({
      issuer: "https://evil.example",
      token_endpoint: "https://evil.example/t",
    })) as unknown as typeof fetch;
  await expect(tokenServer("https://github.com/login/oauth", other)).rejects.toBeInstanceOf(
    AgentClientError
  );
});

test("an http issuer or token endpoint is refused before anything is sent", async () => {
  await expect(tokenServer("http://auth.example")).rejects.toBeInstanceOf(AgentClientError);
  const { f, sent } = answering("{}");
  const plain = { issuer: "https://auth.example", token_endpoint: "http://auth.example/token" };
  await expect(
    exchangeCode({
      server: plain,
      clientId: "x",
      client: { issuer: plain.issuer, secret: "s" },
      code: "c",
      redirectUri: "https://a.example/cb",
      fetch: f,
    })
  ).rejects.toBeInstanceOf(AgentClientError);
  expect(sent).toHaveLength(0);
});

test("Slack's user token, not its bot's, and a null answer is a TokenError", async () => {
  const client = { issuer: slack.issuer, secret: "s" };
  const req = {
    server: slack,
    clientId: "1.2",
    client,
    code: "c",
    redirectUri: "https://a.example/cb",
  };
  const both = answering(
    JSON.stringify({
      ok: true,
      access_token: "xoxb-bot",
      refresh_token: "xoxe-bot",
      authed_user: {
        access_token: "xoxp-user",
        refresh_token: "xoxe-user",
        expires_in: 43200,
        scope: "search:read",
      },
    })
  );
  expect(await exchangeCode({ ...req, fetch: both.f })).toMatchObject({
    accessToken: "xoxp-user",
    refreshToken: "xoxe-user",
  });
  const nothing = answering("null", 502);
  expect(await exchangeCode({ ...req, fetch: nothing.f }).catch((e: unknown) => e)).toMatchObject({
    error: "http_502",
  });
});
