import { expect, test } from "bun:test";

import {
  AgentClientError,
  basicAuth,
  type Discovery,
  revocationCredentials,
  unheld,
  withAgentClient,
} from "../src";
import type { plan } from "../src";

const slack = { issuer: "https://mcp.slack.com", secret: "s3cret" };
const clients = (id: string) => (id === "123.456" ? slack : undefined);
const signIn: plan.SignIn = { type: "oauth", use: "agentRegistered", clientId: "123.456" };
const found: Discovery = {
  authorizationServerUrl: "https://mcp.slack.com/",
  authorizationServerMetadata: { issuer: "https://mcp.slack.com" },
};

class Provider {
  saved: Discovery[] = [];
  invalidated: string[] = [];
  #redirect = "https://agent.example/oauth/callback";
  constructor(private cached?: Discovery) {}
  get redirectUrl() {
    return this.#redirect;
  }
  async clientInformation(): Promise<Record<string, unknown> | undefined> {
    return { client_id: "registered-by-dcr" };
  }
  saveClientInformation() {}
  saveDiscoveryState(state: Discovery) {
    this.saved.push(state);
  }
  discoveryState() {
    return this.cached;
  }
  invalidateCredentials(scope: string) {
    this.invalidated.push(scope);
  }
}

test("another sign-in keeps the provider as it was", () => {
  const p = new Provider();
  expect(withAgentClient(p, { use: "dcr" }, clients)).toBe(p);
});

test("the plan's client signs in with its secret once discovery finds its issuer", async () => {
  const p = new Provider();
  const wrapped = withAgentClient(p, signIn, clients);
  // The SDK registers a client by DCR only when it can save one.
  expect(wrapped.saveClientInformation).toBeUndefined();
  expect("saveClientInformation" in wrapped).toBe(false);
  expect(wrapped.redirectUrl).toBe("https://agent.example/oauth/callback");
  wrapped.saveDiscoveryState(found);
  expect(p.saved).toEqual([found]);
  expect(await wrapped.clientInformation()).toEqual({
    client_id: "123.456",
    issuer: "https://mcp.slack.com/",
    client_secret: "s3cret",
  });
});

test("discovery restored from the provider's cache counts, and tokenAuth goes with a secret", async () => {
  const basic = { ...slack, tokenAuth: "client_secret_basic" as const };
  const wrapped = withAgentClient(new Provider(found), signIn, () => basic);
  expect(await wrapped.clientInformation()).toMatchObject({
    token_endpoint_auth_method: "client_secret_basic",
  });
  const open = withAgentClient(new Provider(found), signIn, () => ({
    issuer: slack.issuer,
    tokenAuth: basic.tokenAuth,
  }));
  expect(await open.clientInformation()).toEqual({
    client_id: "123.456",
    issuer: "https://mcp.slack.com/",
  });
});

test("the secret goes nowhere but the client's issuer", async () => {
  const refused = async (discovery: Discovery | undefined) => {
    const wrapped = withAgentClient(new Provider(), signIn, clients);
    if (discovery) wrapped.saveDiscoveryState(discovery);
    return wrapped.clientInformation().then(
      () => "signed in",
      (e: unknown) => (e instanceof AgentClientError ? "refused" : String(e))
    );
  };
  // Found elsewhere, or a metadata document that names another issuer.
  expect(await refused({ ...found, authorizationServerUrl: "https://auth.other.example" })).toBe(
    "refused"
  );
  expect(
    await refused({
      ...found,
      authorizationServerMetadata: { issuer: "https://auth.other.example" },
    })
  ).toBe("refused");
  // No metadata: the SDK would guess the token endpoint.
  expect(await refused({ authorizationServerUrl: found.authorizationServerUrl })).toBe("refused");
  expect(await refused(undefined)).toBe("refused");
  // A client the agent doesn't hold.
  const none = withAgentClient(new Provider(found), { ...signIn, clientId: "other" }, clients);
  expect(none.clientInformation()).rejects.toBeInstanceOf(AgentClientError);
});

test("invalidating discovery forgets what was found", async () => {
  const p = new Provider();
  const wrapped = withAgentClient(p, signIn, clients);
  wrapped.saveDiscoveryState(found);
  wrapped.invalidateCredentials("discovery");
  expect(p.invalidated).toEqual(["discovery"]);
  expect(wrapped.clientInformation()).rejects.toBeInstanceOf(AgentClientError);
});

test("unheld blocks each agentRegistered server whose client the agent doesn't hold", () => {
  const server = (s: plan.SignIn) => ({ signIn: s }) as plan.Server;
  const blockers = unheld(
    {
      servers: {
        slack: server(signIn),
        github: server({ type: "oauth", use: "agentRegistered", clientId: "Ov23li" }),
        notion: server({ type: "oauth", use: "dcr" }),
        bare: server({ type: "oauth", use: "agentRegistered" }),
      },
    },
    clients
  );
  expect(blockers.map((b) => [b.code, b.server])).toEqual([
    ["needsAgentSetup", "github"],
    ["needsAgentSetup", "bare"],
  ]);
});

test("revocation sends the secret as registered, and only to the client's issuer", () => {
  const discovery = (methods?: string[]) => ({
    ...found,
    authorizationServerMetadata: {
      issuer: "https://mcp.slack.com",
      ...(methods && { revocation_endpoint_auth_methods_supported: methods }),
    },
  });
  expect(revocationCredentials(discovery(), "123.456", slack)).toEqual({
    headers: { Authorization: basicAuth("123.456", "s3cret") },
    params: {},
  });
  expect(revocationCredentials(discovery(["client_secret_post"]), "123.456", slack)).toEqual({
    headers: {},
    params: { client_id: "123.456", client_secret: "s3cret" },
  });
  expect(
    revocationCredentials(discovery(), "123.456", { ...slack, tokenAuth: "client_secret_post" })
      .params
  ).toEqual({ client_id: "123.456", client_secret: "s3cret" });
  const elsewhere = { ...discovery(), authorizationServerUrl: "https://auth.other.example" };
  expect(revocationCredentials(elsewhere, "123.456", slack)).toEqual({
    headers: {},
    params: { client_id: "123.456" },
  });
});

test("basicAuth form-encodes the ID and secret before Base64", () => {
  const decoded = (header: string) => atob(header.replace(/^Basic /, ""));
  expect(decoded(basicAuth("Ov23li.abc", "plain_Secret-1"))).toBe("Ov23li.abc:plain_Secret-1");
  expect(decoded(basicAuth("id:1", "a+b%c d/é"))).toBe("id%3A1:a%2Bb%25c+d%2F%C3%A9");
});

test("token requests send the secret form-encoded, as the endpoint takes it, and only to the client's issuer", async () => {
  const send = async (
    client: typeof slack & { tokenAuth?: "client_secret_post" },
    metadata: Record<string, unknown>,
    discovery = found
  ) => {
    const wrapped = withAgentClient(new Provider(discovery), signIn, () => client);
    const headers = new Headers();
    const params = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: "stale",
      client_secret: "stale",
    });
    await (
      wrapped as unknown as { addClientAuthentication: (...a: unknown[]) => Promise<void> }
    ).addClientAuthentication(
      headers,
      params,
      "https://slack.com/api/oauth.v2.user.access",
      metadata
    );
    return { authorization: headers.get("Authorization"), params: Object.fromEntries(params) };
  };
  // Slack's token endpoint takes only client_secret_post.
  expect(
    await send(slack, { token_endpoint_auth_methods_supported: ["client_secret_post"] })
  ).toEqual({
    authorization: null,
    params: { grant_type: "authorization_code", client_id: "123.456", client_secret: "s3cret" },
  });
  // Nothing said is RFC 6749's Basic, form-encoded first so a colon or a non-Latin-1 character survives.
  const odd = { issuer: slack.issuer, secret: "pä:ss" };
  expect(await send(odd, {})).toEqual({
    authorization: basicAuth("123.456", "pä:ss"),
    params: { grant_type: "authorization_code" },
  });
  expect(await send({ ...slack, tokenAuth: "client_secret_post" }, {})).toMatchObject({
    authorization: null,
  });
  expect(
    send(slack, {}, { ...found, authorizationServerUrl: "https://auth.other.example" })
  ).rejects.toBeInstanceOf(AgentClientError);
});
