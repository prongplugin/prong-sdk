// The host side of a plugin your agent set up first: signing in with the OAuth client you registered yourself with a
// provider, as Prong's plan names it (signIn.use "agentRegistered"), and its secret from your own config. Not
// generated, and with no dependency on the MCP SDK: withAgentClient takes the TypeScript SDK's OAuthClientProvider
// by its shape.

import type { Blocker, Plan, SignIn } from "./plan.js";

/** AgentClient is a client your agent registered with a provider, as your own config holds it. */
export interface AgentClient {
  /** Issuer is the authorization server the client is registered with: its secret goes nowhere else. */
  issuer: string;
  /** Secret is the client secret, for a confidential client. Leave it out for a public one. */
  secret?: string;
  /** TokenAuth is how the client was registered to send its secret, when the provider asked. */
  tokenAuth?: "client_secret_basic" | "client_secret_post";
}

/** AgentClients finds the client you hold for a client ID from a plan, or undefined when you hold none. */
export type AgentClients = (clientId: string) => AgentClient | undefined;

/**
 * unheld is a needsAgentSetup blocker for each of a plan's servers whose agentRegistered client you don't hold. Prong
 * knows only that you recorded the client ID; the secret is in your config, which may lag behind it, so a plan can be
 * installable for Prong and not yet for your host.
 */
export function unheld(plan: Pick<Plan, "servers">, clients: AgentClients): Blocker[] {
  return Object.entries(plan.servers ?? {})
    .filter(
      ([, server]) =>
        server.signIn.use === "agentRegistered" &&
        !(server.signIn.clientId && clients(server.signIn.clientId))
    )
    .map(([server]) => ({
      code: "needsAgentSetup",
      server,
      detail: "This agent isn't set up to sign in to this server yet.",
    }));
}

/** Discovery is the parts of the MCP SDK's OAuthDiscoveryState this reads. */
export interface Discovery {
  authorizationServerUrl: string | URL;
  authorizationServerMetadata?: { issuer?: string } | undefined;
}

/** The parts of the MCP SDK's OAuthClientProvider withAgentClient changes. */
interface Provider {
  clientInformation(): unknown;
  saveClientInformation?(client: never): unknown;
  saveDiscoveryState?(state: never): unknown;
  discoveryState?(): unknown;
  invalidateCredentials?(scope: never): unknown;
  addClientAuthentication?: unknown;
}

/** ClientInformation is what withAgentClient's clientInformation gives the SDK. */
export interface ClientInformation {
  client_id: string;
  client_secret?: string;
  token_endpoint_auth_method?: "client_secret_basic" | "client_secret_post";
  issuer: string;
}

/**
 * withAgentClient is the MCP SDK's OAuthClientProvider for a server whose plan says use agentRegistered: it signs in
 * with the client the plan names and the secret your clients give for it, and the provider is returned unchanged for
 * any other sign-in. The secret is sent only when both the URL discovery found the authorization server at and the
 * issuer its metadata names are the client's issuer. A server that moved to another authorization server fails to
 * sign in rather than registering a client by DCR, which the provider can't do: it has no saveClientInformation.
 *
 *   const provider = withAgentClient(myProvider, plan.servers.slack.signIn, (id) => config.oauthClients[id]);
 *   const transport = new StreamableHTTPClientTransport(url, { authProvider: provider });
 */
export function withAgentClient<P extends Provider>(
  provider: P,
  signIn: Pick<SignIn, "use" | "clientId">,
  clients: AgentClients
): P {
  if (signIn.use !== "agentRegistered") return provider;
  const clientId = signIn.clientId;
  // Kept from the SDK's call to saveDiscoveryState, which it makes before asking for the client in the same sign-in.
  let discovered: Discovery | undefined;
  const verified = async () => {
    const client = clientId ? clients(clientId) : undefined;
    // Undefined would have the SDK register a client by DCR, which this server doesn't take.
    if (!clientId || !client) throw new AgentClientError("This agent holds no client for this server");
    const discovery = discovered ?? ((await provider.discoveryState?.()) as Discovery | undefined);
    const issuer = verifiedIssuer(discovery, client.issuer);
    if (!issuer)
      throw new AgentClientError(
        "The server's authorization server isn't the one this agent's client is registered with"
      );
    return { clientId, client, issuer };
  };
  const clientInformation = async (): Promise<ClientInformation> => {
    const { clientId: id, client, issuer } = await verified();
    // Stamped as the SDK stamps what it stores, with the URL it discovered the authorization server at.
    return {
      client_id: id,
      issuer,
      ...(client.secret && { client_secret: client.secret }),
      ...(client.secret && client.tokenAuth && { token_endpoint_auth_method: client.tokenAuth }),
    };
  };
  // The SDK's own client_secret_basic Base64s the ID and secret without form-encoding them first, so an ID with a
  // colon is misread and a non-Latin-1 character throws.
  const addClientAuthentication = async (
    headers: Headers,
    params: URLSearchParams,
    _url: string | URL,
    metadata?: Record<string, unknown>
  ) => {
    const { clientId: id, client } = await verified();
    params.delete("client_secret");
    if (!client.secret) params.set("client_id", id);
    else if (clientAuth(metadata ?? {}, "token", client.tokenAuth) === "client_secret_basic") {
      params.delete("client_id");
      headers.set("Authorization", basicAuth(id, client.secret));
    } else {
      params.set("client_id", id);
      params.set("client_secret", client.secret);
    }
  };
  return new Proxy(provider, {
    get(target, key) {
      if (key === "clientInformation") return clientInformation;
      if (key === "addClientAuthentication") return addClientAuthentication;
      if (key === "saveClientInformation") return undefined;
      if (key === "saveDiscoveryState")
        return (state: Discovery) => {
          discovered = state;
          return target.saveDiscoveryState?.(state as never);
        };
      if (key === "invalidateCredentials")
        return (scope: string) => {
          if (scope === "all" || scope === "discovery") discovered = undefined;
          return target.invalidateCredentials?.(scope as never);
        };
      const value: unknown = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
    has(target, key) {
      return key !== "saveClientInformation" && Reflect.has(target, key);
    },
  });
}

/** AgentClientError is a sign-in withAgentClient refused, before anything was sent to the provider. */
export class AgentClientError extends Error {
  override name = "AgentClientError";
}

/**
 * verifiedIssuer is the URL discovery found the authorization server at, when both it and the metadata's own issuer
 * are the client's. Without metadata the SDK would guess the token endpoint, so there's nothing to trust with a
 * secret.
 */
function verifiedIssuer(discovery: Discovery | undefined, issuer: string) {
  const at = discovery?.authorizationServerUrl;
  const named = discovery?.authorizationServerMetadata?.issuer;
  const want = sameIssuer(issuer);
  return at && named && sameIssuer(named) === want && sameIssuer(String(at)) === want
    ? String(at)
    : undefined;
}

/** sameIssuer is an issuer as issuers are compared: without a trailing slash. */
function sameIssuer(issuer: string) {
  return issuer.replace(/\/+$/, "");
}

/**
 * revocationCredentials is how to send an agentRegistered client to the authorization server's revocation endpoint
 * (RFC 7009): the request's headers, and the fields to add to its form body beside the token. The secret goes in
 * only where withAgentClient would send it: to the client's issuer, found there by discovery.
 */
export function revocationCredentials(
  discovery: Discovery | undefined,
  clientId: string,
  client: AgentClient | undefined
): { headers: Record<string, string>; params: Record<string, string> } {
  const metadata = discovery?.authorizationServerMetadata as Record<string, unknown> | undefined;
  if (!client?.secret || !metadata || !verifiedIssuer(discovery, client.issuer))
    return { headers: {}, params: { client_id: clientId } };
  if (clientAuth(metadata, "revocation", client.tokenAuth) === "client_secret_basic")
    return { headers: { Authorization: basicAuth(clientId, client.secret) }, params: {} };
  return { headers: {}, params: { client_id: clientId, client_secret: client.secret } };
}

/**
 * clientAuth is how to send a client's secret to the token or revocation endpoint: as the client is registered to, if
 * the endpoint takes that, else Basic where it's taken or nothing is said (RFC 6749's default), else in the body. The
 * revocation endpoint falls back to what the token endpoint takes.
 */
export function clientAuth(
  metadata: Record<string, unknown>,
  endpoint: "token" | "revocation",
  registered?: AgentClient["tokenAuth"]
) {
  const listed = (key: string): string[] | undefined => {
    const value = metadata[key];
    return Array.isArray(value) ? value.map(String) : undefined;
  };
  const supported =
    (endpoint === "revocation" ? listed("revocation_endpoint_auth_methods_supported") : undefined) ??
    listed("token_endpoint_auth_methods_supported") ??
    [];
  if (registered && (!supported.length || supported.includes(registered))) return registered;
  if (!supported.length || supported.includes("client_secret_basic")) return "client_secret_basic";
  return "client_secret_post";
}

/**
 * basicAuth is RFC 6749's client_secret_basic: each of the ID and secret form-encoded, then joined and Base64'd, so
 * reserved characters arrive as the provider registered them and non-Latin-1 ones can't throw.
 */
export function basicAuth(clientId: string, secret: string) {
  const form = (value: string) => new URLSearchParams([["", value]]).toString().slice(1);
  const bytes = new TextEncoder().encode(`${form(clientId)}:${form(secret)}`);
  return `Basic ${btoa(String.fromCharCode(...bytes))}`;
}
