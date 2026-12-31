// Your backend's part of a sign-in with a client your agent registered itself: trading the authorization code for
// tokens, and refreshing them, with the client's ID and secret from your own config. Prong never holds either, nor
// your users' tokens. Not generated, with no dependencies; copy it if you'd rather not depend on the client. See
// /docs/tokens for each provider's quirks.
//
//   const server = await tokenServer(client.issuer);
//   let tokens = await exchangeCode({ server, clientId, client, code, redirectUri, codeVerifier, resource });
//   if (needsRefresh(tokens)) tokens = await refreshTokens({ server, clientId, client, tokens, resource });

import { AgentClientError, basicAuth, clientAuth, type AgentClient } from "./agentclients.js";

/** TokenServer is the parts of an authorization server's metadata (RFC 8414) the token requests use. */
export interface TokenServer {
  issuer: string;
  authorization_endpoint?: string;
  token_endpoint: string;
  token_endpoint_auth_methods_supported?: string[];
  revocation_endpoint?: string;
  revocation_endpoint_auth_methods_supported?: string[];
}

/** Tokens are what a token endpoint gave, as your backend keeps them for one install. */
export interface Tokens {
  accessToken: string;
  /** RefreshToken is absent where the provider gives none (GitHub's OAuth apps by default, Dropbox without offline). */
  refreshToken?: string;
  /** ExpiresAt is when the access token expires, in milliseconds since the epoch; absent where the provider didn't say. */
  expiresAt?: number;
  /** Scope is what the user granted, which may be less than you asked for. */
  scope?: string;
}

/**
 * TokenError is a token endpoint's refusal. reconnect says the code or refresh token is no good any more, so the
 * user signs in again (report the install as reconnect); otherwise it may be worth trying again later.
 */
export class TokenError extends Error {
  override name = "TokenError";
  /** Error is the OAuth error the endpoint gave, or http_ and its status where it gave none that's well formed. */
  readonly error: string;
  /** Description is this client's own, never the endpoint's, whose answer can hold a credential. */
  readonly description: string | undefined;
  readonly status: number;
  readonly reconnect: boolean;
  constructor(error: string, description: string | undefined, status: number, reconnect: boolean) {
    super(description ? `${error}: ${description}` : error);
    this.error = error;
    this.description = description;
    this.status = status;
    this.reconnect = reconnect;
  }
}

// The errors that mean the grant is gone: RFC 6749's, and what GitHub and Slack say instead.
const goneGrants = new Set([
  "invalid_grant",
  "bad_verification_code",
  "bad_refresh_token",
  "invalid_code",
  "invalid_refresh_token",
  "token_revoked",
  "token_expired",
]);

/**
 * tokenServer reads the metadata of the client's issuer, and only of it: the secret goes to no other token endpoint.
 * It tries RFC 8414's well-known URL, then OpenID Connect's.
 */
export async function tokenServer(issuer: string, fetcher: typeof fetch = fetch): Promise<TokenServer> {
  const u = new URL(issuer);
  // RFC 8414 has issuers https: metadata read without TLS could name any token endpoint.
  if (u.protocol !== "https:") throw new AgentClientError(`the issuer isn't https: ${issuer}`);
  const path = u.pathname.replace(/\/+$/, "");
  const candidates = [
    `${u.origin}/.well-known/oauth-authorization-server${path}`,
    `${u.origin}/.well-known/openid-configuration${path}`,
    `${u.origin}${path}/.well-known/openid-configuration`,
  ];
  for (const at of candidates) {
    const r = await fetcher(at, { headers: { Accept: "application/json" }, redirect: "error" }).catch(() => undefined);
    if (!r?.ok) continue;
    const m = (await r.json().catch(() => undefined)) as TokenServer | undefined;
    if (!m?.token_endpoint) continue;
    if (same(m.issuer) !== same(issuer))
      throw new AgentClientError(`${at} names issuer ${m.issuer}, not the client's ${issuer}`);
    if (!m.token_endpoint.startsWith("https://"))
      throw new AgentClientError(`the token endpoint isn't https: ${m.token_endpoint}`);
    return m;
  }
  throw new AgentClientError(`no authorization server metadata at ${issuer}`);
}

interface Common {
  server: TokenServer;
  clientId: string;
  client: AgentClient;
  /** Resource is the MCP server's URL (RFC 8707), as the authorization request named it. */
  resource?: string;
  fetch?: typeof fetch;
}

// What a provider needs in the authorization request beyond the standard, by issuer: Dropbox gives a refresh token
// only for token_access_type=offline (https://docs.dropboxapi.com/dropbox-api/docs/get-started/authorization).
const authorizeExtras: Record<string, Record<string, string>> = {
  "https://www.dropbox.com": { token_access_type: "offline" },
};

/**
 * authorizationUrl is where to send the user to sign in, with PKCE (S256: make codeChallenge from a verifier you keep
 * for exchangeCode) and the resource, as MCP's authorization asks, and what the provider needs besides.
 */
export function authorizationUrl(req: {
  server: TokenServer;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  scopes?: string[];
  resource?: string;
}): string {
  if (!req.server.authorization_endpoint) throw new AgentClientError("the metadata names no authorization endpoint");
  if (!secure(req.server.authorization_endpoint))
    throw new AgentClientError(`the authorization endpoint isn't https: ${req.server.authorization_endpoint}`);
  const u = new URL(req.server.authorization_endpoint);
  const q = {
    response_type: "code",
    client_id: req.clientId,
    redirect_uri: req.redirectUri,
    state: req.state,
    code_challenge: req.codeChallenge,
    code_challenge_method: "S256",
    ...(req.scopes?.length && { scope: req.scopes.join(" ") }),
    ...(req.resource && { resource: req.resource }),
    ...authorizeExtras[same(req.server.issuer)],
  };
  for (const [k, v] of Object.entries(q)) u.searchParams.set(k, v);
  return u.toString();
}

/** exchangeCode trades the code your redirect URI received for tokens. redirectUri is the one the authorization request sent. */
export function exchangeCode(
  req: Common & { code: string; redirectUri: string; codeVerifier?: string }
): Promise<Tokens> {
  const form = new URLSearchParams({ grant_type: "authorization_code", code: req.code, redirect_uri: req.redirectUri });
  if (req.codeVerifier) form.set("code_verifier", req.codeVerifier);
  return token(req, form);
}

/**
 * refreshTokens trades an install's refresh token for new tokens. A provider that rotates refresh tokens sends a new
 * one and the old stops working: save what this returns before using it, and refresh an install one request at a
 * time (a row lock, say), or a second refresh with the old token fails and the user has to sign in again. A provider
 * that doesn't rotate sends none, and the old one is kept.
 */
export async function refreshTokens(req: Common & { tokens: Tokens; scope?: string }): Promise<Tokens> {
  if (!req.tokens.refreshToken) throw new TokenError("no_refresh_token", "this install has no refresh token", 0, true);
  const form = new URLSearchParams({ grant_type: "refresh_token", refresh_token: req.tokens.refreshToken });
  if (req.scope) form.set("scope", req.scope);
  const fresh = await token(req, form);
  // An answer without scope means the scope didn't change (RFC 6749 §5.1).
  const scope = fresh.scope ?? req.scope ?? req.tokens.scope;
  return { ...fresh, refreshToken: fresh.refreshToken ?? req.tokens.refreshToken, ...(scope !== undefined && { scope }) };
}

/** needsRefresh says the access token expires within early milliseconds (a minute unless given), or has. */
export function needsRefresh(tokens: Tokens, now = Date.now(), early = 60_000): boolean {
  return tokens.expiresAt !== undefined && tokens.expiresAt - early <= now;
}

async function token(req: Common, form: URLSearchParams): Promise<Tokens> {
  const { server, clientId, client } = req;
  if (same(server.issuer) !== same(client.issuer))
    throw new AgentClientError("the token endpoint isn't one the client's issuer named");
  if (!server.token_endpoint.startsWith("https://") || !client.issuer.startsWith("https://"))
    throw new AgentClientError("the issuer and its token endpoint must be https");
  if (req.resource) form.set("resource", req.resource);
  const headers: Record<string, string> = {};
  if (!client.secret) form.set("client_id", clientId);
  else if (clientAuth(server as unknown as Record<string, unknown>, "token", client.tokenAuth) === "client_secret_basic")
    headers.Authorization = basicAuth(clientId, client.secret);
  else {
    form.set("client_id", clientId);
    form.set("client_secret", client.secret);
  }
  const t = await tokenRequest(server.token_endpoint, headers, form, req.fetch ?? fetch);
  const expiresIn = Number(t.expires_in);
  return {
    accessToken: t.access_token,
    ...(typeof t.refresh_token === "string" && t.refresh_token && { refreshToken: t.refresh_token }),
    ...(expiresIn > 0 && { expiresAt: Date.now() + expiresIn * 1000 }),
    ...(typeof t.scope === "string" && { scope: t.scope }),
  };
}

/**
 * tokenRequest posts a request to a token endpoint and gives the token it answered with, as the provider put it, or
 * throws its refusal as a TokenError.
 */
export async function tokenRequest(
  endpoint: string,
  auth: Record<string, string>,
  form: URLSearchParams,
  fetcher: (input: string, init: RequestInit) => Promise<Response>
): Promise<Record<string, unknown> & { access_token: string }> {
  const headers = {
    ...auth,
    Accept: "application/json",
    "Content-Type": "application/x-www-form-urlencoded",
  };
  // Never follow a redirect: it would carry the secret somewhere else.
  const r = await fetcher(endpoint, { method: "POST", headers, body: form, redirect: "error" });
  return tokenAnswer(r.status, await r.text());
}

/** tokenAnswer is the token in a token endpoint's answer, as the provider put it, or throws its refusal as a TokenError. */
export function tokenAnswer(status: number, text: string): Record<string, unknown> & { access_token: string } {
  let body: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(text);
    body = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
  } catch {
    // GitHub answers form-encoded to a request that doesn't ask for JSON.
    body = Object.fromEntries(new URLSearchParams(text));
  }
  // GitHub sends its errors with 200, and Slack says {"ok": false, "error": ...}.
  const failed = status < 200 || status > 299;
  if (failed || (typeof body.error === "string" && body.error) || body.ok === false) {
    const code = errorCode(body.error) ?? (failed ? `http_${status}` : "unknown_error");
    throw new TokenError(code, undefined, status, goneGrants.has(code));
  }
  // Slack's oauth.v2.access puts the bot's token at the top and the user's under authed_user; its oauth.v2.user.access
  // puts the user's at the top. The user's is the one an install signs in with.
  const user = body.authed_user as Record<string, unknown> | undefined;
  const t = user && typeof user.access_token === "string" ? user : body;
  if (typeof t.access_token !== "string" || !t.access_token)
    throw new TokenError("no_access_token", "the token endpoint answered without an access token", status, false);
  return t as Record<string, unknown> & { access_token: string };
}

/** errorCode is value if it's a well-formed OAuth error code, not some other part of an answer. */
export function errorCode(value: unknown): string | undefined {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(value) ? value : undefined;
}

/** secure says an endpoint can be sent a token or a secret: it's https, or on this machine. */
export function secure(endpoint: string): boolean {
  if (!URL.canParse(endpoint)) return false;
  const { protocol, hostname } = new URL(endpoint);
  return (
    protocol === "https:" ||
    (protocol === "http:" && (hostname === "localhost" || hostname === "[::1]" || /^127(\.\d+){3}$/.test(hostname)))
  );
}

function same(issuer: string) {
  return issuer.replace(/\/+$/, "");
}
