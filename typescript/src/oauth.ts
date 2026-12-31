// Signing your users in to the servers a plan names, as the MCP TypeScript SDK's OAuthClientProvider: by your client
// metadata document (CIMD), a client each install registers for itself (DCR), a pre-registered client, or a client
// your agent registered itself, with PKCE, the plan's scopes, and access tokens refreshed one at a time per
// install before they expire. What it keeps goes in your OAuthStore. Not generated, and with no dependency on the MCP
// SDK: oauthProvider gives its OAuthClientProvider by shape.

import {
  type AgentClient,
  AgentClientError,
  type AgentClients,
  basicAuth,
  clientAuth,
  revocationCredentials,
  withAgentClient,
} from "./agentclients.js";
import type { HostClient, SignIn } from "./plan.js";
import { errorCode, secure, tokenAnswer, TokenError, tokenRequest } from "./tokens.js";

/** ClientMetadata is what your client says of itself when it registers by DCR (RFC 7591) or in its metadata document. */
export type ClientMetadata = {
  redirect_uris: string[];
  client_name?: string;
  client_uri?: string;
  logo_uri?: string;
  scope?: string;
  grant_types?: string[];
  response_types?: string[];
  token_endpoint_auth_method?: string;
  contacts?: string[];
  tos_uri?: string;
  policy_uri?: string;
  software_id?: string;
  software_version?: string;
};

/**
 * OAuthClientInformation is a client an install signs in with: its ID, its secret where it has one, and the authorization
 * server it's registered with (issuer, as the SDK stamps it). A client is used only with its issuer's authorization
 * server; one without an issuer only if it has no secret.
 */
export type OAuthClientInformation = {
  client_id: string;
  client_secret?: string;
  client_id_issued_at?: number;
  client_secret_expires_at?: number;
  token_endpoint_auth_method?: string;
  issuer?: string;
  /**
   * Supplied is set by setClient: a client the authorization server refuses is forgotten, and another registered, unless
   * it was supplied.
   */
  supplied?: boolean;
};

/** Adoption is a sign-in made before the install came to Prong, as your own code kept it. */
export type Adoption = {
  /** Discovery is what the MCP SDK's discoverOAuthServerInfo(url) gives for the plan's URL. */
  discovery: DiscoveryState;
  /**
   * TokenEndpoint is where you refresh these tokens today. The client and tokens are taken only if the server's
   * authorization server still has its token endpoint there.
   */
  tokenEndpoint: string;
  /** Client is the client the tokens were issued to. Its issuer isn't needed. */
  client: OAuthClientInformation;
  /**
   * Tokens are the user's tokens. ExpiresAt is when the access token expires (ms since the epoch): without it, they're
   * refreshed at their first use. Leave expires_in out: it counts from when the token was given.
   */
  tokens: Omit<SavedTokens, "expires_in" | "client">;
};

/** OAuthTokens are what a token endpoint gave, stamped with the authorization server that gave them (issuer). */
export type OAuthTokens = {
  access_token: string;
  token_type: string;
  id_token?: string;
  expires_in?: number;
  scope?: string;
  refresh_token?: string;
  issuer?: string;
};

/** SavedTokens are an install's tokens as the store keeps them, with when the access token expires (ms since the epoch). */
export type SavedTokens = OAuthTokens & {
  expiresAt?: number;
  /**
   * Client is the one adopt was given with these tokens. It refreshes and revokes them, and nothing else: a new sign-in,
   * which may come back to another redirect URL than it's registered with, takes the plan's.
   */
  client?: OAuthClientInformation;
};

/** AuthorizationServerMetadata is the parts of RFC 8414's metadata a sign-in reads. */
export type AuthorizationServerMetadata = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  response_types_supported: string[];
  registration_endpoint?: string;
  revocation_endpoint?: string;
  scopes_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  code_challenge_methods_supported?: string[];
  client_id_metadata_document_supported?: boolean;
  authorization_response_iss_parameter_supported?: boolean;
};

/** DiscoveryState is where discovery found a server's authorization server, and what both said of themselves. */
export type DiscoveryState = {
  authorizationServerUrl: string;
  resourceMetadataUrl?: string;
  resourceMetadata?: { resource: string; authorization_servers?: string[]; scopes_supported?: string[] };
  authorizationServerMetadata?: AuthorizationServerMetadata;
};

/** InstallAuth is what the provider keeps for one install, by key. */
export type InstallAuth = {
  /** Client is the client the install signs in with, kept so its tokens are refreshed with the client they were issued to. */
  client: OAuthClientInformation;
  tokens: SavedTokens;
  /** Verifier is PKCE's code verifier, from sending the user to sign in until the code comes back. */
  verifier: string;
  /** State is the OAuth state of the sign-in under way, for verifyState. */
  state: string;
  discovery: DiscoveryState;
  /** ChallengeScope is the scope the server last asked for in a WWW-Authenticate challenge. */
  challengeScope: string;
};

/**
 * OAuthStore is where oauthProvider keeps what a sign-in needs between requests and processes, per install. Tokens and
 * client secrets are credentials: seal them at rest (encrypt them with a key you hold outside the store), as you would
 * any other. memoryStore is one for tests and samples.
 */
export interface OAuthStore {
  /** get gives what's kept for an install under key, or undefined. */
  get<K extends keyof InstallAuth>(install: string, key: K): Promise<InstallAuth[K] | undefined>;
  /** set keeps value for an install under key; undefined deletes it. */
  set<K extends keyof InstallAuth>(install: string, key: K, value: InstallAuth[K] | undefined): Promise<void>;
  /**
   * lock runs fn holding the install's lock, which another call to lock for the same install, in this process or
   * another, waits for. What changes an install's tokens or client runs under it: a refresh, so that a provider that
   * rotates refresh tokens isn't sent the same one twice, saving a sign-in, and revoking one. The provider never takes
   * it twice, nor holds it while a user signs in, but a request to the authorization server may run under it. A mutex
   * does in one process; across processes, a row lock (SELECT … FOR UPDATE) or a lease, with get and set inside fn
   * reading and writing under it. Where everything the provider does for an install already runs under such a lock, run
   * fn.
   */
  lock<T>(install: string, fn: () => Promise<T>): Promise<T>;
}

/**
 * memoryStore keeps everything in this process's memory and locks only within it. Not for production: it forgets every
 * sign-in when the process exits, and holds tokens unsealed.
 */
export function memoryStore(): OAuthStore {
  const installs = new Map<string, Partial<InstallAuth>>();
  const locks = new Map<string, Promise<unknown>>();
  return {
    async get(install, key) {
      return installs.get(install)?.[key];
    },
    async set(install, key, value) {
      const kept = installs.get(install) ?? {};
      if (value === undefined) delete kept[key];
      else kept[key] = value;
      installs.set(install, kept);
    },
    lock(install, fn) {
      const run = (locks.get(install) ?? Promise.resolve()).then(() => fn());
      const tail = run.catch(() => {});
      locks.set(install, tail);
      void tail.then(() => locks.get(install) === tail && locks.delete(install));
      return run;
    },
  };
}

/** FetchLike is a fetch function, as the MCP SDK's transports take one. */
export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/** OAuthProviderOptions are what oauthProvider signs an install in with. */
export interface OAuthProviderOptions {
  store: OAuthStore;
  /** Install is the key the store keeps this install's sign-in under: one per user and server. */
  install: string;
  /**
   * SignIn is the server's signIn from Prong's plan, which says how to register. Leave it out for a server connected by
   * URL alone: the provider then offers your client metadata document where the authorization server takes one, and
   * registers by DCR where it doesn't. For customerRegistered, give the install the customer's client with setClient
   * before it signs in.
   */
  signIn?: Pick<SignIn, "use" | "clientId" | "scopes" | "hostClient">;
  /**
   * RedirectUrl is where the authorization server sends the user back to, with the code and state. Give each plugin its
   * own, its path ending in the plugin's name, and refuse there a state that's another plugin's: an authorization server
   * sends a code only to a redirect URL the client registered, so one plugin's sign-in can't then be finished through
   * another's.
   */
  redirectUrl: string;
  /**
   * ClientMetadataUrl is your client metadata document's https URL, your client ID wherever you sign in by CIMD. A
   * command-line agent with no https URL to serve one from has none: it registers by DCR instead, so give it a plan's
   * signIn with use "dcr" in place of "cimd".
   */
  clientMetadataUrl?: string;
  /**
   * ClientMetadata is what your client says of itself to DCR. redirect_uris defaults to [redirectUrl], and it's a public
   * client using the authorization code and refresh token grants unless you say otherwise. The plan's scopes replace
   * scope.
   */
  clientMetadata: Omit<ClientMetadata, "redirect_uris"> & { redirect_uris?: string[] };
  /** RedirectToAuthorization sends the user to sign in at url: open it, or hand it to your UI. */
  redirectToAuthorization(url: URL): void | Promise<void>;
  /** OnState sees each sign-in's state before the user is sent with it, for your redirect URL to find the install by. */
  onState?(state: string): void | Promise<void>;
  /** AgentClients finds a client your agent registered itself, for a plan's agentRegistered sign-in. */
  agentClients?: AgentClients;
  /** HostClients finds your own client for a plan's hostClient sign-in, with its ID. */
  hostClients?(client: HostClient): (AgentClient & { clientId: string }) | undefined;
  /** Fetch makes the provider's own requests (refreshes), and is what the provider's fetch wraps. */
  fetch?: FetchLike;
  /**
   * RefreshBeforeMs is how long before the access token expires tokens refreshes it, in milliseconds: refreshEarly
   * unless given. A host that hands the tokens to something else to call the server with, and refreshes them on a
   * schedule, gives at least its interval, so they don't expire between its refreshes.
   */
  refreshBeforeMs?: number;
}

/**
 * RefreshEarly is how long before an access token expires the provider refreshes it, in milliseconds, unless
 * refreshBeforeMs says otherwise.
 */
export const refreshEarly = 60_000;

/**
 * OAuthProvider is the MCP SDK's OAuthClientProvider, which you give the SDK's transport as authProvider, with its fetch
 * and a few methods for your own code.
 */
export interface OAuthProvider {
  readonly redirectUrl: string;
  readonly clientMetadataUrl?: string;
  readonly clientMetadata: ClientMetadata;
  state(): Promise<string>;
  clientInformation(): Promise<OAuthClientInformation | undefined>;
  /** saveClientInformation is absent for a client your agent holds, which the SDK must not register another in place of. */
  saveClientInformation?(client: OAuthClientInformation): Promise<void>;
  /**
   * setClient gives the install the client it signs in with, such as a customer's own for a customerRegistered sign-in.
   * A client with a secret needs its issuer, the authorization server it's registered with: it signs in only there.
   */
  setClient(client: OAuthClientInformation): Promise<void>;
  /**
   * adopt gives the install a sign-in your own code made before it used Prong, so that the user needn't sign in again.
   * It says whether the install took it: one that has tokens keeps those, so a migration that runs twice doesn't put
   * back a refresh token since rotated. Stop refreshing the tokens yourself first, since many providers end the grant
   * when a rotated refresh token is used again.
   *
   * It throws a SignInError where the tokens can't be used through Prong's plan: the server's authorization server has
   * another token endpoint, or the plan signs in with a client your agent holds and the tokens are another's. Then
   * leave the install as it is until its user signs in again.
   *
   *   await provider.adopt({ discovery: await discoverOAuthServerInfo(url), tokenEndpoint, client: { client_id },
   *     tokens: { access_token, refresh_token, token_type: "Bearer", expiresAt } });
   */
  adopt(adoption: Adoption): Promise<boolean>;
  /**
   * tokens gives the install's tokens, refreshing them first, under the store's lock, when the access token expires
   * within refreshBeforeMs. A refresh the authorization server refuses for good deletes them, so the next request
   * signs in again. One that fails for another reason (the network, or the authorization server's own trouble) leaves
   * them, and tokens throws that reason once the access token has expired: the user needn't sign in again, so try later.
   * They come without their refresh token, which the MCP SDK would use without the lock: refresh and fetch use it.
   */
  tokens(): Promise<OAuthTokens | undefined>;
  /**
   * signedIn says whether the install has tokens. Some servers list their tools to anyone and answer 401 only when one is
   * called, so for a plan whose signIn is oauth, a connection that worked doesn't say its user signed in: check this
   * before you count the plugin as installed.
   */
  signedIn(): Promise<boolean>;
  /**
   * refresh refreshes the install's tokens now, whenever they expire, under the store's lock, and gives the new ones,
   * or undefined when it has none. If another refresh finished while it waited for the lock, it gives that one's
   * tokens rather than refresh again. A refresh the authorization server refuses for good deletes the tokens and
   * throws a TokenError whose reconnect is set; one it can't make throws a SignInError, and any other failure leaves
   * them.
   */
  refresh(): Promise<OAuthTokens | undefined>;
  saveTokens(tokens: OAuthTokens): Promise<void>;
  redirectToAuthorization(url: URL): Promise<void>;
  saveCodeVerifier(verifier: string): Promise<void>;
  codeVerifier(): Promise<string>;
  discoveryState(): Promise<DiscoveryState | undefined>;
  saveDiscoveryState(state: DiscoveryState): Promise<void>;
  invalidateCredentials(scope: "all" | "client" | "tokens" | "verifier" | "discovery"): Promise<void>;
  addClientAuthentication?(
    headers: Headers,
    params: URLSearchParams,
    url: string | URL,
    metadata?: Record<string, unknown>
  ): Promise<void>;
  /**
   * fetch is the transport's fetch: give it as the transport's fetch option. A challenge that names no scope is given the
   * plan's, so the SDK asks for those rather than everything the server lists, and the scope a challenge asks for is
   * kept for signInScope. When the server refuses the access token, it refreshes that and tries once more, throwing why
   * when that fails for a reason a new sign-in wouldn't mend. When an authorization server refuses a code or a
   * registration, it throws that (a TokenError for a code), without what the answer said.
   */
  fetch: FetchLike;
  /**
   * verifyState says whether state is the one this install's sign-in was sent with, and forgets it if so: check it at
   * your redirect URL before finishing the sign-in with the code. Give it the iss parameter your redirect URL received,
   * where there is one (RFC 9207): it throws a SignInError when that isn't the authorization server's the user was sent
   * to, or is missing though that says it sends it.
   */
  verifyState(state: string, iss?: string | null): Promise<boolean>;
  /** signInScope is the scope to ask for in a sign-in you start yourself: what the server last asked for, else the plan's. */
  signInScope(): Promise<string | undefined>;
}

/**
 * oauthProvider signs an install in to a server as its plan's signIn says. Give the transport the provider and its
 * fetch; when the server asks for a sign-in, the SDK calls redirectToAuthorization and the transport throws
 * UnauthorizedError. At your redirect URL, check the state and iss with verifyState and finish with the transport's
 * finishAuth(code).
 *
 *   const provider = oauthProvider({ store, install: `${userId}:${server}`, signIn: plan.servers.acme.signIn,
 *     redirectUrl, clientMetadataUrl, clientMetadata: { client_name: "My agent" }, redirectToAuthorization: show });
 *   const transport = new StreamableHTTPClientTransport(url, { authProvider: provider, fetch: provider.fetch });
 */
export function oauthProvider(options: OAuthProviderOptions): OAuthProvider {
  const { store, install, signIn } = options;
  const use = signIn?.use;
  const scope = signIn?.scopes?.length ? signIn.scopes.join(" ") : undefined;
  const send = options.fetch ?? ((input, init) => fetch(input, init));
  // Offered only where the plan picked CIMD, or to a server connected by URL; the SDK would offer it ahead of DCR.
  const document = !signIn || use === "cimd" ? options.clientMetadataUrl : undefined;
  const get = <K extends keyof InstallAuth>(key: K) => store.get(install, key);
  const set = <K extends keyof InstallAuth>(key: K, value: InstallAuth[K] | undefined) =>
    store.set(install, key, value);
  const pin = async (client: OAuthClientInformation) => {
    await set("client", client);
    return client;
  };

  // A client only the customer or your agent can replace.
  const isSupplied = (client: OAuthClientInformation) =>
    use === "agentRegistered" || use === "hostClient" || use === "customerRegistered" || !!client.supplied;
  const keepClient = async (client: OAuthClientInformation) => {
    if (client.client_secret && !client.issuer)
      throw new SignInError("A client with a secret needs the issuer it's registered with");
    await store.lock(install, () => set("client", client));
  };

  // Called with the install's lock held.
  const chooseClient = async (): Promise<OAuthClientInformation | undefined> => {
    if (use === "hostClient") throw new SignInError("This agent holds no client for this server's provider");
    const discovery = await get("discovery");
    const issuer = discovery?.authorizationServerUrl;
    const saved = await get("client");
    // The server may have moved to another authorization server, maybe one it controls: a client is used only at the
    // one it's registered with, and one without a secret, which has nothing to give away, wherever.
    if (saved && (saved.issuer ? issuer && sameIssuer(saved.issuer, issuer) : !saved.client_secret)) return saved;
    if (saved && use === "customerRegistered")
      throw new SignInError(
        saved.issuer
          ? "The server's authorization server isn't the one the customer's client is registered with"
          : "The customer's client has a secret but no issuer: give it the issuer it's registered with"
      );
    if (!issuer) return undefined;
    const metadata = discovery.authorizationServerMetadata;
    switch (use) {
      case "cimd":
        if (!document)
          throw new SignInError(
            "The plan signs in with a client metadata document, and clientMetadataUrl is empty"
          );
        if (!metadata?.client_id_metadata_document_supported)
          throw new SignInError("The authorization server doesn't take a client metadata document");
        return pin({ client_id: document, issuer });
      case "preregistered":
        if (!signIn?.clientId) throw new SignInError("The plan names no pre-registered client");
        return pin({ client_id: signIn.clientId, issuer });
      case "customerRegistered":
        throw new SignInError("Give the install the customer's client with setClient before it signs in");
    }
    // A new sign-in to a server connected by URL takes the document wherever it's taken, ahead of a client registered
    // before; tokens issued to that client are only good with it.
    if (!signIn && document && metadata?.client_id_metadata_document_supported === true) {
      const tokens = await get("tokens");
      if (!tokens || tokens.client) return pin({ client_id: document, issuer });
    }
    // The SDK registers one, never one another install registered. The server picks its authorization server, so it can
    // name one that isn't its own, where the user has approved that client already and would be given a token for this
    // server unasked.
    return undefined;
  };

  // Where the SDK sends what's answered with a credential, by URL.
  const endpoints = new Map<string, "token" | "registration">();
  const discovered = (state: DiscoveryState) => {
    const { token, registration } = endpointsOf(state);
    endpoints.clear();
    if (registration) endpoints.set(new URL(registration).href, "registration");
    endpoints.set(new URL(token).href, "token");
    return state;
  };

  /**
   * refusal is a token endpoint's error, having forgotten the client it was sent if that's what it refused, so that the
   * next sign-in registers another. Called with the install's lock held.
   */
  const refusal = async (error: TokenError, client: OAuthClientInformation | undefined) => {
    const refused = error.error === "invalid_client" || error.error === "unauthorized_client";
    if (!refused || !client || isSupplied(client)) return error;
    const saved = await get("client");
    // An adopted sign-in's client isn't the one the install signs in with.
    if (saved?.client_id === client.client_id && !saved.supplied) {
      await set("client", undefined);
      // The SDK would go on using it, and the server may have moved.
      await set("discovery", undefined);
    }
    return new TokenError(error.error, error.description, error.status, true);
  };

  /** ask sends one of the SDK's requests to an endpoint, whose answer the SDK's own errors would quote. */
  const ask = async (kind: "token" | "registration", url: string, init: RequestInit | undefined) => {
    const response = await send(url, init);
    const { status, headers } = response;
    const text = await response.text();
    const location = headers.get("location");
    if (status >= 300 && status < 400 && location) {
      if (URL.canParse(location, url)) endpoints.set(new URL(location, url).href, kind);
      return new Response(null, { status, headers: { location } });
    }
    if (kind === "registration") {
      const body = parsed(text);
      if (status < 200 || status > 299 || typeof body?.client_id !== "string") {
        const why = errorCode(body?.error) ?? "the authorization server's answer isn't a registration";
        throw new Error(`Registering a client failed: ${why} (HTTP ${status})`);
      }
      return new Response(text, { status, headers });
    }
    let refused: TokenError;
    try {
      return new Response(JSON.stringify(tokenAnswer(status, text)), { status });
    } catch (error) {
      refused = error as TokenError;
    }
    throw await store.lock(install, async () => refusal(refused, await get("client")));
  };

  const early = options.refreshBeforeMs && options.refreshBeforeMs > 0 ? options.refreshBeforeMs : refreshEarly;
  const due = (tokens: SavedTokens) =>
    !!tokens.refresh_token && tokens.expiresAt !== undefined && tokens.expiresAt - early <= Date.now();

  const renew = async (current: SavedTokens): Promise<SavedTokens> => {
    if (!current.refresh_token) throw new SignInError("The install's tokens have no refresh token");
    const discovery = await get("discovery");
    const issuer = discovery?.authorizationServerUrl;
    if (!issuer) throw new SignInError("The install has no authorization server to refresh at");
    const endpoint = endpointsOf(discovery).token;
    if (current.issuer && !sameIssuer(current.issuer, issuer))
      throw new SignInError("The install's tokens are another authorization server's");
    // The provider's own clientInformation would take the lock again.
    const client = current.client ?? (await (self === provider ? chooseClient() : self.clientInformation()));
    if (!client) throw new SignInError("The install has no client to refresh with");
    const metadata = discovery.authorizationServerMetadata;
    const form = new URLSearchParams({ grant_type: "refresh_token", refresh_token: current.refresh_token });
    if (discovery.resourceMetadata?.resource) form.set("resource", discovery.resourceMetadata.resource);
    const headers = new Headers();
    if (self.addClientAuthentication) await self.addClientAuthentication(headers, form, endpoint, metadata);
    else authenticate(client, metadata, headers, form);
    let t: Awaited<ReturnType<typeof tokenRequest>>;
    try {
      t = await tokenRequest(endpoint, Object.fromEntries(headers), form, send);
    } catch (error) {
      if (!(error instanceof TokenError)) throw error;
      const refused = await refusal(error, client);
      if (refused.reconnect) await set("tokens", undefined);
      throw refused;
    }
    const expiresIn = Number(t.expires_in);
    const fresh = saving({
      access_token: t.access_token,
      token_type: typeof t.token_type === "string" ? t.token_type : "Bearer",
      ...(expiresIn > 0 && { expires_in: expiresIn }),
      // An answer without scope means the scope didn't change (RFC 6749 §5.1).
      ...(typeof t.scope === "string"
        ? { scope: t.scope }
        : current.scope !== undefined && { scope: current.scope }),
      ...(typeof t.id_token === "string" && { id_token: t.id_token }),
      // A provider that doesn't rotate refresh tokens sends none back, and the one it has stays good.
      refresh_token: typeof t.refresh_token === "string" && t.refresh_token ? t.refresh_token : current.refresh_token,
      issuer: current.issuer ?? issuer,
    });
    if (current.client) fresh.client = current.client;
    await set("tokens", fresh);
    return fresh;
  };
  const unsaved = (saved: SavedTokens | undefined): OAuthTokens | undefined => {
    if (!saved) return undefined;
    const { expiresAt: _, client, refresh_token, ...tokens } = saved;
    return client || !refresh_token ? tokens : { ...tokens, refresh_token };
  };

  const provider: OAuthProvider = {
    redirectUrl: options.redirectUrl,
    ...(document && { clientMetadataUrl: document }),
    clientMetadata: {
      redirect_uris: [options.redirectUrl],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      ...options.clientMetadata,
      ...(scope && { scope }),
    },
    async state() {
      const bytes = crypto.getRandomValues(new Uint8Array(32));
      const state = btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
      await set("state", state);
      await options.onState?.(state);
      return state;
    },
    async verifyState(state, iss) {
      const known = await store.lock(install, async () => {
        const want = await get("state");
        if (!want || !equal(want, state)) return false;
        await set("state", undefined);
        return true;
      });
      if (known) checkIss(await get("discovery"), iss);
      return known;
    },
    clientInformation: () => store.lock(install, chooseClient),
    saveClientInformation: keepClient,
    setClient: (client) => keepClient({ ...client, supplied: true }),
    async adopt({ discovery, tokenEndpoint, client, tokens }) {
      const heldId =
        use === "agentRegistered"
          ? signIn?.clientId
          : use === "hostClient" && signIn?.hostClient
            ? options.hostClients?.(signIn.hostClient)?.clientId
            : undefined;
      const isHeld = use === "agentRegistered" || use === "hostClient";
      if (isHeld && client.client_id !== heldId)
        throw new SignInError(
          "The plan signs in with another client than the one these tokens were issued to"
        );
      const issuer = discovery.authorizationServerUrl;
      const at = discovery.authorizationServerMetadata?.token_endpoint ?? new URL("/token", issuer).href;
      if (at !== tokenEndpoint)
        throw new SignInError(
          `The server's token endpoint is ${at}, not ${tokenEndpoint}, which gave these tokens`
        );
      return store.lock(install, async () => {
        if (await get("tokens")) return false;
        await set("discovery", discovery);
        const theirs = { ...client, issuer };
        if (use === "customerRegistered") await set("client", theirs);
        await set("tokens", {
          ...tokens,
          issuer,
          expiresAt: tokens.expiresAt ?? Date.now(),
          ...(!isHeld && use !== "customerRegistered" && { client: theirs }),
        });
        return true;
      });
    },
    async tokens() {
      let saved = await get("tokens");
      let failed: { error: unknown } | undefined;
      if (saved && due(saved))
        saved = await store.lock(install, async () => {
          const current = await get("tokens");
          if (!current || !due(current)) return current;
          try {
            return await renew(current);
          } catch (error) {
            if (error instanceof TokenError && error.reconnect) return undefined;
            if (passing(error) && current.expiresAt! <= Date.now()) failed = { error };
            return current;
          }
        });
      if (failed) throw failed.error;
      const tokens = unsaved(saved);
      delete tokens?.refresh_token;
      return tokens;
    },
    async signedIn() {
      return !!(await get("tokens"));
    },
    async refresh() {
      const before = await get("tokens");
      if (!before) return undefined;
      const renewed = await store.lock(install, async () => {
        const current = await get("tokens");
        if (!current || current.access_token !== before.access_token) return current;
        // Thrown in here, it would have a store whose lock is a transaction roll back what renew forgot.
        return renew(current).catch((error: unknown) => {
          if (error instanceof TokenError) return error;
          throw error;
        });
      });
      if (renewed instanceof TokenError) throw renewed;
      return unsaved(renewed);
    },
    async saveTokens(tokens) {
      await store.lock(install, () => set("tokens", saving(tokens)));
    },
    async redirectToAuthorization(url) {
      await options.redirectToAuthorization(url);
    },
    async saveCodeVerifier(verifier) {
      await set("verifier", verifier);
    },
    async codeVerifier() {
      const verifier = await get("verifier");
      if (!verifier) throw new SignInError("No sign-in is under way for this install");
      return verifier;
    },
    async discoveryState() {
      const state = await get("discovery");
      return state && discovered(state);
    },
    async saveDiscoveryState(state) {
      await set("discovery", discovered(state));
    },
    async invalidateCredentials(what) {
      const all = what === "all";
      await store.lock(install, async () => {
        if (all || what === "tokens") await set("tokens", undefined);
        if (all || what === "client") {
          const client = await get("client");
          // The SDK asks for this when a client is refused, and couldn't register one in place of the customer's.
          if (client && !isSupplied(client)) await set("client", undefined);
        }
        if (all || what === "verifier") await set("verifier", undefined);
        if (all || what === "discovery") await set("discovery", undefined);
      });
    },
    async fetch(input, init) {
      const url = input instanceof Request ? input.url : new URL(input).href;
      const kind = init?.method === "POST" ? endpoints.get(url) : undefined;
      if (kind) return ask(kind, url, init);
      let response = await send(input, init);
      // A Request's or a stream's body can be sent only once.
      const again = !(input instanceof Request) && !(init?.body instanceof ReadableStream);
      if (response.status === 401 && again) {
        const headers = new Headers(init?.headers);
        const saved = await get("tokens");
        if (saved?.refresh_token && headers.has("authorization")) {
          const used = headers.get("authorization") === `Bearer ${saved.access_token}`;
          const tokens = used
            ? await provider.refresh().catch((error: unknown) => {
                if (passing(error)) throw error;
                return undefined;
              })
            : saved;
          if (tokens) {
            await response.body?.cancel();
            headers.set("authorization", `Bearer ${tokens.access_token}`);
            response = await send(input, { ...init, headers });
          }
        }
      }
      if (response.status !== 401 && response.status !== 403) return response;
      const challenge = response.headers.get("www-authenticate");
      if (!challenge || !/^Bearer\b/i.test(challenge)) return response;
      if (scope && !/\bscope\s*=/i.test(challenge)) {
        const headers = new Headers(response.headers);
        headers.set("www-authenticate", `${challenge}, scope="${scope.replace(/["\\]/g, "")}"`);
        response = new Response(response.body, { status: response.status, statusText: response.statusText, headers });
      }
      const asked = challengeScope(response.headers.get("www-authenticate") ?? "");
      if (asked) await set("challengeScope", asked);
      return response;
    },
    async signInScope() {
      return (await get("challengeScope")) ?? scope;
    },
  };

  // A plain object rather than withAgentClient's proxy, so that spreading it, as callers of the SDK's auth() do to
  // override a method, keeps addClientAuthentication.
  const held = (clientId: string | undefined, clients: AgentClients): OAuthProvider => {
    const agent = withAgentClient(provider, { use: "agentRegistered", clientId }, clients);
    const { saveClientInformation: _, ...rest } = provider;
    return {
      ...rest,
      clientInformation: agent.clientInformation,
      addClientAuthentication: agent.addClientAuthentication!,
      saveDiscoveryState: agent.saveDiscoveryState,
      invalidateCredentials: agent.invalidateCredentials,
    };
  };
  let self = provider;
  if (use === "agentRegistered") self = held(signIn?.clientId, options.agentClients ?? (() => undefined));
  else if (use === "hostClient") {
    const host = signIn?.hostClient ? options.hostClients?.(signIn.hostClient) : undefined;
    if (host) self = held(host.clientId, (id) => (id === host.clientId ? host : undefined));
  }
  return self;
}

/** SignInError is a sign-in the provider can't make as the plan asks, found before anything was sent. */
export class SignInError extends Error {
  override name = "SignInError";
}

/** RevokeOptions say whose tokens revokeTokens revokes, and the client they were issued to, as for oauthProvider. */
export type RevokeOptions = Pick<
  OAuthProviderOptions,
  "store" | "install" | "signIn" | "agentClients" | "hostClients" | "fetch"
>;

/**
 * revokeTokens revokes an install's grant at the authorization server that issued its tokens (RFC 7009), for an
 * uninstall, and says which outcome to report for it: removed when the authorization server revoked it or there was
 * none, forgotten when it offers no revocation endpoint, or not an https one, or didn't say it had. The client's secret
 * is sent only to the authorization server it's registered with. It leaves the store as it was: drop the install's
 * sign-in after it. It takes the store's lock for the install, so that it isn't revoking a token a refresh is replacing:
 * don't call it holding that.
 *
 *   const outcome = await revokeTokens({ store, install: `${userId}:${server}`, signIn: plan.servers.acme.signIn });
 */
export function revokeTokens(options: RevokeOptions): Promise<"removed" | "forgotten"> {
  return options.store.lock(options.install, () => revoke(options));
}

async function revoke(options: RevokeOptions): Promise<"removed" | "forgotten"> {
  const { store, install, signIn } = options;
  const tokens = await store.get(install, "tokens");
  if (!tokens) return "removed";
  const discovery = await store.get(install, "discovery");
  const at = discovery?.authorizationServerUrl;
  const endpoint = discovery?.authorizationServerMetadata?.revocation_endpoint;
  if (!at || !endpoint || !secure(endpoint) || (tokens.issuer && !sameIssuer(tokens.issuer, at))) return "forgotten";
  let clientId: string | undefined;
  let client: AgentClient | undefined;
  if (signIn?.use === "agentRegistered") {
    clientId = signIn.clientId;
    client = clientId ? options.agentClients?.(clientId) : undefined;
  } else if (signIn?.use === "hostClient") {
    const host = signIn.hostClient ? options.hostClients?.(signIn.hostClient) : undefined;
    clientId = host?.clientId;
    client = host;
  } else {
    const saved = tokens.client ?? (await store.get(install, "client"));
    clientId = saved?.client_id;
    if (saved)
      client = {
        issuer: saved.issuer ?? "",
        ...(saved.client_secret && { secret: saved.client_secret }),
        ...((saved.token_endpoint_auth_method === "client_secret_basic" ||
          saved.token_endpoint_auth_method === "client_secret_post") && {
          tokenAuth: saved.token_endpoint_auth_method,
        }),
      };
  }
  if (!clientId) return "forgotten";
  const sent = revocationCredentials(discovery, clientId, client);
  // Revoking the refresh token ends the whole grant, its access tokens too.
  const form = new URLSearchParams({
    ...sent.params,
    token: tokens.refresh_token ?? tokens.access_token,
    token_type_hint: tokens.refresh_token ? "refresh_token" : "access_token",
  });
  const send = options.fetch ?? ((input, init) => fetch(input, init));
  try {
    const response = await send(endpoint, {
      method: "POST",
      headers: sent.headers,
      body: form,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    await response.body?.cancel();
    return response.ok ? "removed" : "forgotten";
  } catch {
    return "forgotten";
  }
}

/** passing says a refresh failed for a reason that isn't the sign-in's, so it may work later. */
function passing(error: unknown) {
  if (error instanceof TokenError) return error.status >= 500 || error.status === 429;
  return !(error instanceof SignInError || error instanceof AgentClientError);
}

/** endpointsOf is where the SDK sends its requests, refusing any endpoint a credential would reach in the clear. */
function endpointsOf({ authorizationServerUrl: at, authorizationServerMetadata: metadata }: DiscoveryState) {
  const token = metadata?.token_endpoint ?? new URL("/token", at).href;
  const registration = metadata ? metadata.registration_endpoint : new URL("/register", at).href;
  for (const endpoint of [at, metadata?.authorization_endpoint, token, registration])
    if (endpoint && !secure(endpoint))
      throw new SignInError(`The authorization server's endpoint ${endpoint} isn't https`);
  return { token, registration };
}

/**
 * checkIss checks the authorization response's iss (RFC 9207) against where discovery found the authorization server,
 * not the issuer its metadata names, which nothing has checked: a server could name one that isn't its own.
 */
function checkIss(discovery: DiscoveryState | undefined, iss: string | null | undefined) {
  if (iss) {
    if (!discovery || !sameIssuer(iss, discovery.authorizationServerUrl))
      throw new SignInError(
        `The authorization response is from ${iss}, not ${discovery?.authorizationServerUrl ?? "a sign-in under way"}`
      );
  } else if (discovery?.authorizationServerMetadata?.authorization_response_iss_parameter_supported)
    throw new SignInError("The authorization response has no iss, which its server says it sends");
}

function parsed(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function saving(tokens: OAuthTokens): SavedTokens {
  return { ...tokens, ...(tokens.expires_in && { expiresAt: Date.now() + tokens.expires_in * 1000 }) };
}

/** authenticate sends a client to the token endpoint as the MCP SDK would, with RFC 6749's encoding for Basic. */
function authenticate(
  client: OAuthClientInformation,
  metadata: AuthorizationServerMetadata | undefined,
  headers: Headers,
  form: URLSearchParams
) {
  if (!client.client_secret) {
    form.set("client_id", client.client_id);
    return;
  }
  const registered = client.token_endpoint_auth_method;
  const method = clientAuth(
    metadata ?? {},
    "token",
    registered === "client_secret_basic" || registered === "client_secret_post" ? registered : undefined
  );
  if (method === "client_secret_basic") headers.set("Authorization", basicAuth(client.client_id, client.client_secret));
  else {
    form.set("client_id", client.client_id);
    form.set("client_secret", client.client_secret);
  }
}

function challengeScope(challenge: string) {
  const m = /\bscope\s*=\s*(?:"([^"]*)"|([^\s,]+))/i.exec(challenge);
  return m?.[1] ?? m?.[2] ?? undefined;
}

/** sameIssuer compares authorization server URLs as the SDK does: parsed, and with or without a trailing slash. */
function sameIssuer(a: string, b: string) {
  const norm = (u: string) => {
    try {
      return new URL(u).href.replace(/\/+$/, "");
    } catch {
      return u.replace(/\/+$/, "");
    }
  };
  return norm(a) === norm(b);
}

function equal(a: string, b: string) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
