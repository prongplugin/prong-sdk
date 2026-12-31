// Prong's client. The modules beside this one are written by go/common/cmd/rpcgen from the Go declarations in
// go/prong/api, and rubric.ts by go/prong/signals/rubric/rubricgen, but for session.ts, the session report's host
// side, telemetry.ts and outbox.ts, reporting without the model, friction.ts, friction evidence without values,
// agentclients.ts, signing in with a client the agent registered itself, tokens.ts, a backend's token requests with
// it, oauth.ts, signing users in to any server a plan names, fillurl.ts, filling in a server's URL under the plan's
// URL policy, and signatures.ts, checking Prong's signatures; this file only gathers them.

export { Client, RpcError, defaultBaseUrl } from "./core.js";
export type { ClientOptions, Method, Origin, Reason } from "./core.js";
export * as agents from "./agents.js";
export * as embed from "./embed.js";
export * as plugins from "./plugins.js";
export * as reports from "./reports.js";
export * as servers from "./servers.js";
export * as setups from "./setups.js";
export {
  judgementSchema,
  latencyBoundsMs,
  latencyBucket,
  maxToolCalls,
  maxTools,
  rubric,
  rubricVersion,
  SessionTally,
  textCheck,
  textCheckSchema,
} from "./session.js";
export type { CallResult, Judgements, PluginJudgement, PluginUse, TextVerdicts, Verdict } from "./session.js";
export {
  connectOutcome,
  installRequest,
  newUserSalt,
  Session,
  sessionIdle,
  Telemetry,
  userHash,
} from "./telemetry.js";
export type {
  EndedSession,
  ObservedCall,
  ServerOutcome,
  ServerUse,
  TelemetryOptions,
  ToolCaller,
} from "./telemetry.js";
export {
  argumentShape,
  argumentValues,
  cleanMessage,
  failureMessage,
  FrictionLog,
  maxFriction,
  schemaMismatches,
  schemaNames,
} from "./friction.js";
export type { FrictionCall, ToolSchema } from "./friction.js";
export { MemoryOutboxStore, Outbox } from "./outbox.js";
export type {
  MemoryOutboxStoreOptions,
  OutboxEntry,
  OutboxEvent,
  OutboxOptions,
  OutboxReport,
  OutboxStore,
} from "./outbox.js";
export type * from "./model.js";
export type * as plan from "./plan.js";
export type * as plugin from "./plugin.js";
export {
  AgentClientError,
  basicAuth,
  revocationCredentials,
  unheld,
  withAgentClient,
} from "./agentclients.js";
export type { AgentClient, AgentClients, ClientInformation, Discovery } from "./agentclients.js";
export {
  authorizationUrl,
  exchangeCode,
  needsRefresh,
  refreshTokens,
  TokenError,
  tokenServer,
} from "./tokens.js";
export type { Tokens, TokenServer } from "./tokens.js";
export { memoryStore, oauthProvider, refreshEarly, revokeTokens, SignInError } from "./oauth.js";
export type {
  AuthorizationServerMetadata,
  ClientMetadata,
  FetchLike,
  DiscoveryState,
  InstallAuth,
  OAuthClientInformation,
  OAuthProvider,
  OAuthProviderOptions,
  OAuthStore,
  OAuthTokens,
  RevokeOptions,
  SavedTokens,
} from "./oauth.js";
export { fillUrl, hostInputs, UrlPolicyError } from "./fillurl.js";
export { issuerOf, SignatureError, treeSha256, typeEntry, typePlan, typeSelection, Verifier } from "./signatures.js";
export type { EntryClaims, Jwk, Jwks, PlanClaims, SelectionClaims, VerifyOptions } from "./signatures.js";
