// Checking Prong's signatures on what a host acts on (https://prong.com/docs/signatures): the change feed's entries,
// updates and content, each a log entry Prong signed, and plans. Written by hand, with WebCrypto and no packages.

/** The statements' types, each its JWS header's typ. */
export const typeEntry = "prong-entry+jwt";
export const typePlan = "prong-plan+jwt";
export const typeSelection = "prong-selection+jwt";

/** A public key of Prong's, as its JWKS has it: kty AKP with pub, ML-DSA-65 (RFC 9964). */
export interface Jwk {
  kty: string;
  pub: string;
  kid: string;
  alg?: string;
  use?: string;
}

/** A key set. */
export interface Jwks {
  keys: Jwk[];
}

/** VerifyOptions say which of Prong's keys to trust. */
export interface VerifyOptions {
  /** Pins these keys: nothing else is trusted, and the JWKS isn't fetched. */
  keys?: Jwks;
  /** Prong's origin, every statement's iss: the base URL's origin unless given. */
  issuer?: string;
  /** Where to fetch the JWKS: <issuer>/.well-known/jwks.json unless given. */
  jwksUrl?: string;
  /**
   * Your agent's id at Prong, which plans and selections' removals name. Unless given, the first such statement's is
   * kept, and a statement naming another agent throws.
   */
  embedder?: number;
}

/**
 * SignatureError is an answer whose signature is missing or doesn't check out, or whose signed claims say something
 * other than the answer does. Nothing in that answer should be acted on.
 */
export class SignatureError extends Error {
  readonly method: string;

  constructor(method: string, message: string) {
    super(method + ": " + message);
    this.name = "SignatureError";
    this.method = method;
  }
}

/** Claims of a log entry, a release or a removal. */
export interface EntryClaims {
  iss: string;
  iat: number;
  name: string;
  seq: number;
  entry: "release" | "removal";
  reason?: string;
  version?: string;
  revision?: string;
  treeSha256?: string;
  levels?: string[];
}

/** Claims of a plugin leaving this agent's selection. */
export interface SelectionClaims {
  iss: string;
  iat: number;
  exp: number;
  embedder: number;
  name: string;
  seq: number;
  reason: "notInSelection";
}

/** Claims of a plan. */
export interface PlanClaims {
  iss: string;
  iat: number;
  exp: number;
  embedder: number;
  /** The name the plan was asked for, which may be an alias of name. */
  asked: string;
  name: string;
  seq: number;
  host: string;
  installId: string;
  plan: unknown;
  document: unknown;
}

const decoder = new TextDecoder();
const encoder = new TextEncoder();

function b64(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) {
    throw new Error("not base64url");
  }
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

function hex(b: ArrayBuffer): string {
  return Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
}

// How often an unknown kid may make the JWKS be fetched again, and how long a fetched JWKS is used.
const refetchAfterMs = 60_000;
const jwksMaxAgeMs = 3_600_000;
// How long a copy of the JWKS is trusted while it can't be fetched again: past that, a key Prong withdrew mustn't
// still be trusted, so nothing verifies until the JWKS can be fetched.
const jwksStaleMs = 86_400_000;
const jwksTimeoutMs = 10_000;

/**
 * issuerOf is the issuer a client at baseUrl expects: its origin, with a loopback address read as localhost, which
 * is how a local stack names itself.
 */
export function issuerOf(baseUrl: string): string {
  const u = new URL(baseUrl);
  if (u.hostname === "127.0.0.1" || u.hostname === "[::1]") {
    u.hostname = "localhost";
  }
  return u.origin;
}
// The clock skew allowed on a plan's expiry.
const skewSeconds = 300;

/** Verifier checks statements against Prong's keys, fetching and keeping its JWKS unless keys are pinned. */
export class Verifier {
  readonly issuer: string;
  readonly #url: string;
  readonly #pinned?: Jwks;
  readonly #fetch: typeof fetch;
  #embedder?: number;
  #keys = new Map<string, CryptoKey>();
  #fetchedAt = 0;
  // When the JWKS was last asked for, whether or not it came: a failing endpoint is tried at most once a minute, not
  // once per statement checked.
  #triedAt = 0;
  #fetching?: Promise<void>;
  #lastError = "";

  constructor(issuer: string, options: VerifyOptions, fetcher: typeof fetch) {
    this.issuer = options.issuer ?? issuer;
    this.#url = options.jwksUrl ?? this.issuer + "/.well-known/jwks.json";
    this.#pinned = options.keys;
    this.#fetch = fetcher;
    this.#embedder = options.embedder;
  }

  /**
   * fresh checks a statement that names an agent and expires: it names this agent (the one pinned, or the first
   * seen), and it hasn't expired.
   */
  fresh(claims: { embedder?: unknown; exp?: unknown }) {
    if (typeof claims.exp !== "number" || claims.exp + skewSeconds < Date.now() / 1000) {
      throw new Error("the statement expired");
    }
    if (typeof claims.embedder !== "number") {
      throw new Error("the statement names no agent");
    }
    this.#embedder ??= claims.embedder;
    if (claims.embedder !== this.#embedder) {
      throw new Error(`the statement is for agent ${claims.embedder}, not ${this.#embedder}`);
    }
  }

  async #load(set: Jwks) {
    const keys = new Map<string, CryptoKey>();
    for (const k of set.keys ?? []) {
      if (k.kty !== "AKP" || k.alg !== "ML-DSA-65" || typeof k.kid !== "string") {
        continue;
      }
      const { kty, alg, pub } = k;
      keys.set(
        k.kid,
        await crypto.subtle.importKey("jwk", { kty, alg, pub } as JsonWebKey, { name: "ML-DSA-65" }, false, ["verify"])
      );
    }
    this.#keys = keys;
  }

  async #refresh() {
    const response = await this.#fetch(this.#url, { redirect: "error", signal: AbortSignal.timeout(jwksTimeoutMs) });
    if (!response.ok) {
      throw new Error("fetching " + this.#url + ": " + response.status);
    }
    await this.#load((await response.json()) as Jwks);
    this.#fetchedAt = Date.now();
  }

  async #key(kid: string): Promise<CryptoKey | undefined> {
    if (this.#pinned) {
      if (this.#fetchedAt === 0) {
        await this.#load(this.#pinned);
        this.#fetchedAt = Date.now();
      }
      return this.#keys.get(kid);
    }
    const now = Date.now();
    const wanted = this.#fetchedAt === 0 || now - this.#fetchedAt > jwksMaxAgeMs || !this.#keys.has(kid);
    if (this.#fetching || (wanted && now - this.#triedAt > refetchAfterMs)) {
      if (!this.#fetching) {
        this.#triedAt = now;
        this.#fetching = this.#refresh()
          .then(() => void (this.#lastError = ""))
          .catch((e) => void (this.#lastError = e instanceof Error ? e.message : String(e)))
          .finally(() => (this.#fetching = undefined));
      }
      await this.#fetching;
    }
    // A copy that's merely old still serves, for a while; with none, nothing can be checked.
    if (this.#fetchedAt === 0 || Date.now() - this.#fetchedAt > jwksStaleMs) {
      throw new Error("couldn't fetch Prong's keys" + (this.#lastError ? ": " + this.#lastError : ""));
    }
    return this.#keys.get(kid);
  }

  /** verify checks one statement of type typ and returns its claims, or throws. */
  async verify<T>(token: unknown, typ: string): Promise<T> {
    if (typeof token !== "string" || token === "") {
      throw new Error("not signed");
    }
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new Error("not a compact JWS");
    }
    const [h, p, s] = parts as [string, string, string];
    let header: { alg?: unknown; kid?: unknown; typ?: unknown; crit?: unknown };
    try {
      header = JSON.parse(decoder.decode(b64(h)));
    } catch {
      throw new Error("its header isn't base64url JSON");
    }
    if (header.alg !== "ML-DSA-65" || header.typ !== typ || header.crit !== undefined || typeof header.kid !== "string") {
      throw new Error("not an ML-DSA-65 " + typ);
    }
    const key = await this.#key(header.kid);
    if (!key) {
      throw new Error("signed by key " + header.kid + ", which isn't Prong's");
    }
    if (!(await crypto.subtle.verify({ name: "ML-DSA-65" }, key, b64(s), encoder.encode(h + "." + p)))) {
      throw new Error("its signature doesn't match");
    }
    const claims = JSON.parse(decoder.decode(b64(p))) as { iss?: unknown };
    if (claims.iss !== this.issuer) {
      throw new Error("issued by " + String(claims.iss) + ", not " + this.issuer);
    }
    return claims as T;
  }
}

/** treeSha256 is the digest of a release's files, as a log entry's treeSha256 has it: empty for none. */
export async function treeSha256(files: { path: string; sha256: string }[]): Promise<string> {
  if (files.length === 0) {
    return "";
  }
  const sorted = files
    .map((f) => ({ key: encoder.encode(f.path), line: f.path + "\0" + f.sha256 + "\n" }))
    .sort((a, b) => {
      // As bytes, as Prong sorts them.
      for (let i = 0; i < Math.min(a.key.length, b.key.length); i++) {
        if (a.key[i] !== b.key[i]) {
          return a.key[i]! - b.key[i]!;
        }
      }
      return a.key.length - b.key.length;
    });
  return hex(await crypto.subtle.digest("SHA-256", encoder.encode(sorted.map((f) => f.line).join(""))));
}

type Removed = { reason: string } | undefined;

interface Signed {
  name: string;
  seq: number;
  version?: string;
  removed?: Removed;
  signature?: string;
}

// checkEntry checks the statement of one feed entry, update or content answer against what it says, and that it's
// past heldSeq (a removal is always after the release it removes; a selection's names the release that left).
async function checkEntry(v: Verifier, s: Signed, files: { path: string; sha256: string }[] | undefined, heldSeq?: number) {
  if (typeof s.name !== "string" || typeof s.seq !== "number") {
    throw new Error("an entry without a name and seq");
  }
  // A removal carries no files: files come only under a release's statement, which covers them.
  if (s.removed && files !== undefined) {
    throw new Error(`${s.name} ${s.seq} is a removal that came with files`);
  }
  if (s.removed?.reason === "notInSelection") {
    const c = await v.verify<SelectionClaims>(s.signature, typeSelection);
    if (c.name !== s.name || c.seq !== s.seq || c.reason !== "notInSelection") {
      throw new Error(`the signed claims are ${c.name} ${c.seq} leaving, not ${s.name} ${s.seq}`);
    }
    v.fresh(c);
    if (heldSeq !== undefined && c.seq < heldSeq) {
      throw new Error(`${s.name} left at ${c.seq}, before the ${heldSeq} held`);
    }
    return;
  }
  const c = await v.verify<EntryClaims>(s.signature, typeEntry);
  if (c.name !== s.name || c.seq !== s.seq) {
    throw new Error(`the signed claims are of ${c.name} ${c.seq}, not ${s.name} ${s.seq}`);
  }
  if (s.removed) {
    if (c.entry !== "removal" || c.reason !== s.removed.reason) {
      throw new Error(`${s.name} ${s.seq} is signed as a ${c.entry}${c.reason ? " (" + c.reason + ")" : ""}, not a ${s.removed.reason} removal`);
    }
    if (heldSeq !== undefined && c.seq <= heldSeq) {
      throw new Error(`${s.name}'s removal at ${c.seq} isn't past the ${heldSeq} held`);
    }
    return;
  }
  if (c.entry !== "release" || (s.version !== undefined && c.version !== s.version)) {
    throw new Error(`${s.name} ${s.seq} is signed as ${c.entry} ${c.version ?? ""}, not release ${s.version ?? ""}`);
  }
  if (heldSeq !== undefined && c.seq < heldSeq) {
    throw new Error(`${s.name}'s release ${c.seq} is before the ${heldSeq} held`);
  }
  if (files === undefined && heldSeq !== undefined && c.seq > heldSeq && c.treeSha256) {
    throw new Error(`${s.name}'s release ${c.seq} came without its files`);
  }
  if (files !== undefined) {
    if (!Array.isArray(files) || (await treeSha256(files)) !== (c.treeSha256 ?? "")) {
      throw new Error(`${s.name} ${s.seq}'s files aren't the ones signed`);
    }
    // The signature covers each file's digest, not its URL: fetch it by digest, from Prong, with the key.
    for (const f of files as { sha256: string; url?: string }[]) {
      if (f.url !== undefined && f.url !== "/v1/files/" + f.sha256) {
        // The URL itself stays out of the message, which hosts log: it may carry a token.
        throw new Error(`${s.name}'s file ${f.sha256} is to be fetched from elsewhere than by its digest`);
      }
    }
  }
}

/**
 * checkChosen checks that a signed plan connects each server where asked, or at its default where nothing was: a plan
 * signed for another of a server's choices is as genuine. One asked for by its installId is at the addresses that was
 * issued for, which the request needn't name.
 */
function checkChosen(plan: unknown, asked: unknown, byId: boolean) {
  type Server = { remote?: { url?: string }; choices?: { url: string; default?: boolean }[] };
  const wanted = new Map(Object.entries((asked ?? {}) as Record<string, string>));
  for (const [key, s] of Object.entries((plan as { servers?: Record<string, Server> }).servers ?? {})) {
    const want =
      wanted.get(key) ?? (byId ? undefined : s.choices?.find((c) => c.default)?.url);
    if (want !== undefined && s.remote?.url !== want) {
      throw new Error(`the signed plan connects server ${key} at another of its choices than was asked`);
    }
  }
}

/**
 * checkAnswer checks the signatures of an answer to one of the methods whose answers a host acts on, and returns the
 * answer with a plan and document from the signed claims. Other methods' answers pass as they are.
 */
export async function checkAnswer<T>(v: Verifier, method: string, request: unknown, answer: T): Promise<T> {
  const req = (request ?? {}) as Record<string, unknown>;
  const a = answer as Record<string, unknown>;
  try {
    switch (method) {
      case "plugins.Get": {
        const c = await v.verify<PlanClaims>(a.signature, typePlan);
        const plan = a.plan as { seq?: number; installId?: string };
        const host = typeof req.host === "string" && req.host !== "" ? req.host : "agent-plugins";
        v.fresh(c);
        if (c.asked !== req.name || c.host !== host || c.seq !== plan.seq || c.installId !== plan.installId ||
          (typeof req.seq === "number" && req.seq > 0 && c.seq !== req.seq) ||
          (typeof req.installId === "string" && req.installId !== "" && c.installId !== req.installId)) {
          throw new Error(`the signed plan is for ${c.name} ${c.seq} on ${c.host}, not what was asked`);
        }
        checkChosen(c.plan, req.servers, !!req.installId);
        // The signed plan and document, not the fields beside them.
        return { ...answer, plan: c.plan, document: c.document };
      }
      case "plugins.Content": {
        const c = a as unknown as Signed & { files: { path: string; sha256: string }[] };
        if (c.name !== req.name) {
          throw new Error(`the answer is for ${c.name}, not ${String(req.name)}: ask by the plugin's own name`);
        }
        if (!Array.isArray(c.files)) {
          throw new Error("the answer has no files");
        }
        if ((a as { removed?: unknown }).removed !== undefined) {
          throw new Error("content comes only from a release, not a removal");
        }
        // Not a release older than the one installed, which a cache could replay.
        const installed = typeof req.installedSeq === "number" && req.installedSeq > 0 ? req.installedSeq : undefined;
        await checkEntry(v, c, c.files, installed);
        return answer;
      }
      case "plugins.Updates": {
        const held = Array.isArray(req.plugins) ? (req.plugins as { name: string; seq: number }[]) : [];
        const updates = (a.plugins ?? []) as (Signed & { files?: { path: string; sha256: string }[] })[];
        if (updates.length !== held.length) {
          throw new Error(`${updates.length} answers for ${held.length} plugins asked about`);
        }
        for (const [i, u] of updates.entries()) {
          // In the order asked, each by the name asked: ask by the plugin's own name, not an alias.
          if (u.name !== held[i]!.name) {
            throw new Error(`answer ${i} is for ${u.name}, not ${held[i]!.name}`);
          }
          await checkEntry(v, u, u.files, held[i]!.seq);
        }
        return answer;
      }
      case "plugins.Changes": {
        const entries = (a.entries ?? []) as (Signed & { card?: { version: string } })[];
        for (const e of entries) {
          await checkEntry(v, { ...e, version: e.card?.version }, undefined);
        }
        return answer;
      }
    }
  } catch (e) {
    throw new SignatureError(method, e instanceof Error ? e.message : String(e));
  }
  return answer;
}
