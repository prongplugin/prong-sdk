// Filling in the URL of a server at an address each customer gives (their own instance, account or region) and holding
// it to the plan's URL policy, as an installer on a host profile with checksUrlPolicy must before its host connects.
// Not generated.

import type { Input, Plan } from "./plan.js";

const inputRef = /\$\{input\.([A-Za-z_][A-Za-z0-9_]*)\}/g;
// What a URL parser would drop or read differently from the next one: the host checked must be the host connected to.
const unsafe = /[\x00-\x20\x7f\\]/;

/** UrlPolicyError is a server URL that can't be filled in as its plan says. It names inputs, never values, which may be secret. */
export class UrlPolicyError extends Error {
  override name = "UrlPolicyError";
}

/**
 * fillUrl is a plan's server URL filled in with the values given for its inputs, by key (a missing one takes its
 * input's default), and checked as an installer must check it before its host connects: each value is one of its
 * input's choices and matches its pattern, and the filled URL is https, with its host on the server's domains where the
 * host is an input. It throws UrlPolicyError otherwise.
 *
 *   const url = fillUrl(plan, "acme", { region: "eu" });
 */
export function fillUrl(
  plan: Pick<Plan, "servers" | "inputs">,
  server: string,
  values: Record<string, string>
): string {
  const srv = Object.hasOwn(plan.servers ?? {}, server) ? plan.servers[server] : undefined;
  if (!srv) throw new UrlPolicyError(`the plan has no server ${server}`);
  const raw = srv.remote.url;
  const inputs = plan.inputs ?? {};
  const errors: string[] = [];
  const filled = raw.replace(inputRef, (_, k: string) => {
    const input = Object.hasOwn(inputs, k) ? inputs[k] : undefined;
    if (!input) {
      errors.push(`input ${k} isn't in the plan`);
      return "";
    }
    const v = Object.hasOwn(values, k) ? values[k]! : defaultOf(input);
    if (v === "") errors.push(`input ${k} has no value`);
    else if (input.choices?.length && !input.choices.includes(v)) errors.push(`input ${k} isn't one of its choices`);
    else if (input.pattern && !matches(input.pattern, v)) errors.push(`input ${k} doesn't match its pattern`);
    return v;
  });
  if (errors.length) throw new UrlPolicyError(errors.join("\n"));
  const url = https(filled);
  if (!url) throw new UrlPolicyError(`server ${server}'s filled URL isn't an https URL`);
  const domains = srv.remote.domains ?? [];
  if (hostInputs(raw).length && !onDomains(url.hostname, domains))
    throw new UrlPolicyError(`server ${server}'s filled URL is on none of ${domains.join(", ")}`);
  return filled;
}

/**
 * hostInputs are the inputs a server URL's host refers to, which whoever fills the URL holds to its domains: none for a
 * URL with a fixed host.
 */
export function hostInputs(url: string): string[] {
  const leading = /^\$\{input\.([A-Za-z_][A-Za-z0-9_]*)\}/.exec(url);
  if (leading) return [leading[1]!];
  const scheme = "https://";
  if (url.slice(0, scheme.length).toLowerCase() !== scheme) return [];
  const host = url.slice(scheme.length).split(/[/?#]/, 1)[0]!;
  return [...host.matchAll(inputRef)].map((m) => m[1]!);
}

function defaultOf(input: Input): string {
  const d: unknown = input.default;
  if (d === undefined || d === null) return "";
  // A number's or a boolean's default goes in as its JSON (42, false); a string's without its quotes.
  return typeof d === "string" ? d : JSON.stringify(d);
}

// The pattern is compiled alone first: one that doesn't, such as "a)|(b", could otherwise close the anchoring group
// around it and match unanchored.
function matches(pattern: string, v: string): boolean {
  try {
    const js = fromRe2(pattern);
    new RegExp(js, "u");
    return new RegExp(`^(?:${js})$`, "u").test(v);
  } catch {
    return false;
  }
}

// fromRe2 is a plan's RE2 pattern, as Go's regexp prints it or a developer writes it, in JavaScript's syntax: \A, \z,
// \x{...} and \Q...\E have no spelling of their own there. \A and \z are lookarounds so that a multi-line group
// around them doesn't turn them into line anchors.
function fromRe2(pattern: string): string {
  let out = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]!;
    if (c !== "\\" || i + 1 === pattern.length) {
      out += c;
      continue;
    }
    const e = pattern[i + 1]!;
    const close = pattern.indexOf("}", i + 3);
    if (e === "A") out += "(?<![\\s\\S])";
    else if (e === "z") out += "(?![\\s\\S])";
    else if (e === "x" && pattern[i + 2] === "{" && close > 0) {
      out += `\\u{${pattern.slice(i + 3, close)}}`;
      i = close;
      continue;
    } else if (e === "Q") {
      let end = pattern.indexOf("\\E", i + 2);
      if (end < 0) end = pattern.length;
      out += pattern.slice(i + 2, end).replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");
      i = end + 1;
      continue;
    } else out += c + e;
    i++;
  }
  return out;
}

function https(filled: string): URL | undefined {
  if (unsafe.test(filled)) return undefined;
  let url: URL;
  try {
    url = new URL(filled);
  } catch {
    return undefined;
  }
  const authority = filled.slice(filled.indexOf("//") + 2).split(/[/?#]/, 1)[0]!;
  if (url.protocol !== "https:" || !url.hostname || authority.includes("@")) return undefined;
  return url;
}

function onDomains(host: string, domains: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return domains.some((d) => h === d || h.endsWith(`.${d}`));
}
