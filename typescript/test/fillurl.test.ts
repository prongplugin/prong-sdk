import { expect, test } from "bun:test";

import vectors from "../../testdata/fillurl.json";
import { fillUrl, type plan, UrlPolicyError } from "../src";

type Case = { server: string; values: Record<string, string>; url?: string; error?: string };

test("fillUrl agrees with Go's plan.FillURL on the shared vectors", () => {
  const p = vectors.plan as unknown as Pick<plan.Plan, "servers" | "inputs">;
  for (const c of vectors.cases as Case[]) {
    if (c.url !== undefined) {
      expect(fillUrl(p, c.server, c.values)).toBe(c.url);
      continue;
    }
    let thrown: unknown;
    try {
      fillUrl(p, c.server, c.values);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(UrlPolicyError);
    const message = (thrown as Error).message;
    expect(message).toContain(c.error!);
    for (const v of Object.values(c.values)) if (v) expect(message).not.toContain(v);
  }
});
