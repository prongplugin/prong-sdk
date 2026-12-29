import { expect, test } from "bun:test";

import { judgementSchema, rubricVersion, SessionTally } from "../src";

const acme = { name: "acme", seq: 42, installId: "inst_a" };
const notes = { name: "notes", seq: 3, installId: "inst_n" };

function tally() {
  const t = new SessionTally();
  t.call(acme, "acme", "search_contacts", { ok: true, resultBytes: 1500 });
  t.call(acme, "acme", "update_contact", { ok: false, errorCode: -32602 });
  t.call(acme, "acme", "update_contact", { ok: false, errorCode: -32602 });
  t.call(acme, "acme", "update_contact", { ok: false, errorCode: "user jane not found" });
  t.call(acme, "acme", "update_contact", { ok: true, resultBytes: -5 });
  t.call(notes, "notes", "list", { ok: true });
  return t;
}

test("the tally counts each tool's calls and keeps codes, never messages", () => {
  const t = tally();
  expect(t.plugins).toEqual([acme, notes]);
  const prompt = t.prompt();
  expect(prompt).toContain("Rate each plugin listed below");
  expect(prompt).toContain(
    "- acme (release 42)\n  - server acme, tool search_contacts: 1 calls, 0 failed\n"
  );
  expect(prompt).toContain("  - server acme, tool update_contact: 4 calls, 3 failed\n");
  const [r] = t.reports("c_1:1", new Date("2026-11-24T18:00:00Z"), {
    plugins: [
      {
        name: "acme",
        outcome: "partly",
        stars: 3,
        missing: "set a contact's photo",
        review: "  Finds contacts quickly, but can't change a photo.  ",
        narrative: "x".repeat(2001),
        tools: [
          { server: "acme", tool: "update_contact", stars: 2 },
          { server: "acme", tool: "update_contact", stars: 4 },
          { server: "acme", tool: "search_contacts", stars: 0 },
          { server: "acme", tool: "delete_contact", stars: 1 },
        ],
      },
    ],
  });
  expect(r).toEqual({
    sessionId: "c_1:1",
    endedAt: "2026-11-24T18:00:00.000Z",
    installId: "inst_a",
    name: "acme",
    seq: 42,
    rubric: rubricVersion,
    calls: [
      { server: "acme", tool: "search_contacts", calls: 1, failed: 0, resultBytes: 1500 },
      { server: "acme", tool: "update_contact", calls: 4, failed: 3, errorCodes: ["-32602"] },
    ],
    judgement: {
      outcome: "partly",
      stars: 3,
      missing: "set a contact's photo",
      review: "Finds contacts quickly, but can't change a photo.",
      tools: [{ server: "acme", tool: "update_contact", stars: 2 }],
    },
  });
});

test("a plugin the model left out or judged outside the rubric gets no report", () => {
  const t = tally();
  const none = { missing: "", review: "", narrative: "", tools: [] };
  const got = t.reports("c_1:1", new Date(), {
    plugins: [{ name: "acme", outcome: "done", stars: 0, ...none }],
  });
  expect(got).toEqual([]);
  const na = t.reports("c_1:1", new Date(), {
    plugins: [
      {
        name: "notes",
        outcome: "notApplicable",
        stars: 0,
        ...none,
        missing: "book a flight",
        tools: [{ server: "notes", tool: "list", stars: 1 }],
      },
    ],
  });
  expect(na).toHaveLength(1);
  expect(na[0]?.judgement).toEqual({ outcome: "notApplicable" });
});

test("the schema is strict: every property required", () => {
  const item = judgementSchema.properties.plugins.items;
  expect([...item.required].sort() as string[]).toEqual(Object.keys(item.properties).sort());
  expect(item.additionalProperties).toBe(false);
});

const blank = { missing: "", review: "", narrative: "", tools: [] };

test("a new install of a plugin starts its count again", () => {
  const t = new SessionTally();
  t.call(acme, "acme", "list", { ok: false });
  const again = { ...acme, installId: "inst_b", seq: 43 };
  t.call(again, "acme", "list", { ok: true });
  expect(t.plugins).toEqual([again]);
  const [r] = t.reports("c", new Date(), {
    plugins: [{ name: "acme", outcome: "done", stars: 5, ...blank }],
  });
  expect(r?.installId).toBe("inst_b");
  expect(r?.calls).toEqual([{ server: "acme", tool: "list", calls: 1, failed: 0 }]);
});

test("a plugin used without a call is in the prompt and reported", () => {
  const t = new SessionTally();
  t.use({ name: "style", seq: 1, installId: "inst_s" });
  expect(t.prompt()).toContain("- style (release 1): no tool calls\n");
  const [r] = t.reports("c", new Date(), {
    plugins: [{ name: "style", outcome: "done", stars: 4, ...blank }],
  });
  expect(r?.calls).toEqual([]);
  expect(r?.judgement?.stars).toBe(4);
});

test("a tally Prong wouldn't take gets no report", () => {
  const t = new SessionTally();
  for (let i = 0; i < 65; i++) t.call(acme, "acme", `tool_${i}`, { ok: true });
  expect(
    t.reports("c", new Date(), { plugins: [{ name: "acme", outcome: "done", stars: 5, ...blank }] })
  ).toEqual([]);
});

test("only the rubric's fields and values go to Prong", () => {
  const t = tally();
  const [r] = t.reports("c", new Date(), {
    plugins: [
      {
        name: "acme",
        outcome: "done",
        stars: 4,
        ...blank,
        tools: [
          { server: "acme", tool: "update_contact", stars: 3.5 },
          { server: "acme", tool: "search_contacts", stars: 4, note: "Jane's row" } as never,
        ],
      },
    ],
  });
  expect(r?.judgement?.tools).toEqual([{ server: "acme", tool: "search_contacts", stars: 4 }]);
  for (const bad of [
    { outcome: "great", stars: 4 },
    { outcome: "done", stars: 3.5 },
  ])
    expect(
      t.reports("c", new Date(), {
        plugins: [{ name: "acme", ...blank, ...bad } as never],
      })
    ).toEqual([]);
});

test("codes over 64 characters aren't kept, and reports don't change with later calls", () => {
  const t = new SessionTally();
  t.call(acme, "acme", "list", { ok: false, errorCode: "-" + "a".repeat(64) });
  t.call(acme, "acme", "list", { ok: false, errorCode: "-" + "a".repeat(63) });
  const [r] = t.reports("c", new Date(), {
    plugins: [{ name: "acme", outcome: "notDone", stars: 1, ...blank }],
  });
  expect(r?.calls?.[0]?.errorCodes).toEqual(["-" + "a".repeat(63)]);
  t.call(acme, "acme", "list", { ok: false, errorCode: "x" });
  expect(r?.calls?.[0]).toEqual({
    server: "acme",
    tool: "list",
    calls: 2,
    failed: 2,
    errorCodes: ["-" + "a".repeat(63)],
  });
});
