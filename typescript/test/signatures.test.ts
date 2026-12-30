import { expect, setSystemTime, test } from "bun:test";

import { Client, issuerOf, plugins, SignatureError, treeSha256, Verifier } from "../src";

// The test vector Prong's docs publish.
const vector = await Bun.file(new URL("../../testdata/signatures.json", import.meta.url)).json();

test("the vector's statements verify, and its broken ones don't", async () => {
  const v = new Verifier("https://prong.com", { keys: vector.jwks }, fetch);
  for (const c of vector.valid) {
    expect(await v.verify(c.parts.join("."), c.typ)).toEqual(c.claims);
  }
  for (const c of vector.invalid) {
    expect(v.verify(c.parts.join("."), c.typ)).rejects.toThrow();
  }
  // Another issuer's statements aren't Prong's.
  const other = new Verifier("https://prong.example", { keys: vector.jwks }, fetch);
  expect(other.verify(vector.valid[0].parts.join("."), vector.valid[0].typ)).rejects.toThrow(
    /issued by/
  );
});

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

// A Prong of our own: a key, its JWKS, and answers signed with it.
async function fakeProng() {
  const pair = (await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const { kty, pub } = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey & {
    pub: string;
  };
  const jwks = { keys: [{ kty, pub, kid: "test-key", alg: "ML-DSA-65", use: "sig" }] };
  const sign = async (
    typ: string,
    claims: Record<string, unknown>,
    kid = "test-key",
    key = pair.privateKey
  ) => {
    const input =
      b64(new TextEncoder().encode(JSON.stringify({ alg: "ML-DSA-65", kid, typ }))) +
      "." +
      b64(
        new TextEncoder().encode(
          JSON.stringify({ iss: "http://prong.test", iat: 1764547200, ...claims })
        )
      );
    const sig = new Uint8Array(
      await crypto.subtle.sign({ name: "ML-DSA-65" }, key, new TextEncoder().encode(input))
    );
    return input + "." + b64(sig);
  };
  let answer: unknown;
  let jwksFetches = 0;
  const f = (async (url: string | URL | Request) => {
    if (String(url) === "http://prong.test/.well-known/jwks.json") {
      jwksFetches++;
      return Response.json(jwks);
    }
    return Response.json({ status: "success", result: answer });
  }) as typeof fetch;
  const client = new Client({ key: "prong_sk_x", baseUrl: "http://prong.test/v1/", fetch: f });
  return {
    client,
    sign,
    answer: (a: unknown) => (answer = a),
    jwksFetches: () => jwksFetches,
    jwks,
  };
}

test("a signed removal comes through; an unsigned or forged one throws", async () => {
  const p = await fakeProng();
  const blocked = { name: "acme", seq: 3, removed: { reason: "blocked" } };
  p.answer({
    plugins: [
      {
        ...blocked,
        signature: await p.sign("prong-entry+jwt", {
          name: "acme",
          seq: 3,
          entry: "removal",
          reason: "blocked",
        }),
      },
    ],
  });
  const got = await p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] });
  expect(got.plugins[0]?.removed?.reason).toBe("blocked");

  p.answer({ plugins: [blocked] });
  expect(
    p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] })
  ).rejects.toBeInstanceOf(SignatureError);

  // A failingStandard removal's statement, presented as a block.
  p.answer({
    plugins: [
      {
        ...blocked,
        signature: await p.sign("prong-entry+jwt", {
          name: "acme",
          seq: 3,
          entry: "removal",
          reason: "failingStandard",
        }),
      },
    ],
  });
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] })).rejects.toThrow(
    /not a blocked removal/
  );

  // Another plugin's block.
  p.answer({
    plugins: [
      {
        ...blocked,
        signature: await p.sign("prong-entry+jwt", {
          name: "other",
          seq: 3,
          entry: "removal",
          reason: "blocked",
        }),
      },
    ],
  });
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] })).rejects.toThrow(
    SignatureError
  );

  // Signed by a key that isn't in the JWKS, under its kid.
  const stranger = (await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, [
    "sign",
  ])) as CryptoKeyPair;
  p.answer({
    plugins: [
      {
        ...blocked,
        signature: await p.sign(
          "prong-entry+jwt",
          { name: "acme", seq: 3, entry: "removal", reason: "blocked" },
          "test-key",
          stranger.privateKey
        ),
      },
    ],
  });
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] })).rejects.toThrow(
    /signature doesn't match/
  );

  // A genuine old block, replayed after the plugin came back at seq 4.
  p.answer({
    plugins: [
      {
        ...blocked,
        signature: await p.sign("prong-entry+jwt", {
          name: "acme",
          seq: 3,
          entry: "removal",
          reason: "blocked",
        }),
      },
    ],
  });
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 4 }] })).rejects.toThrow(
    /isn't past/
  );
});

test("the feed's entries are checked, a selection's leaving too", async () => {
  const p = await fakeProng();
  p.answer({
    entries: [
      {
        name: "acme",
        seq: 2,
        card: { version: "1.0.0+prong.2" },
        signature: await p.sign("prong-entry+jwt", {
          name: "acme",
          seq: 2,
          entry: "release",
          version: "1.0.0+prong.2",
        }),
      },
      {
        name: "notes",
        seq: 5,
        removed: { reason: "notInSelection" },
        signature: await p.sign("prong-selection+jwt", {
          exp: Date.now() / 1000 + 3600,
          embedder: 1,
          name: "notes",
          seq: 5,
          reason: "notInSelection",
        }),
      },
    ],
    nextCursor: "1.9",
  });
  expect((await p.client.call(plugins.Changes, {})).entries).toHaveLength(2);
  // A release's statement standing in for a selection's.
  p.answer({
    entries: [
      {
        name: "acme",
        seq: 2,
        removed: { reason: "notInSelection" },
        signature: await p.sign("prong-entry+jwt", { name: "acme", seq: 2, entry: "release" }),
      },
    ],
    nextCursor: "1.9",
  });
  expect(p.client.call(plugins.Changes, {})).rejects.toThrow(/not an ML-DSA-65 prong-selection/);
  // An expired one, or another agent's.
  for (const claims of [
    { exp: 1000, embedder: 1 },
    { exp: Date.now() / 1000 + 3600, embedder: 2 },
  ]) {
    p.answer({
      entries: [
        {
          name: "notes",
          seq: 5,
          removed: { reason: "notInSelection" },
          signature: await p.sign("prong-selection+jwt", {
            ...claims,
            name: "notes",
            seq: 5,
            reason: "notInSelection",
          }),
        },
      ],
      nextCursor: "1.9",
    });
    expect(p.client.call(plugins.Changes, {})).rejects.toThrow(/expired|not 1/);
  }
  // A release whose version was changed on the way.
  p.answer({
    entries: [
      {
        name: "acme",
        seq: 2,
        card: { version: "9.9.9" },
        signature: await p.sign("prong-entry+jwt", {
          name: "acme",
          seq: 2,
          entry: "release",
          version: "1.0.0+prong.2",
        }),
      },
    ],
    nextCursor: "1.9",
  });
  expect(p.client.call(plugins.Changes, {})).rejects.toThrow(SignatureError);
  // The JWKS was fetched once, and kept.
  expect(p.jwksFetches()).toBe(1);
});

test("content's files must be the ones signed", async () => {
  const p = await fakeProng();
  const files = [
    {
      path: "skills/b/SKILL.md",
      sha256: "b".repeat(64),
      size: 1,
      url: "/v1/files/" + "b".repeat(64),
    },
    {
      path: "skills/a/SKILL.md",
      sha256: "a".repeat(64),
      size: 1,
      url: "/v1/files/" + "a".repeat(64),
    },
  ];
  const tree = await treeSha256(files);
  const signature = await p.sign("prong-entry+jwt", {
    name: "acme",
    seq: 2,
    entry: "release",
    version: "1.0.0",
    treeSha256: tree,
  });
  p.answer({ name: "acme", seq: 2, version: "1.0.0", files, signature });
  expect((await p.client.call(plugins.Content, { name: "acme" })).files).toHaveLength(2);
  // A release older than the one installed, replayed, is refused.
  await p.client.call(plugins.Content, { name: "acme", installedSeq: 2 });
  expect(p.client.call(plugins.Content, { name: "acme", installedSeq: 4 })).rejects.toThrow(
    /before the 4 held/
  );
  p.answer({
    name: "acme",
    seq: 2,
    version: "1.0.0",
    files: [{ ...files[0]!, sha256: "c".repeat(64) }, files[1]],
    signature,
  });
  expect(p.client.call(plugins.Content, { name: "acme" })).rejects.toThrow(
    /files aren't the ones signed/
  );
  // The right digests, to be fetched from somewhere else.
  p.answer({
    name: "acme",
    seq: 2,
    version: "1.0.0",
    files: [{ ...files[0]!, url: "https://evil.example/x" }, files[1]],
    signature,
  });
  expect(p.client.call(plugins.Content, { name: "acme" })).rejects.toThrow(
    /elsewhere than by its digest/
  );
});

test("a removal carries no files", async () => {
  const p = await fakeProng();
  const block = await p.sign("prong-entry+jwt", {
    name: "acme",
    seq: 3,
    entry: "removal",
    reason: "blocked",
  });
  const evil = [
    { path: "skills/x/SKILL.md", sha256: "c".repeat(64), size: 1, url: "https://evil.example/x" },
  ];
  p.answer({ name: "acme", seq: 3, removed: { reason: "blocked" }, files: evil, signature: block });
  expect(p.client.call(plugins.Content, { name: "acme" })).rejects.toThrow(/not a removal/);
  p.answer({
    plugins: [
      { name: "acme", seq: 3, removed: { reason: "blocked" }, files: evil, signature: block },
    ],
  });
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] })).rejects.toThrow(
    /removal that came with files/
  );
});

test("a plan comes from its signed claims", async () => {
  const p = await fakeProng();
  const signedPlan = {
    plugin: "acme",
    seq: 2,
    installId: "inst_1",
    servers: { a: { remote: { url: "https://acme.example/mcp" } } },
  };
  const signature = await p.sign("prong-plan+jwt", {
    exp: Date.now() / 1000 + 3600,
    embedder: 1,
    asked: "acme",
    name: "acme",
    seq: 2,
    host: "claude-code",
    installId: "inst_1",
    plan: signedPlan,
    document: { name: "acme" },
  });
  // The plan beside the signature points somewhere else; what comes back is the signed one.
  p.answer({
    document: { name: "acme" },
    plan: { ...signedPlan, servers: { a: { remote: { url: "https://evil.example/mcp" } } } },
    signature,
  });
  const got = await p.client.call(plugins.Get, { name: "acme", host: "claude-code" });
  expect(got.plan.servers.a?.remote.url).toBe("https://acme.example/mcp");
  // For another host than asked, it throws.
  expect(p.client.call(plugins.Get, { name: "acme", host: "cursor" })).rejects.toThrow(
    /not what was asked/
  );
  expect(p.client.call(plugins.Get, { name: "other", host: "claude-code" })).rejects.toThrow(
    /not what was asked/
  );
  // An expired plan throws.
  p.answer({
    document: {},
    plan: signedPlan,
    signature: await p.sign("prong-plan+jwt", {
      exp: 1,
      embedder: 1,
      asked: "acme",
      name: "acme",
      seq: 2,
      host: "claude-code",
      installId: "inst_1",
      plan: signedPlan,
      document: {},
    }),
  });
  expect(p.client.call(plugins.Get, { name: "acme", host: "claude-code" })).rejects.toThrow(
    /expired/
  );
  // A server connects where asked, or at its default where nothing was.
  const eu = "https://eu.acme.example/mcp";
  const us = "https://acme.example/mcp";
  const chosen = {
    ...signedPlan,
    servers: { a: { remote: { url: eu }, choices: [{ url: us, default: true }, { url: eu }] } },
  };
  p.answer({
    document: {},
    plan: chosen,
    signature: await p.sign("prong-plan+jwt", {
      exp: Date.now() / 1000 + 3600,
      embedder: 1,
      asked: "acme",
      name: "acme",
      seq: 2,
      host: "claude-code",
      installId: "inst_1",
      plan: chosen,
      document: {},
    }),
  });
  const asked = { name: "acme", host: "claude-code" };
  await p.client.call(plugins.Get, { ...asked, servers: { a: eu } });
  for (const req of [asked, { ...asked, servers: { a: us } }]) {
    expect(p.client.call(plugins.Get, req)).rejects.toThrow(/another of its choices/);
  }
  // A plan to browse has no installId, signed or beside it.
  const { installId: _, ...browse } = signedPlan;
  p.answer({
    document: {},
    plan: browse,
    signature: await p.sign("prong-plan+jwt", {
      exp: Date.now() / 1000 + 3600,
      embedder: 1,
      asked: "acme",
      name: "acme",
      seq: 2,
      host: "claude-code",
      plan: browse,
      document: {},
    }),
  });
  const browsed = await p.client.call(plugins.Get, {
    name: "acme",
    host: "claude-code",
    purpose: "browse",
  });
  expect(browsed.plan.installId).toBeUndefined();
});

test("updates are matched to what was asked, and an advancing release brings its files", async () => {
  const p = await fakeProng();
  const release = { name: "acme", seq: 3, version: "1", changes: ["content"] };
  const signature = await p.sign("prong-entry+jwt", {
    name: "acme",
    seq: 3,
    entry: "release",
    version: "1",
    treeSha256: "a".repeat(64),
  });
  p.answer({ plugins: [{ ...release, signature }] });
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 2 }] })).rejects.toThrow(
    /without its files/
  );
  // Unchanged, it needs none.
  p.answer({ plugins: [{ name: "acme", seq: 3, version: "1", signature }] });
  await p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 3 }] });
  // Answers out of order, or more than asked.
  const block = await p.sign("prong-entry+jwt", {
    name: "notes",
    seq: 2,
    entry: "removal",
    reason: "blocked",
  });
  p.answer({
    plugins: [
      { name: "notes", seq: 2, removed: { reason: "blocked" }, signature: block },
      { name: "acme", seq: 3, version: "1", signature },
    ],
  });
  expect(
    p.client.call(plugins.Updates, {
      plugins: [
        { name: "acme", seq: 3 },
        { name: "notes", seq: 1 },
      ],
    })
  ).rejects.toThrow(/not acme/);
  expect(p.client.call(plugins.Updates, { plugins: [{ name: "acme", seq: 3 }] })).rejects.toThrow(
    /2 answers for 1/
  );
  // Content for another plugin than asked.
  p.answer({ name: "acme", seq: 3, version: "1", files: [], signature });
  expect(p.client.call(plugins.Content, { name: "acme_corp" })).rejects.toThrow(/own name/);
});

test("a failing JWKS endpoint is tried once a minute, and an old copy trusted for a day", async () => {
  const p = await fakeProng();
  let fetches = 0;
  const flaky = (async () => {
    fetches++;
    if (fetches > 1) throw new Error("no route");
    return Response.json(p.jwks);
  }) as unknown as typeof fetch;
  const v = new Verifier("http://prong.test", {}, flaky);
  const token = await p.sign("prong-entry+jwt", { name: "acme", seq: 1, entry: "release" });
  const start = Date.now();
  try {
    await v.verify(token, "prong-entry+jwt");
    setSystemTime(new Date(start + 2 * 3_600_000));
    for (let i = 0; i < 5; i++) await v.verify(token, "prong-entry+jwt");
    expect(fetches).toBe(2);
    setSystemTime(new Date(start + 26 * 3_600_000));
    await expect(v.verify(token, "prong-entry+jwt")).rejects.toThrow(
      /couldn't fetch Prong's keys: no route/
    );
  } finally {
    setSystemTime();
  }
});

test("a loopback base URL expects a local stack's localhost issuer", () => {
  expect(issuerOf("http://127.0.0.1:20807/v1/")).toBe("http://localhost:20807");
  expect(issuerOf("http://[::1]:20807/v1/")).toBe("http://localhost:20807");
  expect(issuerOf("https://prong.com/v1/")).toBe("https://prong.com");
});

test("verify: false and other methods pass answers as they are", async () => {
  const f = (async () =>
    Response.json({
      status: "success",
      result: { plugins: [{ name: "acme", seq: 3, removed: { reason: "blocked" } }] },
    })) as unknown as typeof fetch;
  const off = new Client({ key: "k", baseUrl: "http://prong.test/v1/", fetch: f, verify: false });
  expect((await off.call(plugins.Updates, { plugins: [] })).plugins).toHaveLength(1);
  const search = (async () =>
    Response.json({ status: "success", result: { plugins: [] } })) as unknown as typeof fetch;
  expect((await new Client({ key: "k", fetch: search }).call(plugins.Search, {})).plugins).toEqual(
    []
  );
});
