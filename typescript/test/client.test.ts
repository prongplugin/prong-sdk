import { expect, test } from "bun:test";

import { Client, plugins, RpcError } from "../src";

// A fetch that answers as Prong would, and remembers what it was asked.
function fake(status: number, body: unknown) {
  const calls: { url: string; init: RequestInit }[] = [];
  const f = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  return { f, calls };
}

test("a call posts the request with the key and returns the result", async () => {
  const { f, calls } = fake(200, { status: "success", result: { plugins: [], nextCursor: "" } });
  const client = new Client({
    key: "prong_test_abc",
    baseUrl: "http://localhost:1234/v1",
    fetch: f,
  });
  const got = await client.call(plugins.Search, { query: "notes" });
  expect(got.plugins).toEqual([]);
  expect(calls[0]?.url).toBe("http://localhost:1234/v1/plugins.Search");
  expect((calls[0]?.init.headers as Record<string, string>).Authorization).toBe(
    "Bearer prong_test_abc"
  );
  expect(calls[0]?.init.body).toBe(JSON.stringify({ query: "notes" }));
  // A redirect isn't followed, so the key never goes elsewhere.
  expect(calls[0]?.init.redirect).toBe("error");
});

test("Prong's error becomes an RpcError with its reason", async () => {
  const { f } = fake(404, {
    status: "error",
    error: {
      message: 'Prong has no plugin "x".',
      origin: "client",
      metadata: { reason: "notFound" },
    },
  });
  const client = new Client({ key: "k", fetch: f });
  const err = await client.call(plugins.Get, { name: "x" }).catch((e: unknown) => e);
  expect(err).toBeInstanceOf(RpcError);
  expect((err as RpcError).reason).toBe("notFound");
  expect((err as RpcError).status).toBe(404);
});

test("an answer that isn't Prong's envelope is unavailable", async () => {
  const { f } = fake(502, { message: "Bad Gateway" });
  const err = await new Client({ key: "k", fetch: f })
    .call(plugins.Search, {})
    .catch((e: unknown) => e);
  expect((err as RpcError).reason).toBe("unavailable");
});
