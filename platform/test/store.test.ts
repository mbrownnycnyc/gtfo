import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemoryStore, LokiStore, ElasticStore, createStore, type TelemetryRecord } from "../src/telemetry/store.ts";

function rec(overrides?: Partial<TelemetryRecord>): TelemetryRecord {
  return {
    ts: new Date().toISOString(),
    client: "10.0.0.1",
    event: "test",
    component: "test",
    labels: {},
    data: {},
    ...overrides,
  };
}

describe("MemoryStore", () => {
  it("push and query", async () => {
    const store = new MemoryStore();
    await store.push([rec({ event: "a" }), rec({ event: "b" })]);
    const { records, total } = await store.query({});
    assert.equal(total, 2);
    assert.equal(records.length, 2);
  });

  it("filters by client", async () => {
    const store = new MemoryStore();
    await store.push([rec({ client: "10.0.0.1" }), rec({ client: "10.0.0.2" })]);
    const { records } = await store.query({ client: "10.0.0.1" });
    assert.equal(records.length, 1);
    assert.equal(records[0].client, "10.0.0.1");
  });

  it("filters by engagement", async () => {
    const store = new MemoryStore();
    await store.push([rec({ engagement: "eng-1" }), rec({ engagement: "eng-2" })]);
    const { records } = await store.query({ engagement: "eng-1" });
    assert.equal(records.length, 1);
  });

  it("filters by time range", async () => {
    const store = new MemoryStore();
    await store.push([
      rec({ ts: "2026-12-13T10:00:00Z" }),
      rec({ ts: "2026-12-13T11:00:00Z" }),
      rec({ ts: "2026-12-13T12:00:00Z" }),
    ]);
    const { records } = await store.query({ since: "2026-12-13T10:30:00Z", until: "2026-12-13T11:30:00Z" });
    assert.equal(records.length, 1);
    assert.equal(records[0].ts, "2026-12-13T11:00:00Z");
  });

  it("respects limit", async () => {
    const store = new MemoryStore();
    await store.push([rec({ event: "1" }), rec({ event: "2" }), rec({ event: "3" })]);
    const { records, total } = await store.query({ limit: 2 });
    assert.equal(records.length, 2);
    assert.equal(total, 3);
  });

  it("countMatches counts", async () => {
    const store = new MemoryStore();
    await store.push([rec({ client: "a" }), rec({ client: "a" }), rec({ client: "b" })]);
    const count = await store.countMatches({ client: "a" });
    assert.equal(count, 2);
  });

  it("health reports ok", async () => {
    const store = new MemoryStore();
    const h = await store.health();
    assert.equal(h.ok, true);
    assert.equal(h.backend, "memory");
  });
});

describe("createStore", () => {
  it("defaults to MemoryStore", () => {
    const store = createStore();
    assert.ok(store instanceof MemoryStore);
  });

  it("memory backend explicit", () => {
    const store = createStore("memory");
    assert.ok(store instanceof MemoryStore);
  });

  it("unknown backend throws", () => {
    assert.throws(() => createStore("redis"), /Unknown/);
  });
});

describe("LokiStore", () => {
  it("pushes streams, queries records, and checks health", async () => {
    const pushed: unknown[] = [];
    const sample = rec({ client: "10.0.0.5", engagement: "lab", stage: "watch" });
    const mockFetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith("/loki/api/v1/push")) {
        pushed.push(JSON.parse(String(init?.body ?? "{}")));
        return new Response(null, { status: 204 });
      }
      if (url.includes("/loki/api/v1/query_range")) {
        return new Response(JSON.stringify({
          data: { result: [{ values: [["1700000000000000000", JSON.stringify(sample)]] }] },
        }), { status: 200 });
      }
      if (url.endsWith("/ready")) {
        return new Response("ready", { status: 200 });
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;

    const store = new LokiStore("http://127.0.0.1:3100", mockFetch);
    await store.push([sample]);
    assert.equal(pushed.length, 1);
    const body = pushed[0] as { streams: { stream: Record<string, string> }[] };
    assert.equal(body.streams[0].stream.service, "gtfo");
    assert.equal(body.streams[0].stream.engagement, "lab");

    const q = await store.query({ client: "10.0.0.5", engagement: "lab" });
    assert.equal(q.records.length, 1);
    assert.equal(q.records[0].client, "10.0.0.5");

    const h = await store.health();
    assert.equal(h.ok, true);
    assert.equal(h.backend, "loki");
  });
});

describe("ElasticStore", () => {
  it("bulks ECS documents, searches records, and checks cluster health", async () => {
    let bulkBody = "";
    const sample = rec({ client: "10.0.0.6", engagement: "lab" });
    const mockFetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith("/_bulk")) {
        bulkBody = String(init?.body ?? "");
        return new Response(JSON.stringify({ errors: false }), { status: 200 });
      }
      if (url.endsWith("/gtfo-events/_search")) {
        return new Response(JSON.stringify({
          hits: { total: { value: 1 }, hits: [{ _source: sample }] },
        }), { status: 200 });
      }
      if (url.endsWith("/_cluster/health")) {
        return new Response(JSON.stringify({ status: "green" }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;

    const store = new ElasticStore("http://127.0.0.1:9200", "gtfo-events", mockFetch);
    await store.push([sample]);
    assert.ok(bulkBody.includes('"@timestamp"'));
    assert.ok(bulkBody.includes('"gtfo-events"'));

    const q = await store.query({ client: "10.0.0.6" });
    assert.equal(q.total, 1);
    assert.equal(q.records[0].client, "10.0.0.6");

    const h = await store.health();
    assert.equal(h.ok, true);
    assert.equal(h.backend, "elastic");
  });
});
