// TelemetryStore: pluggable backend for GTFO event storage and querying.
// Implementations: MemoryStore (tests), LokiStore (bundled/external), ElasticStore (external).
// All query/ingest paths go through this interface so the backend is swappable at deploy time.
import { createHash } from "node:crypto";

export type TelemetryRecord = {
  ts: string;
  client: string;
  event: string;
  component: string;
  stage?: string;
  fence_id?: string;
  tool?: string;
  engagement?: string;
  labels: Record<string, string>;
  data: Record<string, unknown>;
};

export type QueryFilter = {
  client?: string;
  engagement?: string;
  /** The record's stage or its antex_state label. */
  stage?: string;
  tool?: string;
  ja4?: string;
  /** The engagement, or a campaign label set by a sensor. */
  campaign?: string;
  event?: string;
  /** Leaves out what one component wrote. */
  notComponent?: string;
  since?: string; // ISO8601
  until?: string; // ISO8601
  limit?: number;
};

export type QueryResult = {
  records: TelemetryRecord[];
  total: number;
  /** More records match than were returned. */
  truncated?: boolean;
};

// The one definition of every filter field. Backends may narrow a query, but always apply this too.
export function matchesFilter(r: TelemetryRecord, f: QueryFilter): boolean {
  return (!f.client || r.client === f.client)
    && (!f.engagement || r.engagement === f.engagement)
    && (!f.stage || r.stage === f.stage || r.labels?.antex_state === f.stage)
    && (!f.tool || r.tool === f.tool || r.data?.tool === f.tool)
    && (!f.event || r.event === f.event)
    && (!f.notComponent || r.component !== f.notComponent)
    && (!f.ja4 || r.data?.ja4 === f.ja4)
    && (!f.campaign || r.engagement === f.campaign || r.labels?.campaign === f.campaign || r.data?.campaign === f.campaign)
    && (!f.since || r.ts >= f.since)
    && (!f.until || r.ts <= f.until);
}

// Reads a time-ordered backend page by page. Each page starts at the last timestamp of the one before,
// so records that share it are read again and dropped by key.
async function readPages(
  filter: QueryFilter,
  pageSize: number,
  page: (since: string | undefined, size: number) => Promise<{ key: string; rec: TelemetryRecord }[]>,
): Promise<QueryResult> {
  const limit = filter.limit ?? 1000;
  const out: TelemetryRecord[] = [];
  const seen = new Set<string>();
  let since = filter.since;
  for (;;) {
    const got = await page(since, pageSize);
    let fresh = 0;
    for (const { key, rec } of got) {
      if (seen.has(key)) continue;
      seen.add(key);
      fresh++;
      if (!matchesFilter(rec, filter)) continue;
      if (out.length >= limit) return { records: out, total: out.length, truncated: true };
      out.push(rec);
    }
    if (got.length < pageSize) return { records: out, total: out.length };
    if (!fresh) return { records: out, total: out.length, truncated: true };
    since = got[got.length - 1].rec.ts;
  }
}

export interface TelemetryStore {
  push(records: TelemetryRecord[]): Promise<void>;
  query(filter: QueryFilter): Promise<QueryResult>;
  // Count records matching a signal for 0-FP replay (synthesizer Phase 3).
  countMatches(filter: QueryFilter & { state?: string }): Promise<number>;
  health(): Promise<{ ok: boolean; backend: string; detail?: string }>;
}

// X5 -- tamper-evident chain for the bundled store. Each appended record extends a hash chain
// (hash = sha256(prevHash + canonical(record))); verifyChain() detects any edit, reorder or deletion.
// External Loki/Elastic stores rely on their own WORM/ILM integrity instead.
export type ChainLink = { seq: number; ts: string; hash: string };

// In-memory store for deterministic unit tests.
export class MemoryStore implements TelemetryStore {
  readonly records: TelemetryRecord[] = [];
  private chain: ChainLink[] = []; // parallel to records
  private head = "genesis";
  private seq = 0;
  private trimmed = false;

  async push(records: TelemetryRecord[]): Promise<void> {
    for (const r of records) {
      this.records.push(r);
      this.head = createHash("sha256").update(this.head).update("\x00").update(JSON.stringify(r)).digest("hex");
      this.chain.push({ seq: this.seq++, ts: r.ts, hash: this.head });
    }
    if (this.records.length > 200_000) {
      const drop = this.records.length - 200_000;
      this.records.splice(0, drop);
      this.chain.splice(0, drop);
      this.trimmed = true;
    }
  }

  chainHead(): string { return this.head; }

  // Recompute each link from the previous one and the record's bytes; any edit, reorder or deletion
  // breaks the chain. After trimming, the oldest retained link is a trusted anchor (its predecessor
  // is gone), so verification runs from the next link forward.
  verifyChain(): { ok: boolean; brokenAt?: number } {
    for (let i = 1; i < this.records.length; i++) {
      const prev = this.chain[i - 1].hash;
      const expect = createHash("sha256").update(prev).update("\x00").update(JSON.stringify(this.records[i])).digest("hex");
      if (expect !== this.chain[i].hash) return { ok: false, brokenAt: i };
    }
    if (!this.trimmed && this.records.length > 0) {
      const expect0 = createHash("sha256").update("genesis").update("\x00").update(JSON.stringify(this.records[0])).digest("hex");
      if (expect0 !== this.chain[0].hash) return { ok: false, brokenAt: 0 };
    }
    return { ok: true };
  }

  async query(filter: QueryFilter): Promise<QueryResult> {
    let result = this.records.filter((r) => matchesFilter(r, filter));
    result.sort((a, b) => a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0);
    const total = result.length;
    if (filter.limit) result = result.slice(0, filter.limit);
    return { records: result, total, truncated: result.length < total };
  }

  async countMatches(filter: QueryFilter & { state?: string }): Promise<number> {
    const { records } = await this.query(filter);
    if (!filter.state) return records.length;
    return records.filter((r) => r.labels.antex_state === filter.state).length;
  }

  async health(): Promise<{ ok: boolean; backend: string; detail?: string }> {
    return { ok: true, backend: "memory", detail: `${this.records.length} records` };
  }
}

const LOKI_PAGE = 5000;
const ELASTIC_PAGE = 10_000; // index.max_result_window

// Loki store: pushes ECS-aligned JSON to Loki's /loki/api/v1/push and queries via /loki/api/v1/query_range.
export class LokiStore implements TelemetryStore {
  private readonly url: string;
  private readonly fetchFn: typeof fetch;

  constructor(url: string, fetchFn: typeof fetch = fetch) {
    this.url = url.replace(/\/+$/, "");
    this.fetchFn = fetchFn;
  }

  async push(records: TelemetryRecord[]): Promise<void> {
    if (!records.length) return;
    const streams: Record<string, { ts: string; line: string }[]> = {};
    for (const rec of records) {
      // Low-cardinality labels only (spec 3.2); everything else stays in the line.
      const labels = {
        service: "gtfo", engagement: rec.engagement ?? "default", component: rec.component,
        antex_state: rec.labels.antex_state || rec.stage || "none",
        signal_layer: rec.labels.signal_layer || "none", fence_mode: rec.labels.fence_mode || "none",
      };
      (streams[JSON.stringify(labels)] ??= []).push({ ts: rec.ts, line: JSON.stringify(rec) });
    }
    const payload = {
      streams: Object.entries(streams).map(([labels, entries]) => ({
        stream: JSON.parse(labels) as Record<string, string>,
        values: entries.map((e) => [String(BigInt(new Date(e.ts).getTime()) * 1_000_000n), e.line]),
      })),
    };
    const resp = await this.fetchFn(`${this.url}/loki/api/v1/push`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) throw new Error(`Loki push failed: ${resp.status} ${await resp.text()}`);
  }

  async query(filter: QueryFilter): Promise<QueryResult> {
    const sel = [`service="gtfo"`];
    if (filter.engagement) sel.push(`engagement=${JSON.stringify(filter.engagement)}`);
    if (filter.stage) sel.push(`antex_state=${JSON.stringify(filter.stage)}`);
    if (filter.notComponent) sel.push(`component!=${JSON.stringify(filter.notComponent)}`);
    const words = [filter.client, filter.ja4, filter.tool, filter.campaign, filter.event].filter((w): w is string => !!w);
    const logql = `{${sel.join(",")}}${words.map((w) => ` |= ${JSON.stringify(JSON.stringify(w).slice(1, -1))}`).join("")}`;
    // Loki refuses a limit over max_entries_limit_per_query (5000 by default).
    return readPages(filter, LOKI_PAGE, async (since, size) => {
      const params = new URLSearchParams({ query: logql, limit: String(size), direction: "forward" });
      if (since) params.set("start", new Date(since).toISOString());
      if (filter.until) params.set("end", new Date(Date.parse(filter.until) + 1).toISOString());
      const resp = await this.fetchFn(`${this.url}/loki/api/v1/query_range?${params}`);
      if (!resp.ok) throw new Error(`Loki query failed: ${resp.status}`);
      const body = await resp.json() as { data?: { result?: { values?: [string, string][] }[] } };
      const rows: { key: string; rec: TelemetryRecord }[] = [];
      for (const stream of body.data?.result ?? []) {
        for (const [ts, line] of stream.values ?? []) {
          try { rows.push({ key: ts + line, rec: JSON.parse(line) as TelemetryRecord }); } catch { /* skip malformed */ }
        }
      }
      return rows.sort((a, b) => (a.rec.ts < b.rec.ts ? -1 : a.rec.ts > b.rec.ts ? 1 : 0));
    });
  }

  async countMatches(filter: QueryFilter & { state?: string }): Promise<number> {
    const { records } = await this.query(filter);
    if (!filter.state) return records.length;
    return records.filter((r) => r.labels.antex_state === filter.state).length;
  }

  async health(): Promise<{ ok: boolean; backend: string; detail?: string }> {
    try {
      const resp = await this.fetchFn(`${this.url}/ready`);
      return { ok: resp.ok, backend: "loki", detail: resp.ok ? "ready" : `status ${resp.status}` };
    } catch (e) {
      return { ok: false, backend: "loki", detail: (e as Error).message };
    }
  }
}

// Elastic store: reads/writes ECS documents matching ANTEX toEcs().
export class ElasticStore implements TelemetryStore {
  private readonly url: string;
  private readonly index: string;
  private readonly fetchFn: typeof fetch;
  private readonly auth: Record<string, string>;

  constructor(url: string, index = "gtfo-events", fetchFn: typeof fetch = fetch, apiKey?: string) {
    this.auth = apiKey ? { Authorization: `ApiKey ${apiKey}` } : {};
    this.url = url.replace(/\/+$/, "");
    this.index = index;
    this.fetchFn = fetchFn;
  }

  async push(records: TelemetryRecord[]): Promise<void> {
    if (!records.length) return;
    const lines = records.flatMap((rec) => [
      JSON.stringify({ index: { _index: this.index } }),
      JSON.stringify({ "@timestamp": rec.ts, ...rec }),
    ]);
    const resp = await this.fetchFn(`${this.url}/_bulk`, {
      method: "POST",
      headers: { "Content-Type": "application/x-ndjson", ...this.auth },
      body: lines.join("\n") + "\n",
    });
    if (!resp.ok) throw new Error(`Elastic bulk failed: ${resp.status}`);
    // A bulk request answers 200 even when documents were refused.
    const out = await resp.json().catch(() => ({})) as { errors?: boolean };
    if (out.errors) throw new Error("Elastic bulk: some documents were refused");
  }

  async query(filter: QueryFilter): Promise<QueryResult> {
    // Dynamic mapping makes strings `text` with a `.keyword` subfield; an explicit mapping may use keyword.
    const eq = (fields: string[], v: string) => ({
      bool: { minimum_should_match: 1, should: fields.flatMap((f) => [{ term: { [f]: v } }, { term: { [`${f}.keyword`]: v } }]) },
    });
    const must: Record<string, unknown>[] = [];
    if (filter.client) must.push(eq(["client"], filter.client));
    if (filter.engagement) must.push(eq(["engagement"], filter.engagement));
    if (filter.stage) must.push(eq(["stage", "labels.antex_state"], filter.stage));
    if (filter.tool) must.push(eq(["tool", "data.tool"], filter.tool));
    if (filter.event) must.push(eq(["event"], filter.event));
    if (filter.ja4) must.push(eq(["data.ja4"], filter.ja4));
    if (filter.campaign) must.push(eq(["engagement", "labels.campaign", "data.campaign"], filter.campaign));
    return readPages(filter, ELASTIC_PAGE, async (since, size) => {
      const range = { ...(since ? { gte: since } : {}), ...(filter.until ? { lte: filter.until } : {}) };
      const all = Object.keys(range).length ? [...must, { range: { "@timestamp": range } }] : must;
      const body = { query: all.length ? { bool: { must: all } } : { match_all: {} }, size, sort: [{ "@timestamp": "asc" }] };
      const resp = await this.fetchFn(`${this.url}/${this.index}/_search`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...this.auth },
        body: JSON.stringify(body),
      });
      if (!resp.ok) throw new Error(`Elastic query failed: ${resp.status}`);
      const result = await resp.json() as { hits?: { hits?: { _id?: string; _source: TelemetryRecord }[] } };
      return (result.hits?.hits ?? []).map((h) => ({ key: h._id ?? JSON.stringify(h._source), rec: h._source }));
    });
  }

  async countMatches(filter: QueryFilter & { state?: string }): Promise<number> {
    const { total } = await this.query({ ...filter, stage: filter.state ?? filter.stage, limit: 1_000_000 });
    return total;
  }

  async health(): Promise<{ ok: boolean; backend: string; detail?: string }> {
    try {
      const resp = await this.fetchFn(`${this.url}/_cluster/health`, { headers: this.auth });
      const body = await resp.json() as { status?: string };
      return { ok: resp.ok && body.status !== "red", backend: "elastic", detail: body.status ?? `${resp.status}` };
    } catch (e) {
      return { ok: false, backend: "elastic", detail: (e as Error).message };
    }
  }
}

export function createStore(backend?: string, url?: string, apiKey?: string): TelemetryStore {
  if (!backend || backend === "memory") return new MemoryStore();
  if (backend === "loki") return new LokiStore(url ?? "http://127.0.0.1:3100");
  if (backend === "elastic") return new ElasticStore(url ?? "http://127.0.0.1:9200", undefined, undefined, apiKey);
  throw new Error(`Unknown telemetry backend: ${backend}`);
}
