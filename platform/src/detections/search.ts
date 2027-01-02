// What the engines share: HTTP, and the search API that Elasticsearch and OpenSearch have in common.
import { assertCount, fieldName, fieldTest, SigmaError, toDsl, type FieldMap, type Node, type SigmaDetection } from "./sigma.ts";
import type { EngineConfig, Exclusion, Hits, Rule, Source } from "./engines.ts";

export const exclusionNodes = (x: Exclusion[]): Node[] => x.map((e) => fieldTest(e.field, e.cidr ? ["cidr"] : [], e.value));
export const pick = (d: SigmaDetection, src: Source): string[] => d.correlation?.groupBy ?? (src.entity ? [src.entity] : []);
export const threshold = (d: SigmaDetection): number => (d.correlation ? d.correlation.count + (d.correlation.cmp === "gt" ? 1 : 0) : 1);

export async function call(f: typeof fetch, url: string, init: RequestInit = {}): Promise<Response> {
  const r = await f(url, { ...init, signal: AbortSignal.timeout(60_000) });
  if (!r.ok && r.status !== 404) throw new Error(`${init.method ?? "GET"} ${new URL(url).pathname}: HTTP ${r.status} ${(await r.text().catch(() => "")).slice(0, 300)}`);
  return r;
}
export const found = (r: Response, what: string): Response => { if (r.status === 404) throw new Error(`${what}: not found (404)`); return r; };

// The engine may add defaults of its own: only what GTFO sent is compared.
export function covers(have: unknown, want: unknown): boolean {
  if (want === null || typeof want !== "object") return have === want;
  if (Array.isArray(want)) return Array.isArray(have) && have.length === want.length && want.every((w, i) => covers(have[i], w));
  return !!have && typeof have === "object" && Object.entries(want).every(([k, v]) => covers((have as Record<string, unknown>)[k], v));
}

export function summary(scanned: number, hits: Hits["hits"], truncated: boolean): Hits {
  hits.sort((a, b) => b.count - a.count);
  return { scanned, hits: hits.slice(0, 200), truncated: truncated || hits.length > 200 };
}

type Bucket = { key: unknown; doc_count: number; last?: { value_as_string?: string }; a?: { buckets: unknown[] }; b?: { buckets: unknown[] } };

/** Backtests and samples over the search API. The adapters add how a rule is put on the engine. */
export abstract class SearchEngine {
  readonly name: string;
  protected readonly cfg: EngineConfig;
  protected readonly url: string;
  protected readonly headers: Record<string, string>;
  protected readonly f: typeof fetch;
  constructor(cfg: EngineConfig, auth: string | undefined, f: typeof fetch) {
    if (!cfg.url) throw new Error(`detection engine ${cfg.engine}: url is required`);
    this.name = cfg.engine;
    this.cfg = cfg;
    this.url = cfg.url.replace(/\/+$/, "");
    this.headers = { "Content-Type": "application/json", ...(auth ? { Authorization: auth } : {}) };
    this.f = f;
  }

  protected index(src: Source): string {
    if (!src.index) throw new SigmaError("the log source has no index");
    return src.index;
  }
  protected filter(r: Rule, src: Source): Record<string, unknown> {
    assertCount(r.d);
    const not = exclusionNodes(r.exclude).map((n) => toDsl(n, src.map));
    return { bool: { filter: [toDsl(r.d.base[0].tree, src.map), ...(src.filter ? [src.filter] : [])], ...(not.length ? { must_not: not } : {}) } };
  }
  protected terms(fields: string[], map?: FieldMap): Record<string, unknown> {
    const f = fields.map((x) => fieldName(x, map));
    return f.length === 1 ? { terms: { field: f[0], size: 1000 } } : { multi_terms: { terms: f.map((field) => ({ field })), size: 1000 } };
  }

  protected async search(index: string, body: unknown): Promise<{ hits: { total: { value: number } | number; hits: { _source: Record<string, unknown> }[] }; aggregations?: { g?: { buckets: Bucket[]; sum_other_doc_count?: number }; last?: { value_as_string?: string } } }> {
    const r = await call(this.f, `${this.url}/${index}/_search?ignore_unavailable=true&allow_no_indices=true`, { method: "POST", headers: this.headers, body: JSON.stringify(body) });
    return found(r, `index ${index}`).json() as never;
  }

  async backtest(r: Rule, src: Source, days: number): Promise<Hits> {
    const index = this.index(src), c = r.d.correlation, group = pick(r.d, src);
    const since = { range: { "@timestamp": { gte: `now-${days}d` } } };
    const last = { last: { max: { field: "@timestamp" } } };
    // Any window of the rule's length lies inside one window of twice that length, in one of two rows that
    // overlap by half. That can report a little too much, never too little: right for a gate.
    const row = (offset: number) => ({
      date_histogram: { field: "@timestamp", fixed_interval: `${(c!.spanMs * 2) / 1000}s`, offset: `${offset}s`, min_doc_count: threshold(r.d) },
      aggs: {
        ...(c!.field ? { n: { cardinality: { field: fieldName(c!.field, src.map) } } } : {}),
        keep: { bucket_selector: { buckets_path: { n: c!.field ? "n" : "_count" }, script: `params.n >= ${threshold(r.d)}` } },
      },
    });
    const aggs = group.length ? { g: { ...this.terms(group, src.map), aggs: { ...last, ...(c ? { a: row(0), b: row(c.spanMs / 1000) } : {}) } } } : last;
    const [all, out] = await Promise.all([
      this.search(index, { size: 0, track_total_hits: true, query: { bool: { filter: [since, ...(src.filter ? [src.filter] : [])] } } }),
      this.search(index, { size: 0, track_total_hits: true, query: { bool: { filter: [since, this.filter(r, src)] } }, aggs }),
    ]);
    const total = (x: typeof all) => (typeof x.hits.total === "number" ? x.hits.total : x.hits.total.value);
    const buckets = out.aggregations?.g?.buckets ?? [];
    const hits = group.length
      ? buckets.map((b) => ({ group: [b.key].flat().join(" | "), count: c ? Math.max(b.a?.buckets.length ?? 0, b.b?.buckets.length ?? 0) : b.doc_count, last: b.last?.value_as_string })).filter((h) => h.count > 0)
      : total(out) ? [{ group: "(all)", count: total(out), last: out.aggregations?.last?.value_as_string }] : [];
    // A rule grouped by a field that the matching events do not carry would look clean.
    const grouped = buckets.reduce((n, b) => n + b.doc_count, 0) + (out.aggregations?.g?.sum_other_doc_count ?? 0);
    return summary(total(all), hits, (out.aggregations?.g?.sum_other_doc_count ?? 0) > 0 || (group.length > 0 && grouped < total(out)));
  }

  async sample(src: Source, hours: number): Promise<{ count: number; events: Record<string, unknown>[] }> {
    const out = await this.search(this.index(src), { size: 100, track_total_hits: true, sort: [{ "@timestamp": "desc" }], query: { bool: { filter: [{ range: { "@timestamp": { gte: `now-${hours}h` } } }, ...(src.filter ? [src.filter] : [])] } } });
    return { count: typeof out.hits.total === "number" ? out.hits.total : out.hits.total.value, events: out.hits.hits.map((h) => h._source) };
  }
}
