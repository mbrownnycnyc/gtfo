// Detection engines: the log systems that run GTFO's approved rules continuously. GTFO pushes a rule,
// reads back what runs, and asks the engine what the rule would have matched before (the backtest).
// It never receives the logs themselves.
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { assertCount, fieldName, fieldTest, SigmaError, toDsl, toLogql, valueOf, type FieldMap, type Logsource, type Node, type SigmaDetection } from "./sigma.ts";

/** Where the logs of one Sigma log source are in the engine, and what the fields are called there. */
export type Source = {
  logsource: Logsource;
  /** Loki stream selector, e.g. {service="nginx"}. */
  selector?: string;
  /** Elasticsearch index pattern, and an optional extra filter. */
  index?: string;
  filter?: Record<string, unknown>;
  map?: FieldMap;
  /** Field that names the actor, for rules without a grouping of their own. */
  entity?: string;
};
export type EngineConfig = {
  engine: "none" | "loki" | "elastic_watcher" | "elastic_rules";
  url?: string;
  kibana_url?: string;
  /** Loki without an object store takes rules from files only: the ruler's rules directory. */
  rules_dir?: string;
  tenant?: string;
  alert_index?: string;
  sources: Source[];
};
export type Exclusion = { id: string; field: string; value: string; cidr: boolean; reason: string; by: string; at: string; expires_at: string };
export type Compiled = { id: string; native: string; body: unknown };
export type Hits = { scanned: number; hits: { group: string; count: number; last?: string }[]; truncated: boolean };
export type Running = { state: "ok" | "missing" | "changed" | "failing"; detail?: string };
export type Alert = { rule_id: string; title: string; level: string; group: string; since: string };
type Rule = { id: string; sha256: string; d: SigmaDetection; exclude: Exclusion[] };

export interface DetectionEngine {
  readonly name: string;
  compile(r: Rule, src: Source): Compiled;
  backtest(r: Rule, src: Source, days: number): Promise<Hits>;
  /** A few recent events and how many came in since `hours` ago. */
  sample(src: Source, hours: number): Promise<{ count: number; events: Record<string, unknown>[] }>;
  put(c: Compiled): Promise<void>;
  remove(id: string): Promise<void>;
  running(c: Compiled): Promise<Running>;
  alerts(): Promise<Alert[]>;
}

const exclusionNodes = (x: Exclusion[]): Node[] => x.map((e) => fieldTest(e.field, e.cidr ? ["cidr"] : [], e.value));
const pick = (d: SigmaDetection, src: Source): string[] => d.correlation?.groupBy ?? (src.entity ? [src.entity] : []);
const threshold = (d: SigmaDetection): number => (d.correlation ? d.correlation.count + (d.correlation.cmp === "gt" ? 1 : 0) : 1);

async function call(f: typeof fetch, url: string, init: RequestInit = {}): Promise<Response> {
  const r = await f(url, { ...init, signal: AbortSignal.timeout(60_000) });
  if (!r.ok && r.status !== 404) throw new Error(`${init.method ?? "GET"} ${new URL(url).pathname}: HTTP ${r.status} ${(await r.text().catch(() => "")).slice(0, 300)}`);
  return r;
}
const found = (r: Response, what: string): Response => { if (r.status === 404) throw new Error(`${what}: not found (404)`); return r; };

// The engine may add defaults of its own: only what GTFO sent is compared.
function covers(have: unknown, want: unknown): boolean {
  if (want === null || typeof want !== "object") return have === want;
  if (Array.isArray(want)) return Array.isArray(have) && have.length === want.length && want.every((w, i) => covers(have[i], w));
  return !!have && typeof have === "object" && Object.entries(want).every(([k, v]) => covers((have as Record<string, unknown>)[k], v));
}

// --- Loki ruler ---

/** Loki prints an expression in its own layout: other quotes, spaces and parentheses, and a comma for `and`. */
export function flatLogql(q: string): string {
  return q.split(/("(?:[^"\\]|\\.)*"|`[^`]*`)/).map((part, i) => {
    if (i % 2 === 0) return part.replace(/\band\b|,/g, "&").replace(/[\s()]+/g, "");
    if (part.startsWith("`")) return JSON.stringify(part.slice(1, -1));
    try { return JSON.stringify(JSON.parse(part)); } catch { return part; }
  }).join("");
}

type LokiRule = { alert: string; expr: string; for: string; labels: Record<string, string>; annotations: Record<string, string> };

export class LokiEngine implements DetectionEngine {
  readonly name = "loki";
  private readonly url: string;
  private readonly headers: Record<string, string>;
  private readonly cfg: EngineConfig;
  private readonly f: typeof fetch;
  constructor(cfg: EngineConfig, key?: string, f: typeof fetch = fetch) {
    if (!cfg.url) throw new Error("detection engine loki: url is required");
    this.cfg = cfg;
    this.url = cfg.url.replace(/\/+$/, "");
    this.headers = { ...(cfg.tenant ? { "X-Scope-OrgID": cfg.tenant } : {}), ...(key ? { Authorization: `Bearer ${key}` } : {}) };
    this.f = f;
  }

  private selector(src: Source): string {
    if (!src.selector || !/^\{.+\}$/.test(src.selector.trim())) throw new SigmaError("the log source has no Loki selector");
    return src.selector.trim();
  }

  compile(r: Rule, src: Source): Compiled {
    const expr = toLogql(r.d, this.selector(src), src.entity, src.map, exclusionNodes(r.exclude));
    const rule: LokiRule = {
      alert: `gtfo_${r.id}`, expr, for: "0s",
      labels: { severity: r.d.level, gtfo_rule_id: r.id, gtfo_sha256: r.sha256.slice(0, 16) },
      // Alertmanager templates run over annotations: a rule title must not carry one.
      annotations: { title: r.d.title.replace(/[{}]/g, "") },
    };
    // JSON is valid YAML, so nothing in a rule can break out of its value.
    return { id: r.id, native: expr, body: { name: `gtfo_${r.id}`, interval: "1m", rules: [rule] } };
  }

  private async range(query: string, from: number, to: number, step: number): Promise<{ metric: Record<string, string>; values: [number, string][] }[]> {
    const q = new URLSearchParams({ query, start: String(Math.floor(from / 1000)), end: String(Math.floor(to / 1000)), step: `${step}s` });
    const r = found(await call(this.f, `${this.url}/loki/api/v1/query_range?${q}`, { headers: this.headers }), "Loki query");
    return ((await r.json()) as { data?: { result?: { metric: Record<string, string>; values: [number, string][] }[] } }).data?.result ?? [];
  }

  async backtest(r: Rule, src: Source, days: number): Promise<Hits> {
    const expr = this.compile(r, src).native;
    const now = Date.now(), day = 86_400_000;
    // The ruler looks once a minute; a step as long as that sees what the ruler would have seen.
    const hits = new Map<string, { count: number; last: number }>();
    let scanned = 0;
    for (let i = days; i > 0; i--) {
      const [seen, total] = await Promise.all([
        this.range(expr, now - i * day, now - (i - 1) * day, 60),
        this.range(`sum(count_over_time(${this.selector(src)}[1h]))`, now - i * day + 3_600_000, now - (i - 1) * day, 3600),
      ]);
      for (const s of total) for (const [, v] of s.values) scanned += Number(v);
      for (const s of seen) {
        const group = Object.values(s.metric).join(" | ") || "(all)";
        const h = hits.get(group) ?? { count: 0, last: 0 };
        h.count += s.values.length;
        h.last = Math.max(h.last, ...s.values.map(([t]) => t * 1000));
        hits.set(group, h);
      }
    }
    return summary(scanned, [...hits].map(([group, h]) => ({ group, count: h.count, last: new Date(h.last).toISOString() })), false);
  }

  async sample(src: Source, hours: number): Promise<{ count: number; events: Record<string, unknown>[] }> {
    const sel = this.selector(src);
    const one = new URLSearchParams({ query: `sum(count_over_time(${sel}[${hours}h]))` });
    const lines = new URLSearchParams({ query: sel, limit: "100", start: String((Date.now() - hours * 3_600_000) * 1_000_000), direction: "backward" });
    const [c, l] = await Promise.all([
      call(this.f, `${this.url}/loki/api/v1/query?${one}`, { headers: this.headers }),
      call(this.f, `${this.url}/loki/api/v1/query_range?${lines}`, { headers: this.headers }),
    ]);
    const count = Number(((await found(c, "Loki query").json()) as { data?: { result?: { value: [number, string] }[] } }).data?.result?.[0]?.value[1] ?? 0);
    const events: Record<string, unknown>[] = [];
    for (const s of ((await found(l, "Loki query").json()) as { data?: { result?: { values: [string, string][] }[] } }).data?.result ?? []) {
      for (const [, line] of s.values) { try { events.push(JSON.parse(line) as Record<string, unknown>); } catch { /* not JSON: no fields */ } }
    }
    return { count, events };
  }

  private file(id: string): string { return join(this.cfg.rules_dir!, this.cfg.tenant ?? "fake", `gtfo-${id}.yml`); }

  async put(c: Compiled): Promise<void> {
    if (this.cfg.rules_dir) {
      const f = this.file(c.id);
      mkdirSync(join(this.cfg.rules_dir, this.cfg.tenant ?? "fake"), { recursive: true });
      // The ruler reads every file in the directory: the temporary one stays outside it.
      const tmp = join(this.cfg.rules_dir, `.gtfo-${c.id}.tmp`);
      writeFileSync(tmp, JSON.stringify({ groups: [c.body] }, null, 2) + "\n", { mode: 0o644 });
      renameSync(tmp, f);
      return;
    }
    found(await call(this.f, `${this.url}/loki/api/v1/rules/gtfo`, { method: "POST", headers: { ...this.headers, "Content-Type": "application/yaml" }, body: JSON.stringify(c.body) }), "Loki ruler API");
  }

  async remove(id: string): Promise<void> {
    if (this.cfg.rules_dir) { rmSync(this.file(id), { force: true }); return; }
    await call(this.f, `${this.url}/loki/api/v1/rules/gtfo/gtfo_${id}`, { method: "DELETE", headers: this.headers });
  }

  private async live(): Promise<{ name: string; rules: { name: string; query: string; health: string; lastError?: string; alerts?: { labels: Record<string, string>; annotations?: Record<string, string>; state: string; activeAt: string }[] }[] }[]> {
    const r = found(await call(this.f, `${this.url}/prometheus/api/v1/rules`, { headers: this.headers }), "Loki ruler (is it enabled?)");
    return ((await r.json()) as { data?: { groups?: [] } }).data?.groups ?? [];
  }

  async running(c: Compiled): Promise<Running> {
    if (this.cfg.rules_dir) {
      const f = this.file(c.id);
      if (!existsSync(f)) return { state: "missing", detail: "the rule file is gone" };
      if (readFileSync(f, "utf8") !== JSON.stringify({ groups: [c.body] }, null, 2) + "\n") return { state: "changed", detail: "the rule file was edited" };
    }
    const rule = (await this.live()).find((g) => g.name === `gtfo_${c.id}`)?.rules[0];
    if (!rule) return { state: "missing", detail: "the ruler does not list it (a new rule takes up to a minute)" };
    if (flatLogql(rule.query) !== flatLogql(c.native)) return { state: "changed", detail: "the ruler runs another expression" };
    return rule.health === "err" ? { state: "failing", detail: rule.lastError?.slice(0, 200) } : { state: "ok" };
  }

  async alerts(): Promise<Alert[]> {
    return (await this.live()).filter((g) => g.name.startsWith("gtfo_")).flatMap((g) => g.rules).flatMap((r) => (r.alerts ?? [])
      .filter((a) => a.state === "firing").map((a) => {
        const { alertname: _n, severity, gtfo_rule_id, gtfo_sha256: _s, ...group } = a.labels;
        return { rule_id: gtfo_rule_id, title: a.annotations?.title ?? "", level: severity, group: Object.values(group).join(" | "), since: a.activeAt };
      }));
  }
}

function summary(scanned: number, hits: Hits["hits"], truncated: boolean): Hits {
  hits.sort((a, b) => b.count - a.count);
  return { scanned, hits: hits.slice(0, 200), truncated: truncated || hits.length > 200 };
}

// --- Elasticsearch: Watcher, or Kibana detection rules ---

type Bucket = { key: unknown; doc_count: number; last?: { value_as_string?: string }; a?: { buckets: unknown[] }; b?: { buckets: unknown[] } };

export class ElasticEngine implements DetectionEngine {
  readonly name: string;
  private readonly cfg: EngineConfig;
  private readonly url: string;
  private readonly headers: Record<string, string>;
  private readonly f: typeof fetch;
  constructor(cfg: EngineConfig, key?: string, f: typeof fetch = fetch) {
    if (!cfg.url) throw new Error(`detection engine ${cfg.engine}: url is required`);
    if (cfg.engine === "elastic_rules" && !cfg.kibana_url) throw new Error("detection engine elastic_rules: kibana_url is required");
    this.name = cfg.engine;
    this.cfg = cfg;
    this.url = cfg.url.replace(/\/+$/, "");
    this.headers = { "Content-Type": "application/json", ...(key ? { Authorization: `ApiKey ${key}` } : {}) };
    this.f = f;
  }

  private index(src: Source): string {
    if (!src.index) throw new SigmaError("the log source has no Elasticsearch index");
    return src.index;
  }
  private filter(r: Rule, src: Source): Record<string, unknown> {
    assertCount(r.d);
    const not = exclusionNodes(r.exclude).map((n) => toDsl(n, src.map));
    return { bool: { filter: [toDsl(r.d.base[0].tree, src.map), ...(src.filter ? [src.filter] : [])], ...(not.length ? { must_not: not } : {}) } };
  }
  private terms(fields: string[], map?: FieldMap): Record<string, unknown> {
    const f = fields.map((x) => fieldName(x, map));
    return f.length === 1 ? { terms: { field: f[0], size: 1000 } } : { multi_terms: { terms: f.map((field) => ({ field })), size: 1000 } };
  }

  compile(r: Rule, src: Source): Compiled {
    const { d } = r, c = d.correlation, query = this.filter(r, src), n = threshold(d);
    const span = c ? c.spanMs / 1000 : 300, every = Math.max(60, Math.min(span, 300));
    if (this.cfg.engine === "elastic_rules") {
      const level = d.level === "informational" ? "low" : d.level;
      const body = {
        rule_id: `gtfo-${r.id}`, name: `GTFO: ${d.title}`, description: d.description || d.title, enabled: true,
        risk_score: { low: 21, medium: 47, high: 73, critical: 99 }[level], severity: level,
        // Looks back a little further than it has to: logs arrive late.
        interval: `${every}s`, from: `now-${span + every + 60}s`, index: this.index(src).split(","),
        query: "*:*", language: "kuery", filters: [{ meta: { disabled: false, negate: false, alias: "GTFO", type: "custom", key: "query" }, query }],
        tags: ["GTFO", `gtfo-sha256:${r.sha256.slice(0, 16)}`, ...d.tags],
        ...(c ? { type: "threshold", threshold: { field: c.groupBy.map((g) => fieldName(g, src.map)), value: c.field ? 1 : n, cardinality: c.field ? [{ field: fieldName(c.field, src.map), value: n }] : [] } } : { type: "query" }),
      };
      return { id: r.id, native: JSON.stringify(body, null, 2), body };
    }
    const group = pick(d, src);
    const distinct = c?.field ? { n: { cardinality: { field: fieldName(c.field, src.map) } } } : {};
    const keep = { keep: { bucket_selector: { buckets_path: { n: c?.field ? "n" : "_count" }, script: `params.n >= ${n}` } } };
    const body = {
      metadata: { gtfo_rule_id: r.id, gtfo_sha256: r.sha256, title: d.title, level: d.level },
      trigger: { schedule: { interval: `${every}s` } },
      input: { search: { request: { indices: this.index(src).split(","), body: {
        size: 0, query: { bool: { filter: [{ range: { "@timestamp": { gte: `now-${span + (c ? 0 : every)}s` } } }, query] } },
        ...(group.length ? { aggs: { g: { ...this.terms(group, src.map), aggs: { ...distinct, ...keep } } } } : {}),
      } } } },
      condition: group.length
        ? { array_compare: { "ctx.payload.aggregations.g.buckets": { path: "doc_count", gte: { value: 1 } } } }
        : { compare: { "ctx.payload.hits.total": { gte: 1 } } },
      throttle_period: `${Math.max(span, 900)}s`,
      actions: { record: {
        transform: { script: { lang: "painless", source: "def g = []; if (ctx.payload.aggregations != null) { for (b in ctx.payload.aggregations.g.buckets) { g.add(b.key_as_string != null ? b.key_as_string : b.key.toString()) } } return ['@timestamp': ctx.trigger.triggered_time, 'rule_id': ctx.metadata.gtfo_rule_id, 'title': ctx.metadata.title, 'level': ctx.metadata.level, 'group': g]" } },
        index: { index: this.cfg.alert_index ?? "gtfo-alerts" },
      } },
    };
    return { id: r.id, native: JSON.stringify(body, null, 2), body };
  }

  private async search(index: string, body: unknown): Promise<{ hits: { total: { value: number } | number; hits: { _source: Record<string, unknown> }[] }; aggregations?: { g?: { buckets: Bucket[]; sum_other_doc_count?: number }; last?: { value_as_string?: string } } }> {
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

  private kibana(path: string, method = "GET", body?: unknown): Promise<Response> {
    return call(this.f, `${this.cfg.kibana_url!.replace(/\/+$/, "")}${path}`, { method, headers: { ...this.headers, "kbn-xsrf": "gtfo" }, body: body === undefined ? undefined : JSON.stringify(body) });
  }
  private watch(id: string): string { return `${this.url}/_watcher/watch/gtfo-${id}`; }

  async put(c: Compiled): Promise<void> {
    if (this.cfg.engine === "elastic_rules") {
      const r = await this.kibana("/api/detection_engine/rules", "PUT", c.body);
      if (r.status === 404) found(await this.kibana("/api/detection_engine/rules", "POST", c.body), "Kibana detection rules");
      return;
    }
    found(await call(this.f, this.watch(c.id), { method: "PUT", headers: this.headers, body: JSON.stringify(c.body) }), "Watcher");
  }

  async remove(id: string): Promise<void> {
    if (this.cfg.engine === "elastic_rules") await this.kibana(`/api/detection_engine/rules?rule_id=gtfo-${id}`, "DELETE");
    else await call(this.f, this.watch(id), { method: "DELETE", headers: this.headers });
  }

  async running(c: Compiled): Promise<Running> {
    if (this.cfg.engine === "elastic_rules") {
      const r = await this.kibana(`/api/detection_engine/rules?rule_id=gtfo-${c.id}`);
      if (r.status === 404) return { state: "missing" };
      const have = await r.json() as { enabled?: boolean; execution_summary?: { last_execution?: { status?: string; message?: string } } };
      if (!covers(have, c.body)) return { state: "changed", detail: have.enabled === false ? "switched off in Kibana" : "edited in Kibana" };
      const last = have.execution_summary?.last_execution;
      return last?.status === "failed" ? { state: "failing", detail: last.message?.slice(0, 200) } : { state: "ok" };
    }
    const r = await call(this.f, this.watch(c.id), { headers: this.headers });
    if (r.status === 404) return { state: "missing" };
    const have = await r.json() as { status?: { state?: { active?: boolean }; execution_state?: string }; watch?: Record<string, unknown> };
    if (have.status?.state?.active === false) return { state: "changed", detail: "switched off in Watcher" };
    const want = c.body as { metadata: unknown; condition: unknown; input: { search: { request: { body: unknown } } } };
    const input = (have.watch?.input as typeof want.input | undefined)?.search?.request?.body;
    if (!covers(have.watch?.metadata, want.metadata) || !covers(have.watch?.condition, want.condition) || !covers(input, want.input.search.request.body)) return { state: "changed", detail: "edited in Watcher" };
    return have.status?.execution_state === "failed" ? { state: "failing" } : { state: "ok" };
  }

  async alerts(): Promise<Alert[]> {
    const kib = this.cfg.engine === "elastic_rules";
    const out = await this.search(kib ? ".alerts-security.alerts-*" : this.cfg.alert_index ?? "gtfo-alerts", {
      size: 100, sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
      query: { bool: { filter: [{ range: { "@timestamp": { gte: "now-24h" } } }, ...(kib ? [{ term: { "kibana.alert.rule.tags": "GTFO" } }] : [])] } },
    });
    return out.hits.hits.map(({ _source: s }) => {
      const v = (k: string) => valueOf(s, k);
      if (!kib) return { rule_id: String(s.rule_id), title: String(s.title), level: String(s.level), group: [s.group].flat().join(", "), since: String(s["@timestamp"]) };
      const terms = v("kibana.alert.threshold_result.terms");
      return {
        rule_id: String(v("kibana.alert.rule.rule_id")).replace(/^gtfo-/, ""), title: String(v("kibana.alert.rule.name")).replace(/^GTFO: /, ""), level: String(v("kibana.alert.severity")),
        group: Array.isArray(terms) ? terms.map((t) => String((t as { value?: unknown }).value)).join(" | ") : String(v("source.ip") ?? ""), since: String(s["@timestamp"]),
      };
    });
  }
}

/** Requests that ANTEX saw and GTFO keeps (control/hub.ts ingestAntex). ANTEX does not record normal visitors. */
const ANTEX_MAP: FieldMap = {
  "c-ip": "client", "cs-uri-stem": "data.path", "cs-method": "data.method", "sc-status": "data.status", "cs-user-agent": "data.ua", "sc-bytes": "data.bytes",
};
export const antexSource = (backend: string): Source => ({
  logsource: { category: "webserver", service: "antex" }, selector: `{service="gtfo", component="antex"}`, index: "gtfo-events",
  filter: { term: { "component.keyword": "antex" } }, entity: "c-ip",
  map: backend === "elastic" ? { ...Object.fromEntries(Object.entries(ANTEX_MAP).map(([k, v]) => [k, /status|bytes/.test(v) ? v : `${v}.keyword`])) } : ANTEX_MAP,
});

export function parseEngineConfig(v: unknown): EngineConfig {
  const c = v as EngineConfig;
  if (!c || typeof c !== "object" || !["none", "loki", "elastic_watcher", "elastic_rules"].includes(c.engine)) throw new Error("detection engine: engine must be none, loki, elastic_watcher or elastic_rules");
  for (const u of [c.url, c.kibana_url]) if (u !== undefined && !/^https?:\/\//.test(u)) throw new Error("detection engine: a URL must start with http:// or https://");
  if (!Array.isArray(c.sources)) throw new Error("detection engine: sources must be a list");
  for (const s of c.sources) if (!s?.logsource || !(s.selector || s.index)) throw new Error("detection engine: each source needs a logsource and a selector (Loki) or an index (Elastic)");
  if (c.tenant !== undefined && !/^[A-Za-z0-9_-]{1,64}$/.test(c.tenant)) throw new Error("detection engine: tenant has unexpected characters");
  return c;
}

export function createEngine(cfg: EngineConfig, key?: string, f: typeof fetch = fetch): DetectionEngine | null {
  return cfg.engine === "none" ? null : cfg.engine === "loki" ? new LokiEngine(cfg, key, f) : new ElasticEngine(cfg, key, f);
}

/** The source that carries a rule's logs: every key that both name must agree, the most specific wins. */
export function sourceFor(ls: Logsource, sources: Source[]): Source | undefined {
  const score = (s: Source): number => {
    let n = 0;
    for (const k of ["category", "product", "service"] as const) {
      if (!ls[k]) continue;
      if (s.logsource[k] && s.logsource[k] !== ls[k]) return -1;
      if (!s.logsource[k]) return -1;
      n++;
    }
    return n;
  };
  return sources.map((s) => ({ s, n: score(s) })).filter((x) => x.n > 0).sort((a, b) => b.n - a.n)[0]?.s;
}
