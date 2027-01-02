// Detection engines: the log systems that run GTFO's approved rules continuously. GTFO pushes a rule,
// reads back what runs, and asks the engine what the rule would have matched before (the backtest).
// It never receives the logs themselves.
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { SecurityAnalyticsEngine, AlertingEngine } from "./opensearch.ts";
import { call, covers, exclusionNodes, found, SearchEngine, summary, threshold } from "./search.ts";
import { fieldName, SigmaError, toLogql, valueOf, type FieldMap, type Logsource, type SigmaDetection } from "./sigma.ts";

/** Where the logs of one Sigma log source are in the engine, and what the fields are called there. */
export type Source = {
  logsource: Logsource;
  /** Loki stream selector, e.g. {service="nginx"}. */
  selector?: string;
  /** Elasticsearch or OpenSearch index pattern, and an optional extra filter. */
  index?: string;
  filter?: Record<string, unknown>;
  map?: FieldMap;
  /** Field that names the actor, for rules without a grouping of their own. */
  entity?: string;
};
export const ENGINES = ["none", "loki", "elastic_rules", "opensearch_security", "opensearch_alerting"] as const;
export type EngineConfig = {
  engine: (typeof ENGINES)[number];
  url?: string;
  kibana_url?: string;
  /** Kibana space that holds the rules; `default` when unset. */
  kibana_space?: string;
  /** Loki without an object store takes rules from files only: the ruler's rules directory. */
  rules_dir?: string;
  tenant?: string;
  sources: Source[];
};
export type Exclusion = { id: string; field: string; value: string; cidr: boolean; reason: string; by: string; at: string; expires_at: string };
export type Compiled = { id: string; native: string; body: unknown };
export type Hits = { scanned: number; hits: { group: string; count: number; last?: string }[]; truncated: boolean };
export type Running = { state: "ok" | "missing" | "changed" | "failing"; detail?: string };
export type Alert = { rule_id: string; title: string; level: string; group: string; since: string };
export type Rule = { id: string; sha256: string; d: SigmaDetection; exclude: Exclusion[] };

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

// --- Elastic Security: detection rules in Kibana ---

export class ElasticEngine extends SearchEngine implements DetectionEngine {
  private readonly kib: string;
  private readonly space: string;
  private readonly actors: string[];
  constructor(cfg: EngineConfig, key?: string, f: typeof fetch = fetch) {
    super(cfg, key ? `ApiKey ${key}` : undefined, f);
    if (!cfg.kibana_url) throw new Error("detection engine elastic_rules: kibana_url is required");
    this.space = cfg.kibana_space ?? "default";
    this.actors = [...new Set([...cfg.sources.flatMap((s) => (s.entity ? [fieldName(s.entity, s.map)] : [])), "source.ip"])];
    this.kib = `${cfg.kibana_url.replace(/\/+$/, "")}${this.space === "default" ? "" : `/s/${this.space}`}/api/detection_engine/rules`;
  }

  compile(r: Rule, src: Source): Compiled {
    const { d } = r, c = d.correlation, query = this.filter(r, src), n = threshold(d);
    const span = c ? c.spanMs / 1000 : 300, every = Math.max(60, Math.min(span, 300));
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

  private kibana(query = "", method = "GET", body?: unknown): Promise<Response> {
    return call(this.f, this.kib + query, { method, headers: { ...this.headers, "kbn-xsrf": "gtfo" }, body: body === undefined ? undefined : JSON.stringify(body) });
  }

  async put(c: Compiled): Promise<void> {
    const r = await this.kibana("", "PUT", c.body);
    if (r.status === 404) found(await this.kibana("", "POST", c.body), "Kibana detection rules");
  }

  async remove(id: string): Promise<void> { await this.kibana(`?rule_id=gtfo-${id}`, "DELETE"); }

  async running(c: Compiled): Promise<Running> {
    const r = await this.kibana(`?rule_id=gtfo-${c.id}`);
    if (r.status === 404) return { state: "missing" };
    const have = await r.json() as { enabled?: boolean; execution_summary?: { last_execution?: { status?: string; message?: string } } };
    if (!covers(have, c.body)) return { state: "changed", detail: have.enabled === false ? "switched off in Kibana" : "edited in Kibana" };
    const last = have.execution_summary?.last_execution;
    return last?.status === "failed" ? { state: "failing", detail: last.message?.slice(0, 200) } : { state: "ok" };
  }

  async alerts(): Promise<Alert[]> {
    const out = await this.search(`.alerts-security.alerts-${this.space}`, {
      size: 100, sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
      query: { bool: { filter: [{ range: { "@timestamp": { gte: "now-24h" } } }, { term: { "kibana.alert.rule.tags": "GTFO" } }] } },
    });
    return out.hits.hits.map(({ _source: s }) => {
      const v = (k: string) => valueOf(s, k), terms = (v("kibana.alert.threshold_result") as { terms?: unknown } | undefined)?.terms ?? v("kibana.alert.threshold_result.terms");
      // A single-event alert is a copy of the event: the actor is in the field that its log source names.
      const actor = this.actors.map(v).find((x) => x !== undefined && x !== null);
      return {
        rule_id: String(v("kibana.alert.rule.rule_id")).replace(/^gtfo-/, ""), title: String(v("kibana.alert.rule.name")).replace(/^GTFO: /, ""), level: String(v("kibana.alert.severity")),
        group: Array.isArray(terms) ? terms.map((t) => String((t as { value?: unknown }).value)).join(" | ") : String(actor ?? ""), since: String(s["@timestamp"]),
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
  if (!c || typeof c !== "object" || !ENGINES.includes(c.engine)) throw new Error(`detection engine: engine must be one of ${ENGINES.join(", ")}`);
  for (const u of [c.url, c.kibana_url]) if (u !== undefined && !/^https?:\/\//.test(u)) throw new Error("detection engine: a URL must start with http:// or https://");
  if (!Array.isArray(c.sources)) throw new Error("detection engine: sources must be a list");
  for (const s of c.sources) if (!s?.logsource || !(s.selector || s.index)) throw new Error("detection engine: each source needs a logsource and a selector (Loki) or an index (Elastic, OpenSearch)");
  if (c.tenant !== undefined && !/^[A-Za-z0-9_-]{1,64}$/.test(c.tenant)) throw new Error("detection engine: tenant has unexpected characters");
  if (c.kibana_space !== undefined && !/^[a-z0-9_-]{1,64}$/.test(c.kibana_space)) throw new Error("detection engine: kibana_space has unexpected characters");
  return c;
}

export function createEngine(cfg: EngineConfig, key?: string, f: typeof fetch = fetch): DetectionEngine | null {
  switch (cfg.engine) {
    case "none": return null;
    case "loki": return new LokiEngine(cfg, key, f);
    case "elastic_rules": return new ElasticEngine(cfg, key, f);
    case "opensearch_security": return new SecurityAnalyticsEngine(cfg, key, f);
    case "opensearch_alerting": return new AlertingEngine(cfg, key, f);
  }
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
