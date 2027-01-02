// OpenSearch: detectors of Security Analytics, and monitors of the Alerting plugin. Neither lets the caller
// choose an id, so GTFO finds its own objects by name.
import type { Alert, Compiled, DetectionEngine, EngineConfig, Rule, Running, Source } from "./engines.ts";
import { call, covers, exclusionNodes, found, pick, SearchEngine, threshold } from "./search.ts";
import { fieldName, toOpenSearchSigma, type Node } from "./sigma.ts";

type Json = Record<string, unknown>;
type Hit = { _id: string; _source: Json };
type MonitorBody = { kind: "monitor"; monitor: Json };
type DetectorBody = { kind: "detector"; rule: string; detector: Json };

const LEVELS = ["critical", "high", "medium", "low", "informational"];
const severity = (level: string): string => String(LEVELS.indexOf(level) + 1);
const levelOf = (s: unknown): string => LEVELS[Number(s) - 1] ?? "medium";
const UUID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/;

/** `user:password` is sent as Basic, anything else as a bearer token. */
const auth = (key?: string): string | undefined => (key ? (key.includes(":") ? `Basic ${Buffer.from(key).toString("base64")}` : `Bearer ${key}`) : undefined);

// The plugins fill in defaults and rewrite queries, so what they return never equals what was sent. What
// does not change by itself is compared with what they returned when GTFO last wrote it.
function stored(x: Json): string {
  const { last_update_time: _l, enabled_time: _e, user: _u, schema_version: _s, ui_metadata: _m, ...rest } = x;
  const sort = (v: unknown): unknown => (Array.isArray(v) ? v.map(sort) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter(([, y]) => y !== null).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, y]) => [k, sort(y)])) : v);
  return JSON.stringify(sort(rest));
}

const time = (v: unknown): string => new Date(v as number | string).toISOString();

// --- Alerting ---

export class AlertingEngine extends SearchEngine implements DetectionEngine {
  private readonly last = new Map<string, { native: string; stored: string }>();
  constructor(cfg: EngineConfig, key?: string, f: typeof fetch = fetch) { super(cfg, auth(key), f); }

  protected api(path: string, method = "GET", body?: unknown): Promise<Response> {
    return call(this.f, `${this.url}/_plugins/${path}`, { method, headers: this.headers, body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body) });
  }

  compile(r: Rule, src: Source): Compiled { return this.monitor(r, src); }

  protected monitor(r: Rule, src: Source): Compiled {
    const { d } = r, c = d.correlation, n = threshold(d), group = pick(d, src), query = this.filter(r, src);
    // A count needs exactly its own window. A single event is looked for a minute longer: logs arrive late.
    const span = c ? c.spanMs / 1000 : 360, minutes = c ? Math.max(1, Math.min(5, Math.floor(span / 60))) : 5;
    const distinct = c?.field ? { n: { cardinality: { field: fieldName(c.field, src.map) } } } : {};
    const range = { range: { "@timestamp": { from: `{{period_end}}||-${span}s`, to: "{{period_end}}", include_lower: true, include_upper: true, format: "epoch_millis" } } };
    const search = {
      size: 0, track_total_hits: true, query: { bool: { filter: [range, query] } },
      ...(group.length
        ? { aggregations: { g: {
          // An event without the actor's field still has to raise an alert; a count per actor has to ignore it.
          composite: { size: 1000, sources: group.map((f, i) => ({ [`g${i}`]: { terms: { field: fieldName(f, src.map), missing_bucket: !c } } })) },
          ...(c?.field ? { aggregations: distinct } : {}),
        } } }
        : c?.field ? { aggregations: distinct } : {}),
    };
    const trigger = { id: `gtfo-${r.id}`, name: d.title.slice(0, 200), severity: severity(d.level), actions: [] };
    const monitor = {
      type: "monitor", name: `gtfo-${r.id} ${r.sha256.slice(0, 16)}`, enabled: true,
      monitor_type: group.length ? "bucket_level_monitor" : "query_level_monitor",
      schedule: { period: { interval: minutes, unit: "MINUTES" } },
      inputs: [{ search: { indices: this.index(src).split(","), query: search } }],
      triggers: [group.length
        ? { bucket_level_trigger: { ...trigger, condition: { buckets_path: { n: c?.field ? "n" : "_count" }, parent_bucket_path: "g", script: { source: `params.n >= ${n}`, lang: "painless" } } } }
        : { query_level_trigger: { ...trigger, condition: { script: { source: `ctx.results[0].${c?.field ? "aggregations.n.value" : "hits.total.value"} >= ${n}`, lang: "painless" } } } }],
    };
    return { id: r.id, native: JSON.stringify(monitor, null, 2), body: { kind: "monitor", monitor } satisfies MonitorBody };
  }

  private async monitors(id: string): Promise<{ _id: string; monitor: Json }[]> {
    const r = await this.api("_alerting/monitors/_search", "POST", { size: 50, query: { match_phrase: { "monitor.name": `gtfo-${id}` } } });
    if (r.status === 404) return []; // no monitor was ever made here
    return ((await r.json()) as { hits: { hits: Hit[] } }).hits.hits.map((h) => ({ _id: h._id, monitor: (h._source.monitor ?? h._source) as Json }))
      .filter((m) => String(m.monitor.name).startsWith(`gtfo-${id} `));
  }

  private async write(c: Compiled, at?: string): Promise<string> {
    const r = found(await this.api(`_alerting/monitors${at ? `/${at}` : ""}`, at ? "PUT" : "POST", (c.body as MonitorBody).monitor), "OpenSearch Alerting");
    const now = stored(((await r.json()) as { monitor: Json }).monitor);
    this.last.set(c.id, { native: c.native, stored: now });
    return now;
  }

  async put(c: Compiled): Promise<void> {
    const [first, ...more] = await this.monitors(c.id);
    await this.write(c, first?._id);
    for (const m of more) await this.api(`_alerting/monitors/${m._id}`, "DELETE");
  }

  async remove(id: string): Promise<void> {
    for (const m of await this.monitors(id)) await this.api(`_alerting/monitors/${m._id}`, "DELETE");
    this.last.delete(id);
  }

  async running(c: Compiled): Promise<Running> {
    const [m] = await this.monitors(c.id);
    if (!m) return { state: "missing" };
    const have = stored(m.monitor), known = this.last.get(c.id);
    // After a restart GTFO no longer knows the plugin's form of the rule. Writing the approved rule again returns it.
    const want = known?.native === c.native ? known.stored : await this.write(c, m._id);
    if (have !== want) return { state: "changed", detail: m.monitor.enabled === false ? "switched off in OpenSearch" : "edited in OpenSearch" };
    const [bad] = await this.active(`monitorId=${m._id}&alertState=ERROR`);
    return bad ? { state: "failing", detail: String(bad.error_message ?? "the monitor reports an error").slice(0, 200) } : { state: "ok" };
  }

  private async active(filter: string): Promise<Json[]> {
    const r = await this.api(`_alerting/monitors/alerts?size=1000&sortString=start_time&sortOrder=desc&${filter}`);
    return r.status === 404 ? [] : ((await r.json()) as { alerts?: Json[] }).alerts ?? [];
  }

  async alerts(): Promise<Alert[]> {
    return (await this.active("alertState=ACTIVE")).filter((a) => String(a.monitor_name).startsWith("gtfo-")).map((a) => ({
      rule_id: UUID.exec(String(a.monitor_name))?.[0] ?? "", title: String(a.trigger_name), level: levelOf(a.severity),
      group: [(a.agg_alert_content as { bucket_keys?: unknown } | undefined)?.bucket_keys ?? ""].flat().join(" | "), since: time(a.start_time),
    }));
  }
}

// --- Security Analytics ---

/** A log type of its own. The built-in ones rename fields (CommandLine to process.command_line), and then a rule looks at
 *  a field that the index may not have. */
const LOG_TYPE = "gtfo";

export class SecurityAnalyticsEngine extends AlertingEngine {
  compile(r: Rule, src: Source): Compiled {
    // What Security Analytics cannot run as it was tested becomes a monitor on the same cluster. It takes one index
    // or alias, no pattern.
    if (r.d.correlation || src.filter || /[,*?]/.test(this.index(src))) return this.monitor(r, src);
    const base = r.d.base[0], tree: Node = r.exclude.length ? { op: "and", args: [base.tree, ...exclusionNodes(r.exclude).map((arg): Node => ({ op: "not", arg }))] } : base.tree;
    let detection: Json;
    try { detection = toOpenSearchSigma(tree, src.map); } catch { return this.monitor(r, src); }
    const raw = base.raw as Json;
    const title = `${r.d.title} [gtfo-${r.id}]`;
    // JSON is valid YAML. OpenSearch wants dates with slashes, and every list to be there.
    const rule = JSON.stringify({
      title, id: r.id, status: "experimental", description: r.d.description || r.d.title, author: String(raw.author ?? "GTFO"),
      date: String(raw.date ?? "2027-01-01").replaceAll("-", "/"), references: [], tags: r.d.tags, logsource: raw.logsource, detection, falsepositives: ["see GTFO"], level: r.d.level,
    }, null, 2);
    const detector = {
      type: "detector", name: `gtfo ${r.id}`, detector_type: LOG_TYPE, enabled: true, schedule: { period: { interval: 1, unit: "MINUTES" } },
      inputs: [{ detector_input: { description: `GTFO ${r.sha256.slice(0, 16)}`, indices: [this.index(src)], custom_rules: [], pre_packaged_rules: [] } }],
      triggers: [{ id: `gtfo-${r.id}`, name: r.d.title.replace(/[^A-Za-z0-9 _-]+/g, " ").slice(0, 50).padEnd(5, "_"), severity: severity(r.d.level), types: [], ids: [], sev_levels: [], tags: [], actions: [] }],
    };
    return { id: r.id, native: rule, body: { kind: "detector", rule, detector } satisfies DetectorBody };
  }

  private async find(what: "rules" | "detectors", field: string, phrase: string): Promise<Hit[]> {
    const path = what === "rules" ? "rule" : "detector";
    const r = await this.api(`_security_analytics/${what}/_search${what === "rules" ? "?pre_packaged=false" : ""}`, "POST", { size: 1000, query: { nested: { path, query: { match_phrase: { [`${path}.${field}`]: phrase } } } } });
    return r.status === 404 ? [] : ((await r.json()) as { hits: { hits: Hit[] } }).hits.hits.map((h) => ({ _id: h._id, _source: (h._source[path] && typeof h._source[path] === "object" ? h._source[path] : h._source) as Json }));
  }
  private async rules(id: string): Promise<Hit[]> { return (await this.find("rules", "title", `gtfo-${id}`)).filter((h) => String(h._source.title).endsWith(`[gtfo-${id}]`)); }
  private async detectors(id: string): Promise<Hit[]> { return (await this.find("detectors", "name", `gtfo ${id}`)).filter((h) => h._source.name === `gtfo ${id}`); }
  /** The detector as sent, once the rule's id is known. */
  private detector(c: Compiled, rule: string): Json {
    const d = structuredClone((c.body as DetectorBody).detector) as { inputs: { detector_input: { custom_rules: unknown[] } }[]; triggers: { ids: string[] }[] } & Json;
    d.inputs[0].detector_input.custom_rules = [{ id: rule }];
    d.triggers[0].ids = [rule];
    return d;
  }

  async put(c: Compiled): Promise<void> {
    if ((c.body as { kind: string }).kind === "monitor") { await super.put(c); await this.drop(c.id); return; }
    const b = c.body as DetectorBody, [rule] = await this.rules(c.id), [det] = await this.detectors(c.id);
    await this.logType();
    const r = found(await this.api(`_security_analytics/rules${rule ? `/${rule._id}` : ""}?category=${LOG_TYPE}${rule ? "&forced=true" : ""}`, rule ? "PUT" : "POST", b.rule), "Security Analytics rules");
    const id = ((await r.json()) as { _id: string })._id;
    found(await this.api(`_security_analytics/detectors${det ? `/${det._id}` : ""}`, det ? "PUT" : "POST", this.detector(c, id)), "Security Analytics detectors");
    await super.remove(c.id); // an earlier version may have been a monitor
  }

  private async logType(): Promise<void> {
    const r = await this.api("_security_analytics/logtype/_search", "POST", { query: { match: { name: LOG_TYPE } } });
    const have = r.status === 404 ? [] : ((await r.json()) as { hits: { hits: Hit[] } }).hits.hits;
    if (!have.some((h) => h._source.name === LOG_TYPE)) found(await this.api("_security_analytics/logtype", "POST", { name: LOG_TYPE, description: "Rules that GTFO manages", source: "Custom", tags: null }), "Security Analytics log types");
  }

  private async drop(id: string): Promise<void> {
    for (const d of await this.detectors(id)) await this.api(`_security_analytics/detectors/${d._id}`, "DELETE");
    for (const r of await this.rules(id)) await this.api(`_security_analytics/rules/${r._id}?forced=true`, "DELETE");
  }
  async remove(id: string): Promise<void> { await this.drop(id); await super.remove(id); }

  async running(c: Compiled): Promise<Running> {
    if ((c.body as { kind: string }).kind === "monitor") return super.running(c);
    const [[rule], [det]] = await Promise.all([this.rules(c.id), this.detectors(c.id)]);
    if (!rule || !det) return { state: "missing", detail: rule ? "the detector is gone" : "the rule is gone" };
    if (rule._source.rule !== (c.body as DetectorBody).rule) return { state: "changed", detail: "the rule was edited in OpenSearch" };
    const { triggers: _t, ...want } = this.detector(c, rule._id);
    if (!covers(det._source, want)) return { state: "changed", detail: det._source.enabled === false ? "the detector was switched off" : "the detector was edited" };
    if (!(det._source.triggers as { ids?: string[] }[] | undefined)?.some((t) => t.ids?.includes(rule._id))) return { state: "changed", detail: "the detector no longer raises an alert" };
    return { state: "ok" };
  }

  async alerts(): Promise<Alert[]> {
    const mine = new Map((await this.find("detectors", "name", "gtfo")).filter((d) => /^gtfo /.test(String(d._source.name))).map((d) => [d._id, d._source]));
    const r = await this.api(`_security_analytics/alerts?detectorType=${LOG_TYPE}&alertState=ACTIVE&size=1000&sortString=start_time&sortOrder=desc`);
    const list = mine.size && r.status !== 404 ? ((await r.json()) as { alerts?: Json[] }).alerts ?? [] : [];
    return [...await super.alerts(), ...list.filter((a) => mine.has(String(a.detector_id))).map((a) => ({
      rule_id: UUID.exec(String(mine.get(String(a.detector_id))!.name))?.[0] ?? "", title: String(a.trigger_name), level: levelOf(a.severity),
      group: `${(a.related_doc_ids as unknown[] | undefined)?.length ?? 0} event(s)`, since: time(a.start_time),
    }))];
  }
}
