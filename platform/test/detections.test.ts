// Detection rules under version control (spec section 8) and ANTEX's event record (spec 3.4).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Signer, verifyFeedSignature, verifySignature } from "../src/shared/signing.ts";
import { DetectionManager, readFrameworks, readPacks, type ManagerOpts } from "../src/detections/manager.ts";
import { createEngine, ElasticEngine, flatLogql, LokiEngine, parseEngineConfig, sourceFor, type Compiled, type DetectionEngine, type Hits, type Running, type Source } from "../src/detections/engines.ts";
import { AlertingEngine, SecurityAnalyticsEngine } from "../src/detections/opensearch.ts";
import { fires, parseSigma, toDsl } from "../src/detections/sigma.ts";
import { MemoryStore } from "../src/telemetry/store.ts";
import { Hub } from "../src/control/hub.ts";
import { Accounts } from "../src/control/accounts.ts";
import { createGtfoServer } from "../src/control/server.ts";

const tmp = () => mkdtempSync(join(tmpdir(), "gtfo-det-"));
const src: Source = { logsource: { category: "webserver" }, selector: `{service="edge"}`, index: "web-*", entity: "c-ip", map: { "c-ip": "addr", "cs-user-agent": "ua" } };
const sigma = (match = "badbot", id = "11111111-2222-4333-8444-555555555555") => `title: Bad Bot
id: ${id}
status: experimental
description: A test rule.
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|contains: '${match}'
  condition: selection
falsepositives:
  - None known
level: high
`;
const samples = (match = "badbot") => [
  { rule: "bad", expect: true, why: "named", event: { "cs-user-agent": `x ${match} y` } },
  { rule: "bad", expect: false, why: "a browser", event: { "cs-user-agent": "Mozilla/5.0" } },
].map((x) => JSON.stringify(x)).join("\n");
const pack = (match?: string) => [{ path: "sigma/bad.yml", content: sigma(match) }, { path: "tests/sigma.jsonl", content: samples(match) }];
const ID = "11111111-2222-4333-8444-555555555555";

class Fake implements DetectionEngine {
  readonly name = "fake";
  rules = new Map<string, string>(); hits: Hits = { scanned: 5000, hits: [], truncated: false }; down = false; count = 10;
  private loki = new LokiEngine({ engine: "loki", url: "http://x", sources: [] });
  compile(...a: Parameters<DetectionEngine["compile"]>): Compiled { return this.loki.compile(...a); }
  async backtest() { return structuredClone(this.hits); }
  async sample() { return { count: this.count, events: [{ addr: "192.0.2.1" }] }; }
  async put(c: Compiled) { if (this.down) throw new Error("engine down"); this.rules.set(c.id, c.native); }
  async remove(id: string) { this.rules.delete(id); }
  async running(c: Compiled): Promise<Running> { const h = this.rules.get(c.id); return { state: h === undefined ? "missing" : h === c.native ? "ok" : "changed" }; }
  async alerts() { return []; }
}
function setup(o: Partial<ManagerOpts> = {}) {
  const engine = new Fake(), events: string[] = [], clock = { t: Date.parse("2027-01-01T00:00:00Z") }, keys = tmp();
  const signer = new Signer(keys);
  const opts: ManagerOpts = { signer, engine, sources: [src], now: () => clock.t, emit: (e) => events.push(e.event), statePath: join(keys, "detections.json"), ...o };
  return { engine, events, clock, signer, opts, m: new DetectionManager(opts) };
}
const status = (e: number) => (x: unknown) => (x as { status?: number }).status === e;
const row = (m: DetectionManager) => m.list().find((r) => (r as { id: string }).id === ID) as { status: string; blockers: string[]; version: number; deployed?: { v: number; error?: string } };

test("a rule runs only after samples, a backtest with verdicts, and a second person", async () => {
  const { m, engine, signer } = setup();
  m.importPack("web", pack(), "dana", "test");
  assert.equal(row(m).status, "draft");
  await assert.rejects(m.approve(ID, 1, "lee"), /not backtested/);
  engine.hits.hits = [{ group: "192.0.2.9", count: 3 }];
  await m.backtest(ID, 14, "dana");
  await assert.rejects(m.approve(ID, 1, "lee"), /without a verdict/);
  m.verdict(ID, "192.0.2.9", "false_positive", "our monitoring", "dana");
  await assert.rejects(m.approve(ID, 1, "lee"), /false positive/);
  m.verdict(ID, "192.0.2.9", "attack", "our test agent", "kim");
  await assert.rejects(m.approve(ID, 1, "dana"), status(403), "the importer");
  await assert.rejects(m.approve(ID, 1, "Kim"), status(403), "who gave a verdict");
  assert.equal(engine.rules.size, 0);
  const r = await m.approve(ID, 1, "lee");
  assert.ok(engine.rules.has(ID));
  const a = r.versions[0].approval!;
  assert.ok(verifySignature({ rule_id: ID, version: 1, sha256: r.versions[0].sha256, approver: "lee", approved_at: a.at }, a.signature, signer.publicKeyPem));
});

test("the gate: samples, too few events, a stale backtest, reserved approvers, a broad rule", async () => {
  const { m, engine, clock } = setup({ reservedApprovers: ["bot"] });
  assert.match(m.importPack("web", [{ path: "sigma/bad.yml", content: sigma() }], "dana", "t").rules[0].result, /samples fail/);
  assert.match(row(m).blockers[0], /samples/);
  m.importPack("web", pack(), "dana", "t");
  engine.hits = { scanned: 5, hits: [], truncated: false }; await m.backtest(ID, 1, "dana");
  await assert.rejects(m.approve(ID, 2, "lee"), /only 5 events/);
  engine.hits = { scanned: 500, hits: [], truncated: true }; await m.backtest(ID, 1, "dana");
  await assert.rejects(m.approve(ID, 2, "lee"), /too broad/);
  engine.hits.truncated = false; await m.backtest(ID, 1, "dana");
  await assert.rejects(m.approve(ID, 2, "BOT"), status(403));
  clock.t += 8 * 86_400_000;
  await assert.rejects(m.approve(ID, 2, "lee"), /older than 7 days/);
  await assert.rejects(m.approve(ID, 1, "lee"), status(409), "not the newest");
});

test("a new version waits while the old one runs; rollback; retire; the history survives a restart", async () => {
  const { m, engine, opts } = setup();
  m.importPack("web", pack(), "dana", "t"); await m.backtest(ID, 1, "dana"); await m.approve(ID, 1, "lee");
  const one = engine.rules.get(ID);
  assert.equal(m.importPack("web", pack(), "dana", "t").rules[0].result, "unchanged");
  m.importPack("web", pack("worsebot"), "dana", "t");
  assert.equal(engine.rules.get(ID), one); assert.equal(row(m).status, "update");
  await assert.rejects(m.rollback(ID, 2, "lee"), /only an approved version/);
  await m.backtest(ID, 1, "dana"); await m.approve(ID, 2, "lee");
  assert.match(engine.rules.get(ID)!, /worsebot/);
  const again = new DetectionManager(opts);
  await again.rollback(ID, 1, "lee");
  assert.equal(engine.rules.get(ID), one);
  await again.retire(ID, "not needed", "lee");
  assert.equal(engine.rules.size, 0); assert.equal(row(again).status, "retired");
  writeFileSync(opts.statePath!, "{broken");
  assert.throws(() => new DetectionManager(opts), "a damaged history is not silently replaced");
});

test("the sweep puts back what is missing or edited, retries an engine that was down, and sees silence", async () => {
  const { m, engine, events, clock } = setup();
  m.importPack("web", pack(), "dana", "t"); await m.backtest(ID, 1, "dana");
  engine.down = true; await m.approve(ID, 1, "lee");
  assert.match(row(m).deployed!.error!, /engine down/);
  engine.down = false; await m.sweep(); assert.ok(engine.rules.has(ID));
  clock.t += 600_000;
  for (const change of [() => engine.rules.delete(ID), () => engine.rules.set(ID, "harmless")]) {
    change(); await m.sweep(); const was = engine.rules.get(ID); assert.match(was!, /badbot/);
    await m.sweep();
  }
  assert.equal(events.filter((e) => e === "detection_drift").length, 2);
  clock.t += 3_700_000; engine.count = 0; await m.sweep(); await m.sweep();
  assert.equal(events.filter((e) => e === "detection_source_silent").length, 1);
});

test("an exclusion is exact, ends by itself, reaches the engine, and voids the backtest", async () => {
  const { m, engine, clock } = setup();
  m.importPack("web", pack(), "dana", "t"); await m.backtest(ID, 1, "dana");
  const ok = { field: "c-ip", value: "192.0.2.0/24", reason: "uptime probes", days: 2 };
  for (const bad of [{ value: "*" }, { value: "10.0.0.0/8" }, { days: 400 }, { reason: "" }, { field: "a|re" }]) await assert.rejects(m.exclude(ID, { ...ok, ...bad }, "lee"), status(400));
  await m.exclude(ID, ok, "lee");
  await assert.rejects(m.approve(ID, 1, "lee"), /exclusions changed/);
  await m.backtest(ID, 1, "dana"); await m.approve(ID, 1, "lee");
  assert.match(engine.rules.get(ID)!, /192\.0\.2/);
  clock.t += 3 * 86_400_000; await m.sweep();
  assert.doesNotMatch(engine.rules.get(ID)!, /192\.0\.2/);
});

test("import: foreign ids, non-ASCII, blocking network rules and unknown sids are refused; suricata runs by feed", async () => {
  const { m, signer } = setup();
  m.importPack("web", pack(), "dana", "t");
  assert.match(m.importPack("other", pack("x"), "eve", "t").rules[0].detail!, /belongs to the pack web/);
  const net = (l: string) => m.importPack("net", [{ path: "suricata/a.rules", content: l }], "dana", "t").rules[0];
  assert.equal(net(`drop http any any -> any any (msg:"x"; sid:10260101; rev:1;)`).result, "refused");
  assert.equal(net(`alert http any any -> any any (msg:"x"; sid:1; rev:1;)`).result, "refused");
  const line = `alert http any any -> any any (msg:"lab"; http.user_agent; content:"lab"; sid:10260199; rev:1;)`;
  assert.equal(net(line).result, "imported");
  const id = "suricata-10260199";
  assert.doesNotMatch(m.suricataFeed().content, /10260199/);
  await assert.rejects(m.approve(id, 1, "lee"), /tested outside/);
  m.testedOutside(id, "replayed a capture of the lab run in Suricata", "kim");
  await assert.rejects(m.approve(id, 1, "kim"), status(403));
  await m.approve(id, 1, "lee");
  const f = m.suricataFeed(); assert.ok(f.content.includes(line));
  assert.ok(verifyFeedSignature(f.content, f.signature, signer.publicKeyPem));
  assert.throws(() => m.importPack("../x", pack(), "dana", "t"), status(400));
});

test("shipped packs: every rule loads, every sample is right, each rule is clean in one engine or says why not", () => {
  const dir = fileURLToPath(new URL("../../packs", import.meta.url));
  const { m } = setup({ frameworks: readFrameworks(dir) });
  for (const p of readPacks(dir)) for (const r of m.importPack(p.pack, p.files, "shipped-pack", "t").rules) assert.equal(r.result, "imported", `${p.pack} ${r.path}: ${r.detail}`);
  assert.ok(m.rules.size > 30);
  for (const r of m.rules.values()) assert.ok(r.frameworks?.attack?.length && r.frameworks.d3fend.length && r.frameworks.cis.length && r.frameworks.nydfs.length, `${r.path} has no framework mapping`);
  for (const r of m.rules.values()) for (const t of (m.detail(r.id) as { tags?: string[] }).tags ?? []) if (/^attack\.t\d/.test(t)) assert.ok(r.frameworks!.attack.includes(t.slice(7).toUpperCase()), `${r.path}: tag ${t} is not in frameworks.json`);
  for (const p of readdirSync(dir)) for (const f of readPacks(dir).find((x) => x.pack === p)?.files ?? []) assert.doesNotMatch(f.content, /[^\x09\x0a\x0d\x20-\x7e]/, f.path);
});

test("baseline pack: every rule compiles for every engine, and the example settings name a source for each", () => {
  const dir = fileURLToPath(new URL("../../packs", import.meta.url)), pack = readPacks(dir).find((p) => p.pack === "baseline-first-rules")!;
  const cfg = parseEngineConfig(JSON.parse(readFileSync(join(dir, "../deploy/detection-engine.example.json"), "utf8")));
  const engines = [new LokiEngine(cfg), new ElasticEngine({ ...cfg, engine: "elastic_rules", kibana_url: "http://kb" }), new SecurityAnalyticsEngine({ ...cfg, engine: "opensearch_security" }), new AlertingEngine({ ...cfg, engine: "opensearch_alerting" })];
  const rules = pack.files.filter((f) => f.path.startsWith("sigma/"));
  assert.equal(rules.length, 15);
  for (const f of rules) {
    const d = parseSigma(f.content), source = sourceFor(d.logsource, cfg.sources);
    assert.ok(source, `${f.path}: no source for ${JSON.stringify(d.logsource)}`);
    for (const e of engines) assert.ok(e.compile({ id: d.id, sha256: "a".repeat(64), d, exclude: [] }, source).native, `${f.path} on ${e.name}`);
  }
});

test("Loki: a rule file the ruler accepts, its own layout of the query, the API without a directory", async () => {
  const d = parseSigma(sigma()), r = { id: ID, sha256: "a".repeat(64), d, exclude: [] }, dir = tmp(), calls: string[] = [];
  const e = new LokiEngine({ engine: "loki", url: "http://loki/", rules_dir: dir, sources: [] }, undefined, (async (u: string) => { calls.push(u); return Response.json({ data: { groups: [{ name: `gtfo_${ID}`, rules: [{ name: "x", health: "ok", query: c.native.replace(/"\(\?i\)[^"]*"/, (q) => "`" + JSON.parse(q) + "`").replace("count_over_time(", "count_over_time( ") }] }] } }); }) as unknown as typeof fetch);
  const c = e.compile(r, src);
  await e.put(c);
  const file = join(dir, "fake", `gtfo-${ID}.yml`);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).groups[0].rules[0].labels.gtfo_rule_id, ID);
  assert.equal((await e.running(c)).state, "ok");
  writeFileSync(file, "{}"); assert.equal((await e.running(c)).state, "changed");
  await e.remove(ID); assert.equal((await e.running(c)).state, "missing");
  assert.equal(flatLogql('{a="b"} | (x=~"a\\\\sb" and y="1,2")'), flatLogql('{a="b"}|( x=~`a\\sb` , y=`1,2` )'));
  assert.notEqual(flatLogql('x="a and b"'), flatLogql('x="a,b"'));
});

test("Kibana: rules by the detection engine API, in a space, edits are noticed, a backtest never looks cleaner than it is", async () => {
  const d = parseSigma(sigma()), r = { id: ID, sha256: "a".repeat(64), d, exclude: [] };
  const store = new Map<string, unknown>(), paths = new Set<string>(); let answer: unknown = {};
  const f = (async (u: string, i: RequestInit = {}) => {
    const url = new URL(u), m = i.method ?? "GET";
    if (url.pathname.endsWith("_search")) return Response.json(answer);
    paths.add(url.pathname);
    assert.equal(new Headers(i.headers).get("authorization"), "ApiKey k"); assert.ok(new Headers(i.headers).get("kbn-xsrf"));
    if (m === "GET") return store.has(ID) ? Response.json({ ...(store.get(ID) as object), created_at: "x" }) : new Response("", { status: 404 });
    if (m === "PUT" && !store.has(ID)) return new Response("", { status: 404 });
    if (m === "DELETE") store.delete(ID); else store.set(ID, JSON.parse(String(i.body)));
    return Response.json({});
  }) as typeof fetch;
  const e = new ElasticEngine({ engine: "elastic_rules", url: "http://es", kibana_url: "http://kb", kibana_space: "soc", sources: [] }, "k", f), c = e.compile(r, src);
  assert.equal((await e.running(c)).state, "missing");
  await e.put(c); assert.equal((await e.running(c)).state, "ok");
  store.set(ID, JSON.parse(JSON.stringify(store.get(ID)).replaceAll("badbot", "harmless"))); assert.equal((await e.running(c)).state, "changed");
  await e.remove(ID); assert.equal(store.size, 0);
  assert.deepEqual([...paths], ["/s/soc/api/detection_engine/rules"]);
  answer = { hits: { total: { value: 9 }, hits: [] }, aggregations: { g: { buckets: [], sum_other_doc_count: 0 } } };
  assert.equal((await e.backtest(r, src, 1)).truncated, true, "9 events match but none carries the grouping field");
  const a = { "@timestamp": "2027-01-01T00:00:00Z", "kibana.alert.rule.rule_id": `gtfo-${ID}`, "kibana.alert.rule.name": "GTFO: Bad Bot", "kibana.alert.severity": "high" };
  answer = { hits: { total: { value: 2 }, hits: [{ _source: { ...a, addr: "203.0.113.5" } }, { _source: { ...a, "kibana.alert.threshold_result": { terms: [{ field: "addr", value: "203.0.113.8" }] } } }] } };
  const named = new ElasticEngine({ engine: "elastic_rules", url: "http://es", kibana_url: "http://kb", sources: [src] }, "k", f);
  assert.deepEqual((await named.alerts()).map((x) => [x.rule_id, x.group]), [[ID, "203.0.113.5"], [ID, "203.0.113.8"]], "the actor is named");
  assert.throws(() => createEngine({ engine: "elastic_rules", url: "http://es", sources: [] }), /kibana_url/);
});

// Like the plugins: an id of their own, defaults added, `null` written out.
function openSearch() {
  const docs = new Map<string, { kind: string; body: Record<string, unknown> }>(), calls: string[] = []; let n = 0;
  const f = (async (u: string, i: RequestInit = {}) => {
    const url = new URL(u), m = i.method ?? "GET", kind = /(monitors|rules|detectors|logtype)/.exec(url.pathname)?.[1] ?? "", at = url.pathname.split(`/${kind}/`)[1];
    calls.push(`${m} ${url.pathname}${url.search}`);
    if (at === "alerts" || url.pathname.endsWith("/alerts")) return Response.json({ alerts: [] });
    if (at === "_search") return Response.json({ hits: { hits: [...docs].filter(([, d]) => d.kind === kind).map(([_id, d]) => ({ _id, _source: d.body })) } });
    if (m === "DELETE") { docs.delete(at); return Response.json({}); }
    const id = at ?? `id${++n}`, text = String(i.body), sent = JSON.parse(text);
    const body = kind === "rules" ? { title: sent.title, category: url.searchParams.get("category"), rule: text } : { ...sent, last_update_time: ++n, user: null, schema_version: 8 };
    docs.set(id, { kind, body });
    return Response.json({ _id: id, [kind.slice(0, -1)]: body });
  }) as typeof fetch;
  return { docs, calls, f, kinds: () => [...docs.values()].map((d) => d.kind).sort() };
}

test("OpenSearch Alerting: one monitor per rule, found again by name, edits are noticed after a restart too", async () => {
  const o = openSearch(), cfg = { engine: "opensearch_alerting" as const, url: "http://os", sources: [] }, r = { id: ID, sha256: "a".repeat(64), d: parseSigma(sigma()), exclude: [] };
  const e = new AlertingEngine(cfg, "gtfo:pw", o.f), c = e.compile(r, src);
  assert.equal((await e.running(c)).state, "missing");
  await e.put(c); await e.put(c);
  assert.deepEqual(o.kinds(), ["monitors"], "a second write updates the first");
  assert.equal((await e.running(c)).state, "ok");
  const [id, d] = [...o.docs][0], good = d.body;
  for (const engine of [e, new AlertingEngine(cfg, undefined, o.f)]) {
    o.docs.set(id, { kind: "monitors", body: { ...good, enabled: false } });
    assert.match((await engine.running(c)).detail ?? "", /switched off/);
    await engine.put(c); assert.equal((await engine.running(c)).state, "ok");
  }
  await e.remove(ID); assert.equal(o.docs.size, 0);
});

test("OpenSearch Security Analytics: a Sigma rule with a detector; what it cannot run as tested becomes a monitor", async () => {
  const o = openSearch(), e = new SecurityAnalyticsEngine({ engine: "opensearch_security", url: "http://os", sources: [] }, undefined, o.f);
  const d = parseSigma(sigma()), x = { id: "x", field: "c-ip", value: "192.0.2.0/24", cidr: true, reason: "", by: "", at: "", expires_at: "" };
  const single = { ...src, index: "logs-proxy", filter: undefined, map: { "c-ip": "remote_addr", "cs-user-agent": "ua" } };
  const c = e.compile({ id: ID, sha256: "a".repeat(64), d, exclude: [] }, single), rule = JSON.parse(c.native);
  assert.deepEqual(rule.detection, { s0: { "ua|re": ".*[bB][aA][dD][bB][oO][tT].*" }, condition: "s0" }, "the index's field name, and both cases");
  assert.match(rule.date, /^\d{4}\/\d\d\/\d\d$/);
  const kind = (text: string, exclude = [] as typeof x[]) => (e.compile({ id: ID, sha256: "a", d: parseSigma(text), exclude }, single).body as { kind: string }).kind;
  assert.equal(kind(sigma(), [x]), "monitor", "an exclusion");
  assert.equal((e.compile({ id: ID, sha256: "a", d, exclude: [] }, { ...single, index: "logs-*" }).body as { kind: string }).kind, "monitor", "detectors take no index pattern");
  assert.equal(kind(sigma().replace("cs-user-agent|contains: 'badbot'", "sc-status|gte: 400")), "monitor", "a number comparison");
  // No backslash, space, quote or slash reaches OpenSearch: its Sigma backend would change them.
  const hard = e.compile({ id: ID, sha256: "a", d: parseSigma(sigma("a b/c\"d.e")), exclude: [] }, single);
  assert.doesNotMatch(JSON.parse(hard.native).detection.s0["ua|re"].replace(/\[[^\]]*\]/g, ""), /[\\ "/]/);
  await e.put(c); await e.put(c);
  assert.deepEqual(o.kinds(), ["detectors", "logtype", "rules"]); assert.equal((await e.running(c)).state, "ok");
  const det = [...o.docs].find(([, v]) => v.kind === "detectors")!;
  o.docs.set(det[0], { kind: "detectors", body: { ...det[1].body, enabled: false } }); assert.equal((await e.running(c)).state, "changed");
  o.docs.set(det[0], { kind: "detectors", body: { ...det[1].body, triggers: [] } }); assert.match((await e.running(c)).detail ?? "", /no longer raises/);
  const wide = e.compile({ id: ID, sha256: "b".repeat(64), d, exclude: [] }, { ...single, index: "a,b" });
  assert.equal((wide.body as { kind: string }).kind, "monitor");
  await e.put(wide); assert.deepEqual(o.kinds(), ["logtype", "monitors"], "the detector of the earlier version is gone");
  await e.remove(ID); assert.deepEqual(o.kinds(), ["logtype"]);
});

test("numbers compare as numbers, log sources match by every key, the config is checked", () => {
  const d = parseSigma(sigma().replace("cs-user-agent|contains: 'badbot'", "sc-status: 404"));
  assert.ok(fires(d, [{ "sc-status": 404 }]) && fires(d, [{ "sc-status": "404" }]));
  assert.match(JSON.stringify(toDsl(d.base[0].tree)), /"term":\{"sc-status":404\}/);
  assert.equal(sourceFor({ category: "webserver", product: "iis" }, [src]), undefined);
  assert.equal(sourceFor({ category: "webserver" }, [src]), src);
  for (const bad of [{ engine: "splunk", sources: [] }, { engine: "elastic_watcher", sources: [] }, { engine: "elastic_rules", kibana_space: "../x", sources: [] }, { engine: "loki", url: "file:///etc", sources: [] }, { engine: "loki", tenant: "../x", sources: [] }, { engine: "loki", sources: [{ logsource: {} }] }]) assert.throws(() => parseEngineConfig(bad));
});

test("ANTEX's records: stored once, never as benign history, kept by ANTEX when the store is down", async () => {
  const dir = tmp(), store = new MemoryStore(), hub = new Hub(dir, store);
  const ev = [{ ts: "2027-01-01T00:00:00Z", client: "192.0.2.5", event: "request", component: "edge", state: "suspect", path: "/x" }];
  assert.deepEqual(await hub.ingestAntex("b1", ev, 0), { stored: 1, duplicate: false });
  assert.deepEqual(await hub.ingestAntex("b1", ev, 0), { stored: 0, duplicate: true });
  const { records } = await store.query({ limit: 100 } as never);
  const mine = records.filter((r) => r.component === "antex");
  assert.equal(mine.length, 1); assert.notEqual(mine[0].stage, "normal"); assert.notEqual(mine[0].labels.antex_state, "normal");
  const push = store.push.bind(store);
  store.push = async () => { throw new Error("Loki push failed: 503"); };
  await assert.rejects(hub.ingestAntex("b2", ev, 0));
  store.push = async () => { throw new Error("Loki push failed: 400"); };
  assert.equal((await hub.ingestAntex("b2", ev, 0)).duplicate, false, "a batch that can never be stored does not block the rest");
  store.push = push; rmSync(dir, { recursive: true, force: true });
});

test("over HTTP: machines and operators draft, only a signed-in approver decides, only an admin sets the engine", async () => {
  const dir = tmp(), hub = new Hub(dir, new MemoryStore()), { m, engine } = setup(), accounts = new Accounts(join(dir, "accounts.json"));
  for (const [n, r] of [["root", "admin"], ["dana", "operator"], ["lee", "approver"], ["vic", "viewer"]] as const) accounts.create(n, `password-of-${n}`, r);
  const { server } = createGtfoServer({ hub, ingestToken: "machine-token-0123", tradecraftToken: "artrekha-token-0123", accounts, detections: m, log: () => {}, setDetectionEngine: () => {} } as never);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const call = (method: string, path: string, token?: string, body?: unknown) => fetch(base + path, { method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const login = async (u: string) => ((await (await call("POST", "/api/auth/login", undefined, { username: u, password: `password-of-${u}` })).json()) as { token: string }).token;
  const [root, dana, lee, vic] = await Promise.all(["root", "dana", "lee", "vic"].map(login)), bot = "machine-token-0123";
  const expect = async (want: number, ...a: Parameters<typeof call>) => { const r = await call(...a); assert.equal(r.status, want, `${a[0]} ${a[1]}: ${await r.text()}`); };
  try {
    await expect(401, "GET", "/api/detections");
    await expect(403, "POST", "/api/detections/import", vic, { pack: "web", files: pack() });
    await expect(200, "POST", "/api/detections/import", bot, { pack: "web", files: pack() });
    await expect(200, "POST", `/api/detections/${ID}/backtest`, bot, { days: 1 });
    await expect(403, "POST", `/api/detections/${ID}/approve`, bot, { version: 1 });
    await expect(403, "POST", `/api/detections/${ID}/approve`, dana, { version: 1 });
    await expect(403, "POST", `/api/detections/${ID}/verdict`, bot, { group: "x", verdict: "attack", note: "looks bad" });
    await expect(200, "POST", `/api/detections/${ID}/approve`, lee, { version: 1 });
    assert.ok(engine.rules.has(ID));
    await expect(403, "PUT", "/api/detections/engine", lee, { engine: "none", sources: [] });
    await expect(400, "PUT", "/api/detections/engine", root, { engine: "splunk", sources: [] });
    await expect(200, "PUT", "/api/detections/engine", root, { engine: "none", sources: [] });
    await expect(200, "GET", `/api/detections/${ID}`, vic);
    await expect(404, "GET", "/api/detections/nope", vic);
    const feed = await call("GET", "/api/feeds/detections.json"), text = await feed.text(), sig = await (await call("GET", "/api/feeds/detections.json.sig")).text();
    assert.ok(text.includes(ID)); assert.equal(sig.trim(), feed.headers.get("x-gtfo-signature"));
    await expect(401, "POST", "/api/ingest/antex", undefined, { batch: "b", events: [] });
    // Intel cycle: ARTREKHA's token brings drafts into its own packs and opens nothing else.
    const cycle = "artrekha-token-0123", own = "22222222-2222-4333-8444-555555555555", draft = { pack: "artrekha-tools", files: [{ path: "sigma/bad.yml", content: sigma("nuclei", own) }, { path: "tests/sigma.jsonl", content: samples("nuclei") }], origin: "artrekha:gtfo:tool:nuclei@0123456789ab" };
    await expect(403, "POST", "/api/detections/import", cycle, { ...draft, pack: "web" });
    await expect(200, "POST", "/api/detections/import", cycle, draft);
    for (const [m, p, b] of [["GET", "/api/detections"], ["POST", `/api/detections/${own}/backtest`, { days: 1 }], ["POST", `/api/detections/${own}/approve`, { version: 1 }], ["POST", "/api/ingest/antex", { batch: "c", events: [] }], ["POST", "/api/ingest/leadup", {}]] as const) await expect(401, m, p, cycle, b);
    const mine = m.list().find((r) => (r as { id: string }).id === own) as { status: string; imported_by: string };
    assert.deepEqual([mine.status, mine.imported_by, engine.rules.has(own)], ["draft", "artrekha", false]);
    await expect(400, "POST", "/api/ingest/antex", bot, { batch: "b", events: ["x"] });
    await expect(200, "POST", "/api/ingest/antex", bot, { batch: "b:0-9", events: [{ event: "request", client: "192.0.2.1" }] });
    assert.equal(hub.overview().watches.total, 0, "a record of ANTEX is not a signal: nothing is watched or fenced");
  } finally { server.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("frameworks: unknown items are refused, only rules that really run count", async () => {
  const frameworks = { cis: { name: "CIS", edition: "v8.1", url: "https://x", items: { "13.1": "Alerting", "8.9": "Unused" } } };
  const { m, engine } = setup({ frameworks }), map = (x: unknown) => [...pack(), { path: "frameworks.json", content: JSON.stringify({ "sigma/bad.yml": x }) }];
  assert.throws(() => m.importPack("web", map({ cis: ["99.9"] }), "dana", "t"), /no item 99.9/);
  assert.throws(() => m.importPack("web", map({ iso: ["A.8"] }), "dana", "t"), /unknown framework/);
  assert.equal(m.rules.size, 0);
  m.importPack("web", map({ cis: ["13.1"] }), "dana", "t");
  const item = () => m.frameworks()[0].items;
  assert.deepEqual(item(), [{ id: "13.1", title: "Alerting", rules: 1, running: 0 }]);
  await m.backtest(ID, 1, "dana"); await m.approve(ID, 1, "lee"); await m.sweep();
  assert.equal(item()[0].running, 1);
  engine.rules.clear(); engine.down = true;
  (m as unknown as { now: () => number }).now = () => Date.parse("2027-01-02T00:00:00Z"); await m.sweep();
  assert.equal(item()[0].running, 0, "a rule that is gone from the engine is no coverage");
});
