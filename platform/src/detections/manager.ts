// Detection rules under version control: where a rule came from, every version of it, who tested and who
// approved it, and whether the detection engine still runs exactly that (spec section 8).
// Detections alert. They never fence and never change what ANTEX thinks of a client.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { mkEvent, type GtfoEvent } from "../shared/events.ts";
import { sodOk, type Signer } from "../shared/signing.ts";
import { parseRange } from "../shared/net.ts";
import { AuthError } from "../control/accounts.ts";
import type { GitLabMrOrchestrator } from "../iac/gitlab.ts";
import { fires, parseSigma, toSigmaText, valueOf, type SigmaDetection } from "./sigma.ts";
import { sourceFor, type Alert, type Compiled, type DetectionEngine, type Exclusion, type Hits, type Running, type Source } from "./engines.ts";

export type PackFile = { path: string; content: string };
export type Verdict = { verdict: "attack" | "false_positive"; note: string; by: string; at: string };
export type Backtest = Omit<Hits, "hits"> & { at: string; by: string; days: number; engine: string; exclusions: string; hits: (Hits["hits"][number] & { verdict?: Verdict })[] };
export type Version = {
  v: number; sha256: string; text: string; imported_by: string; imported_at: string; origin: string;
  /** Sample results: a rule needs at least one line that must match and one that must not. */
  samples: { total: number; passed: number; failures: string[]; ok: boolean };
  refused?: string; // why this version cannot be a rule at all
  backtest?: Backtest;
  outside?: { note: string; by: string; at: string };
  approval?: { by: string; at: string; signature: string; key_fingerprint: string };
};
export type RuleRecord = {
  id: string; kind: "sigma" | "suricata"; pack: string; path: string; title: string; level: string;
  versions: Version[];
  /** The version that is approved and meant to run. */
  deployed?: { v: number; at: string; by: string; where: "engine" | "feed"; error?: string };
  exclusions: Exclusion[];
  running?: Running & { at: string };
  mr?: { v: number; iid: number; url: string };
  silent?: boolean;
  /** Framework items this rule supports, e.g. { nydfs: ["500.14(a)(2)"] }. Not part of the rule: changing it needs no approval. */
  frameworks?: Record<string, string[]>;
};
export type Framework = { name: string; edition: string; url: string; items: Record<string, string> };

const MAX_VERSIONS = 50, BACKTEST_VALID_MS = 7 * 86_400_000;
const SURICATA_SIDS = [10_260_100, 10_299_999] as const; // above the synthesizer's range
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
const need = (ok: unknown, status: number, why: string): void => { if (!ok) throw new AuthError(status, why); };
const text = (v: unknown, min: number, max: number, what: string): string => {
  const s = String(v ?? "").replace(/[^\x20-\x7e]+/g, " ").trim();
  need(s.length >= min && s.length <= max, 400, `${what}: ${min} to ${max} printable characters`);
  return s;
};

export type ManagerOpts = {
  statePath?: string; signer: Signer; engine: DetectionEngine | null; sources: Source[];
  emit?: (e: GtfoEvent) => void; log?: (s: string) => void; gitlab?: GitLabMrOrchestrator;
  /** Framework items a pack may name: packs/frameworks.json. */
  frameworks?: Record<string, Framework>;
  minRecords?: number; reservedApprovers?: string[]; now?: () => number;
};

export class DetectionManager {
  readonly rules = new Map<string, RuleRecord>();
  private readonly o: ManagerOpts;
  private readonly parsed = new Map<string, SigmaDetection>();
  private coverageCache: { at: number; rows: unknown[] } | null = null;
  constructor(o: ManagerOpts) {
    this.o = o;
    if (o.statePath && existsSync(o.statePath)) {
      // Never start empty over a damaged file: the next save would delete the history.
      for (const r of JSON.parse(readFileSync(o.statePath, "utf8")) as RuleRecord[]) this.rules.set(r.id, r);
    }
  }

  /** Another engine, or other log sources. What was approved is put there by the next sweep. */
  configure(engine: DetectionEngine | null, sources: Source[]): void {
    this.o.engine = engine;
    this.o.sources = sources;
    this.coverageCache = null;
    for (const r of this.rules.values()) {
      if (!r.deployed) continue;
      r.running = undefined;
      r.deployed.where = this.compiled(r, this.version(r, r.deployed.v)).c ? "engine" : "feed";
    }
    this.save();
  }
  get engineName(): string { return this.o.engine?.name ?? "none"; }
  get sources(): Source[] { return this.o.sources; }

  private now(): number { return (this.o.now ?? Date.now)(); }
  private iso(): string { return new Date(this.now()).toISOString(); }
  private save(): void {
    const f = this.o.statePath;
    if (!f) return;
    writeFileSync(f + ".tmp", JSON.stringify([...this.rules.values()], null, 1), { mode: 0o600 });
    renameSync(f + ".tmp", f);
  }
  private event(event: string, r: RuleRecord, detail: string, by = "gtfo"): void {
    this.o.emit?.(mkEvent("detections", { event, client: "control", rule_id: r.id, actor: by, detail: `${r.title}: ${detail}`.slice(0, 300) }));
  }

  // --- import ---

  /** Imports a pack. A changed rule becomes a new draft version; what runs stays until that is approved. */
  importPack(pack: string, files: PackFile[], by: string, origin: string): { rules: { id?: string; path: string; result: string; detail?: string }[] } {
    need(/^[a-z0-9][a-z0-9-]{1,63}$/.test(pack), 400, "pack: lower case letters, digits and dashes");
    need(Array.isArray(files) && files.length > 0 && files.length <= 300 && files.every((f) => typeof f?.path === "string" && typeof f.content === "string" && /^[\w./-]{1,200}$/.test(f.path) && !f.path.includes("..")), 400, "files: 1 to 300 of {path, content}");
    const samples = files.filter((f) => /(^|\/)tests\/sigma\.jsonl$/.test(f.path)).flatMap((f) => f.content.split(/\r?\n/).filter((l) => l.trim()).map((l, i) => {
      try { return JSON.parse(l) as Sample; } catch { throw new AuthError(400, `${f.path} line ${i + 1}: not JSON`); }
    }));
    const map = this.frameworkMap(files);
    const out: { id?: string; path: string; result: string; detail?: string }[] = [];
    for (const f of files) {
      if (/\.ya?ml$/.test(f.path) && /(^|\/)sigma\//.test(f.path)) out.push(this.importSigma(pack, f, samples, by, origin));
      else if (/\.rules$/.test(f.path)) out.push(...this.importSuricata(pack, f, by, origin));
    }
    for (const o of out) {
      const r = o.id && o.result !== "refused" ? this.rules.get(o.id) : undefined, f = r && (map[r.path] ?? map[r.id]);
      if (r && f) r.frameworks = f;
    }
    need(out.length, 400, "the pack has no sigma/*.yml and no suricata/*.rules");
    this.save();
    return { rules: out };
  }

  private frameworkMap(files: PackFile[]): Record<string, Record<string, string[]>> {
    const f = files.find((x) => /(^|\/)frameworks\.json$/.test(x.path)), known = this.o.frameworks ?? {};
    if (!f) return {};
    let map: Record<string, Record<string, string[]>>;
    try { map = JSON.parse(f.content) as typeof map; } catch { throw new AuthError(400, `${f.path}: not JSON`); }
    for (const [rule, m] of Object.entries(map)) for (const [k, ids] of Object.entries(m ?? {})) {
      need(Object.hasOwn(known, k) && Array.isArray(ids), 400, `${f.path}: ${rule}: unknown framework ${k}`);
      for (const id of ids) need(Object.hasOwn(known[k].items, id), 400, `${f.path}: ${rule}: ${k} has no item ${id} in the catalogue`);
    }
    return map;
  }

  /** Per framework item: which rules support it, and which of those really run on logs that arrive. */
  frameworks(): (Omit<Framework, "items"> & { id: string; items: { id: string; title: string; rules: number; running: number }[] })[] {
    return Object.entries(this.o.frameworks ?? {}).map(([id, f]) => ({
      id, name: f.name, edition: f.edition, url: f.url,
      items: Object.entries(f.items).map(([item, title]) => {
        const mine = [...this.rules.values()].filter((r) => r.frameworks?.[id]?.includes(item));
        return { id: item, title, rules: mine.length, running: mine.filter((r) => r.deployed && !r.deployed.error && !r.silent && (r.deployed.where === "feed" || r.running?.state === "ok")).length };
      }).filter((x) => x.rules > 0),
    }));
  }

  private importSigma(pack: string, f: PackFile, samples: Sample[], by: string, origin: string) {
    let d: SigmaDetection;
    try {
      if (/[^\x09\x0a\x0d\x20-\x7e]/.test(f.content)) throw new Error("only ASCII text is accepted");
      d = parseSigma(f.content);
    } catch (e) { return { path: f.path, result: "refused", detail: (e as Error).message }; }
    const stem = f.path.replace(/^.*\//, "").replace(/\.ya?ml$/, "");
    const mine = samples.filter((s) => s.rule === stem);
    const failures = mine.flatMap((s) => {
      const events = s.events?.map(({ t, ...e }) => ({ ...e, ts: 1_750_000_000_000 + Number(t ?? 0) * 1000 })) ?? [s.event ?? {}];
      return fires(d, events) === s.expect ? [] : [`expected ${s.expect ? "a match" : "no match"}: ${String(s.why ?? "").slice(0, 200)}`];
    });
    const both = mine.some((s) => s.expect) && mine.some((s) => !s.expect);
    // The samples belong to the version: changing them changes what was proven.
    return this.add({ id: d.id, kind: "sigma", pack, path: f.path, title: d.title, level: d.level }, f.content, JSON.stringify(mine), by, origin, {
      total: mine.length, passed: mine.length - failures.length, failures: both ? failures : ["needs at least one sample that matches and one that does not", ...failures], ok: both && !failures.length,
    });
  }

  private importSuricata(pack: string, f: PackFile, by: string, origin: string) {
    return f.content.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => {
      const sid = Number(/;\s*sid:\s*(\d+)\s*;/.exec(l)?.[1]), msg = /msg:"([^"]{1,200})"/.exec(l)?.[1];
      const why = !/^alert\s/.test(l) ? "only alert rules are accepted: GTFO detections never block"
        : !msg || !/^alert .+\(.+\)$/.test(l) || /[^\x20-\x7e]/.test(l) ? "not a complete ASCII rule on one line"
        : !(sid >= SURICATA_SIDS[0] && sid <= SURICATA_SIDS[1]) ? `sid must be ${SURICATA_SIDS[0]} to ${SURICATA_SIDS[1]}` : "";
      if (why) return { path: f.path, result: "refused", detail: why };
      return this.add({ id: `suricata-${sid}`, kind: "suricata", pack, path: f.path, title: msg!, level: "medium" }, l + "\n", "", by, origin, { total: 0, passed: 0, failures: [], ok: true });
    });
  }

  private add(meta: Pick<RuleRecord, "id" | "kind" | "pack" | "path" | "title" | "level">, content: string, samples: string, by: string, origin: string, result: Version["samples"]) {
    const hash = sha(samples ? `${content}\0${samples}` : content);
    let r = this.rules.get(meta.id);
    if (r && r.pack !== meta.pack) return { id: meta.id, path: meta.path, result: "refused", detail: `this id belongs to the pack ${r.pack}` };
    const known = r?.versions.find((v) => v.sha256 === hash);
    if (r && known) return { id: r.id, path: meta.path, result: "unchanged", detail: `version ${known.v}` };
    if (!r) { r = { ...meta, versions: [], exclusions: [] }; this.rules.set(r.id, r); }
    else Object.assign(r, { path: meta.path, title: meta.title, level: meta.level });
    const v = (r.versions.at(-1)?.v ?? 0) + 1;
    r.versions.push({ v, sha256: hash, text: content, imported_by: by, imported_at: this.iso(), origin: origin.slice(0, 200), samples: result });
    while (r.versions.length > MAX_VERSIONS) { const i = r.versions.findIndex((x) => x.v !== r!.deployed?.v); r.versions.splice(i, 1); }
    this.event("detection_imported", r, `version ${v} from ${origin}`, by);
    return { id: r.id, path: meta.path, result: result.ok ? "imported" : "imported, samples fail", detail: result.failures[0] ?? `version ${v}` };
  }

  // --- rules ---

  private rule(id: string): RuleRecord { const r = this.rules.get(id); need(r, 404, "no such rule"); return r!; }
  private version(r: RuleRecord, v?: number): Version {
    const x = v === undefined ? r.versions.at(-1) : r.versions.find((y) => y.v === v);
    need(x, 404, "no such version");
    return x!;
  }
  private sigma(x: Version): SigmaDetection {
    let d = this.parsed.get(x.sha256);
    if (!d) { d = parseSigma(x.text); this.parsed.set(x.sha256, d); }
    return d;
  }
  private active(r: RuleRecord): Exclusion[] { const t = this.iso(); return r.exclusions.filter((e) => e.expires_at > t); }
  private exclusionKey(r: RuleRecord): string { return this.active(r).map((e) => e.id).sort().join(","); }

  /** The engine's own form of a version, or why it has none. */
  private compiled(r: RuleRecord, x: Version): { c?: Compiled; src?: Source; why?: string } {
    if (r.kind === "suricata") return { why: "a network rule: the sensor pulls it from GTFO's signed feed" };
    if (!this.o.engine) return { why: "no detection engine is configured" };
    const d = this.sigma(x), src = sourceFor(d.logsource, this.o.sources);
    if (!src) return { why: `no log source for ${Object.values(d.logsource).join(" / ")} is configured` };
    try { return { src, c: this.o.engine.compile({ id: r.id, sha256: x.sha256, d, exclude: this.active(r) }, src) }; } catch (e) { return { why: (e as Error).message }; }
  }

  /** What still stands between a version and approval. */
  blockers(r: RuleRecord, x = this.version(r)): string[] {
    const out: string[] = [];
    if (!x.samples.ok) out.push(`samples: ${x.samples.failures[0]}`);
    const { c, why } = this.compiled(r, x);
    if (!c) return x.outside ? out : [...out, `${why}: describe how it was tested outside GTFO`];
    const b = x.backtest, min = this.o.minRecords ?? 100;
    if (!b) return [...out, "not backtested"];
    if (this.now() - Date.parse(b.at) > BACKTEST_VALID_MS) out.push("the backtest is older than 7 days");
    if (b.exclusions !== this.exclusionKey(r)) out.push("the exclusions changed: backtest again");
    if (b.scanned < min) out.push(`the backtest saw only ${b.scanned} events, at least ${min} needed: are these logs reaching the engine?`);
    if (b.truncated) out.push("more hits than one backtest can list: the rule is too broad");
    const open = b.hits.filter((h) => !h.verdict).length, fp = b.hits.filter((h) => h.verdict?.verdict === "false_positive").length;
    if (open) out.push(`${open} hit(s) without a verdict`);
    if (fp) out.push(`${fp} false positive(s): tighten the rule or exclude the cause`);
    return out;
  }

  async backtest(id: string, days: number, by: string): Promise<Backtest> {
    const r = this.rule(id), x = this.version(r), { c, src, why } = this.compiled(r, x);
    if (!c) throw new AuthError(409, why!);
    need(Number.isInteger(days) && days >= 1 && days <= 30, 400, "days: 1 to 30");
    const exclusions = this.exclusionKey(r);
    const found = await this.o.engine!.backtest({ id: r.id, sha256: x.sha256, d: this.sigma(x), exclude: this.active(r) }, src!, days);
    const old = x.backtest?.hits ?? [];
    x.backtest = { ...found, at: this.iso(), by, days, engine: this.o.engine!.name, exclusions, hits: found.hits.map((h) => ({ ...h, verdict: old.find((o) => o.group === h.group)?.verdict })) };
    this.event("detection_backtested", r, `version ${x.v}: ${found.hits.length} hit group(s) in ${found.scanned} events, ${days} day(s)`, by);
    this.save();
    return x.backtest;
  }

  verdict(id: string, group: string, verdict: unknown, note: unknown, by: string): Backtest {
    const r = this.rule(id), b = this.version(r).backtest, h = b?.hits.find((y) => y.group === group);
    need(h, 404, "no such hit");
    need(verdict === "attack" || verdict === "false_positive", 400, "verdict: attack or false_positive");
    h!.verdict = { verdict: verdict as Verdict["verdict"], note: text(note, 5, 500, "note"), by, at: this.iso() };
    this.event("detection_verdict", r, `${group}: ${verdict}`, by);
    this.save();
    return b!;
  }

  /** For rules that GTFO cannot test itself. */
  testedOutside(id: string, note: unknown, by: string): Version {
    const r = this.rule(id), x = this.version(r);
    need(!this.compiled(r, x).c, 409, "the engine can test this rule: run a backtest");
    x.outside = { note: text(note, 20, 1000, "note"), by, at: this.iso() };
    this.event("detection_tested_outside", r, `version ${x.v}`, by);
    this.save();
    return x;
  }

  private mayApprove(by: string, ...authors: string[]): void {
    const reserved = new Set((this.o.reservedApprovers ?? []).map((s) => s.trim().toLowerCase()));
    need(!reserved.has(by.trim().toLowerCase()), 403, "AUTHORITY_CONCENTRATION: this principal is reserved and may not approve a detection");
    need(authors.every((a) => sodOk(a, by)), 403, "SOD_VIOLATION: who imported or judged this rule cannot approve it");
  }

  async approve(id: string, v: number, by: string): Promise<RuleRecord> {
    const r = this.rule(id), x = this.version(r);
    need(x.v === v, 409, `version ${v} is not the newest one: review version ${x.v}`);
    need(!x.approval, 409, "this version is already approved");
    this.mayApprove(by, x.imported_by, ...(x.outside ? [x.outside.by] : []), ...(x.backtest?.hits.flatMap((h) => (h.verdict ? [h.verdict.by] : [])) ?? []));
    const open = this.blockers(r, x);
    need(!open.length, 409, `not ready: ${open.join("; ")}`);
    const at = this.iso();
    x.approval = { by, at, signature: this.o.signer.sign({ rule_id: r.id, version: x.v, sha256: x.sha256, approver: by, approved_at: at }), key_fingerprint: this.o.signer.fingerprint };
    this.event("detection_approved", r, `version ${x.v}`, by);
    await this.deploy(r, x, by);
    void this.openMr(r, x);
    return r;
  }

  /** Back to a version that was approved before. */
  async rollback(id: string, v: number, by: string): Promise<RuleRecord> {
    const r = this.rule(id), x = this.version(r, v);
    need(x.approval, 409, "only an approved version can be restored");
    this.mayApprove(by);
    this.event("detection_rollback", r, `to version ${v}`, by);
    await this.deploy(r, x, by);
    return r;
  }

  async retire(id: string, reason: unknown, by: string): Promise<RuleRecord> {
    const r = this.rule(id);
    need(r.deployed, 409, "this rule does not run");
    const why = text(reason, 5, 300, "reason");
    if (r.deployed!.where === "engine") await this.o.engine?.remove(r.id);
    r.deployed = undefined; r.running = undefined;
    this.event("detection_retired", r, why, by);
    this.save();
    return r;
  }

  private async deploy(r: RuleRecord, x: Version, by: string): Promise<void> {
    const { c } = this.compiled(r, x);
    r.deployed = { v: x.v, at: this.iso(), by, where: c ? "engine" : "feed" };
    r.running = undefined;
    this.save(); // the decision stands even if the engine is down: the sweep tries again
    if (c) await this.push(r, c);
  }
  private async push(r: RuleRecord, c: Compiled): Promise<void> {
    try { await this.o.engine!.put(c); delete r.deployed!.error; this.event("detection_deployed", r, `version ${r.deployed!.v} on ${this.o.engine!.name}`, r.deployed!.by); }
    catch (e) { r.deployed!.error = (e as Error).message.slice(0, 300); this.event("detection_deploy_failed", r, r.deployed!.error); }
    this.save();
  }

  // --- exclusions ---

  async exclude(id: string, b: { field?: unknown; value?: unknown; reason?: unknown; days?: unknown }, by: string): Promise<Exclusion> {
    const r = this.rule(id);
    need(r.kind === "sigma", 409, "exclusions are for log rules");
    const field = text(b.field, 1, 100, "field"), value = text(b.value, 1, 200, "value"), days = Number(b.days);
    need(!/[|*?"\\]/.test(field) && !/[*?]/.test(value), 400, "an exclusion names one exact value, or an address range");
    need(Number.isInteger(days) && days >= 1 && days <= 90, 400, "days: 1 to 90. An exclusion is a blind spot and has to end");
    this.mayApprove(by);
    const range = value.includes("/") ? parseRange(value) : null;
    need(!range || range.bits >= 16, 400, "a range wider than /16 is not accepted");
    const at = this.iso();
    const e: Exclusion = { id: sha(`${id}${field}${value}${at}`).slice(0, 12), field, value, cidr: !!range, reason: text(b.reason, 5, 300, "reason"), by, at, expires_at: new Date(this.now() + days * 86_400_000).toISOString() };
    r.exclusions.push(e);
    this.event("detection_excluded", r, `${field}=${value} for ${days} day(s): ${e.reason}`, by);
    await this.redeploy(r);
    return e;
  }
  async endExclusion(id: string, ex: string, by: string): Promise<void> {
    const r = this.rule(id), i = r.exclusions.findIndex((e) => e.id === ex);
    need(i >= 0, 404, "no such exclusion");
    const [e] = r.exclusions.splice(i, 1);
    this.event("detection_exclusion_ended", r, `${e.field}=${e.value}`, by);
    await this.redeploy(r);
  }
  private async redeploy(r: RuleRecord): Promise<void> {
    this.save();
    if (r.deployed?.where !== "engine") return;
    const { c, why } = this.compiled(r, this.version(r, r.deployed.v));
    if (c) await this.push(r, c); else { r.deployed.error = why; this.save(); }
  }

  // --- upkeep ---

  private sweeping = false;
  /** Ends exclusions, and makes the engine run what was approved: missing or edited rules are put back. */
  async sweep(): Promise<void> {
    if (this.sweeping) return;
    this.sweeping = true;
    try {
      for (const r of this.rules.values()) {
        const t = this.iso(), over = r.exclusions.filter((e) => e.expires_at <= t);
        if (over.length) {
          r.exclusions = r.exclusions.filter((e) => e.expires_at > t);
          for (const e of over) this.event("detection_exclusion_ended", r, `${e.field}=${e.value} expired`);
          await this.redeploy(r);
        }
        if (r.deployed?.where !== "engine" || !this.o.engine) continue;
        const { c, why } = this.compiled(r, this.version(r, r.deployed.v));
        if (!c) { r.running = { state: "failing", detail: why, at: t }; continue; }
        try {
          const was = r.running?.state, now = await this.o.engine.running(c);
          r.running = { ...now, at: t };
          const grace = this.now() - Date.parse(r.deployed.at) < 180_000;
          if (now.state === "changed" || now.state === "missing") {
            if (grace && !r.deployed.error) continue;
            if (was !== now.state) this.event("detection_drift", r, `${now.state}: ${now.detail ?? "not on the engine"}; putting version ${r.deployed.v} back`);
            await this.push(r, c);
          } else if (now.state === "failing" && was !== "failing") this.event("detection_failing", r, now.detail ?? "");
        } catch (e) { r.running = { state: "failing", detail: (e as Error).message.slice(0, 200), at: t }; }
      }
      await this.watchSources();
      this.save();
    } finally { this.sweeping = false; }
  }

  private lastSourceCheck = 0;
  // A rule over logs that stopped coming never fires and looks healthy.
  private async watchSources(): Promise<void> {
    if (this.now() - this.lastSourceCheck < 3_600_000) return;
    this.lastSourceCheck = this.now();
    for (const row of await this.coverage(true)) {
      for (const id of row.rules) {
        const r = this.rules.get(id)!;
        if (!r.deployed || r.deployed.where !== "engine") continue;
        const silent = row.events_24h === 0;
        if (silent && !r.silent) this.event("detection_source_silent", r, `no ${row.logsource} events in 24 hours: this rule sees nothing`);
        r.silent = silent;
      }
    }
  }

  /** For each log source the rules need: is it connected, does it deliver, and are the fields there? */
  async coverage(fresh = false): Promise<{ logsource: string; rules: string[]; connected: boolean; events_24h: number | null; missing_fields: string[]; note?: string }[]> {
    if (!fresh && this.coverageCache && this.now() - this.coverageCache.at < 300_000) return this.coverageCache.rows as never;
    const groups = new Map<string, { d: SigmaDetection; rules: string[]; fields: Set<string> }>();
    for (const r of this.rules.values()) {
      if (r.kind !== "sigma") continue;
      const d = this.sigma(r.deployed ? this.version(r, r.deployed.v) : this.version(r)), k = Object.values(d.logsource).join(" / ");
      const g = groups.get(k) ?? { d, rules: [], fields: new Set<string>() };
      g.rules.push(r.id); d.fields.forEach((f) => g.fields.add(f));
      groups.set(k, g);
    }
    const rows = await Promise.all([...groups].map(async ([logsource, g]) => {
      const src = this.o.engine ? sourceFor(g.d.logsource, this.o.sources) : undefined;
      const row = { logsource, rules: g.rules, connected: !!src, events_24h: null as number | null, missing_fields: [] as string[], note: undefined as string | undefined };
      if (!src) { row.note = this.o.engine ? "these logs are not connected" : "no detection engine is configured"; return row; }
      if (src.logsource.service === "antex" && !g.d.logsource.service) row.note = "only clients that ANTEX already suspects: connect the access log of the reverse proxy to see everybody";
      try {
        const s = await this.o.engine!.sample(src, 24);
        row.events_24h = s.count;
        if (s.events.length) row.missing_fields = [...g.fields].filter((f) => !s.events.some((e) => valueOf(e, (src.map?.[f] ?? f).replace(/\.keyword$/, "")) !== undefined));
        else if (s.count) row.note = "the events are not JSON: the rules cannot read fields";
      } catch (e) { row.note = (e as Error).message.slice(0, 200); }
      return row;
    }));
    this.coverageCache = { at: this.now(), rows };
    return rows;
  }

  async alerts(): Promise<Alert[]> { return this.o.engine ? this.o.engine.alerts() : []; }

  private async openMr(r: RuleRecord, x: Version): Promise<void> {
    if (!this.o.gitlab) return;
    const name = `detections/${r.pack}/${r.kind === "suricata" ? `${r.id}.rules` : r.path.replace(/^.*\//, "")}`;
    const mr = await this.o.gitlab.createProfileMr(`det-${r.id.slice(-12)}-v${x.v}`, [{ filename: name, content: x.text, action: r.mr ? "update" : "create" }], `GTFO detection: ${r.title} (version ${x.v})`).catch(() => null);
    if (mr) { r.mr = { v: x.v, iid: mr.iid, url: mr.url }; this.save(); } else this.event("detection_mr_failed", r, `version ${x.v}`);
  }

  // --- read side ---

  list(): unknown[] {
    return [...this.rules.values()].map((r) => {
      const x = this.version(r), open = x.approval ? [] : this.blockers(r, x), { c, why } = this.compiled(r, x);
      const status = r.deployed ? (r.deployed.v === x.v || x.approval ? "deployed" : "update") : x.approval ? "retired" : open.length ? "draft" : "ready";
      return {
        id: r.id, kind: r.kind, pack: r.pack, path: r.path, title: r.title, level: r.level, status, blockers: open,
        logsource: r.kind === "sigma" ? Object.values(this.sigma(x).logsource).join(" / ") : "network", engine_note: c ? undefined : why,
        version: x.v, deployed: r.deployed, running: r.running, silent: r.silent, exclusions: this.active(r), mr: r.mr, frameworks: r.frameworks ?? {},
        imported_by: x.imported_by, samples: x.samples, backtest: x.backtest, approved_by: x.approval?.by, outside: x.outside,
      };
    });
  }
  detail(id: string): unknown {
    const r = this.rule(id), x = this.version(r), { c, src, why } = this.compiled(r, x);
    const d = r.kind === "sigma" ? this.sigma(x) : undefined;
    return { ...r, native: c?.native, native_note: why, source: src, description: d?.description, falsepositives: d?.falsepositives, references: d?.references, fields: d?.fields, tags: d?.tags };
  }

  // --- signed feeds, for engines and sensors that pull ---

  private running(): { r: RuleRecord; x: Version }[] { return [...this.rules.values()].filter((r) => r.deployed).sort((a, b) => (a.id < b.id ? -1 : 1)).map((r) => ({ r, x: this.version(r, r.deployed!.v) })); }
  feed(): { content: string; signature: string } {
    const rules = this.running().filter(({ r }) => r.kind === "sigma").map(({ r, x }) => ({
      id: r.id, pack: r.pack, title: r.title, level: r.level, version: x.v, sha256: x.sha256, approval: x.approval,
      sigma: toSigmaText(this.sigma(x), x.text, this.active(r)),
    }));
    const content = JSON.stringify({ format: "gtfo-detections-1", rules }, null, 1) + "\n";
    return { content, signature: this.o.signer.signFeed(content) };
  }
  suricataFeed(): { content: string; signature: string } {
    const content = "# GTFO detections: approved rules, alert only\n" + this.running().filter(({ r }) => r.kind === "suricata").map(({ x }) => x.text).join("");
    return { content, signature: this.o.signer.signFeed(content) };
  }
}

type Sample = { rule: string; expect: boolean; why?: string; event?: Record<string, unknown>; events?: ({ t?: number } & Record<string, unknown>)[] };

/** The framework catalogue beside the packs. */
export function readFrameworks(dir: string): Record<string, Framework> {
  const f = join(dir, "frameworks.json");
  return existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) as Record<string, Framework> : {};
}

/** Packs in a directory: <dir>/<pack>/{sigma,suricata,tests}/... */
export function readPacks(dir: string): { pack: string; files: PackFile[] }[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((p) => statSync(join(dir, p)).isDirectory()).sort().map((pack) => ({
    pack,
    files: [...(existsSync(join(dir, pack, "frameworks.json")) ? [{ path: "frameworks.json", content: readFileSync(join(dir, pack, "frameworks.json"), "utf8") }] : []), ...["sigma", "suricata", "tests"].flatMap((sub) => {
      const at = join(dir, pack, sub);
      return existsSync(at) ? readdirSync(at).filter((n) => /\.(ya?ml|rules|jsonl)$/.test(n)).sort().map((n) => ({ path: `${sub}/${n}`, content: readFileSync(join(at, n), "utf8") })) : [];
    })],
  })).filter((p) => p.files.length);
}
