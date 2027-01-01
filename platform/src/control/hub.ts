// GTFO control-plane domain logic (no HTTP): watch records, fence state, ANTEX signal processing,
// signed TTL feed generation, and telemetry relay.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { Signer } from "../shared/signing.ts";
import { Keyring } from "../shared/keyring.ts";
import { clockHealth } from "../shared/clockHealth.ts";
import { FencePlanner, loadSafetyConfig, type FenceEvaluation, type SafetyConfig } from "./fencePlanner.ts";
import { mkEvent, type GtfoEvent } from "../shared/events.ts";
import type { TelemetryStore, TelemetryRecord } from "../telemetry/store.ts";
import { renderFence, type FenceContext, type L7Features, type RenderOptions } from "../iac/renderers.ts";
import { isJa4, mergeRanges, parseRange } from "../shared/net.ts";
import { runPreMrDryRun, type DryRunOptions } from "../iac/dryRun.ts";
import type { GitLabMrOrchestrator } from "../iac/gitlab.ts";

export type WatchRecord = {
  id: string;
  client: string;
  stage: "watch" | "contain";
  antex_state: string; // suspect | confirmed
  created_at: string;
  updated_at: string;
  leadup_count: number;
  evidence: Record<string, unknown>[];
  fence_id: string | null;
  /** Request features seen in the lead-up and the evidence, for L7 scoped rules. */
  l7?: L7Features;
};

export type FenceRecord = {
  id: string;
  client: string;
  indicators: string[]; // IPs, CIDRs, JA4 fingerprints
  mode: "two_speed" | "pure_mr";
  enforcement: "l3_block" | "l7_scoped";
  stage: "active" | "expired" | "released";
  created_at: string;
  expires_at: string;
  released_at: string | null;
  released_by: string | null;
  mr_iid: number | null;
  mr_branch: string | null;
  mr_url: string | null;
  mr_files: string[];
  expiry_mr_iid: number | null;
  expiry_mr_branch: string | null;
  feed_entries: string[]; // lines in the signed TTL feed
  /** Set when an approver released this fence from the review queue. */
  approved_by?: string;
  /** wait | set | failed: <why>. Absent when the MR is for a human to merge. */
  auto_merge?: string;
  /** Last reason the durable MR or its cleanup could not be opened, and when to try again. */
  mr_error?: string;
  mr_attempts?: number;
  mr_next?: number;
  /** The fence MR was never merged and is closed: there is nothing to clean up. */
  expiry_done?: boolean;
  /** G4: a stale_fence event was already raised for this fence; do not raise it again. */
  stale_flagged?: boolean;
};

// A fence the safety rails refused (spec 4.4: "escalating to manual approver review").
export type ReviewRecord = {
  id: string;
  client: string;
  indicators: string[];
  antex_state: string;
  mode: "two_speed" | "pure_mr";
  reasons: string[];
  /** Cannot be approved here: change safety.json, or block it by hand. */
  hard: boolean;
  status: "pending" | "approved" | "rejected";
  signals: number;
  created_at: string;
  updated_at: string;
  decided_by: string | null;
  fence_id: string | null;
};

export type AntexSignal = {
  client: string;
  stage: "watch" | "contain";
  antex_state: string;
  mode?: "two_speed" | "pure_mr";
  evidence?: Record<string, unknown>[];
  indicators?: string[];
};

export type LeadupEntry = {
  ts: string;
  method: string;
  path: string;
  queryKeys: string[];
  headerNames: string[];
  hdrPrint?: string;
  ua: string;
  ja3?: string;
  ja4?: string;
  jarm?: string;
  status: number;
  bytes: number;
  interRequestMs?: number;
};

// Circuit breaker constants (spec section 4.4).
const DEFAULT_MAX_FENCES_PER_HOUR = 20;
const DEFAULT_MAX_MRS_PER_HOUR = 10;
const DEFAULT_FENCE_TTL_DYNAMIC = "24h";
const DEFAULT_FENCE_TTL_CONFIRMED = "7d";
const MAX_EVENTS = 5000;
const MAX_EVIDENCE = 50;
const MAX_WATCHES = 5000;
const MAX_REVIEWS = 1000;
const MAX_CLOSED_FENCES = 5000;

const strings = (v: unknown): string[] => (typeof v === "string" && v ? [v] : []);
const addTo = (list: string[], values: string[], max: number): void => {
  for (const v of values) if (list.length < max && !list.includes(v)) list.push(v.slice(0, 300));
};
// A bad timestamp must not break the store (Loki needs a number).
const isoOrNow = (v: unknown): string => {
  const t = typeof v === "string" || typeof v === "number" ? new Date(v) : new Date(NaN);
  return Number.isNaN(t.getTime()) ? new Date().toISOString() : t.toISOString();
};

function ttlMs(ttl: string): number {
  const match = ttl.match(/^(\d+)(h|d)$/);
  if (!match) return 24 * 60 * 60 * 1000;
  const [, n, unit] = match;
  return Number(n) * (unit === "d" ? 86_400_000 : 3_600_000);
}

export class Hub {
  readonly signer: Signer;
  readonly keyring: Keyring;
  store: TelemetryStore;
  planner: FencePlanner;
  readonly events: GtfoEvent[] = [];
  readonly watches = new Map<string, WatchRecord>();
  readonly fences = new Map<string, FenceRecord>();
  readonly reviews = new Map<string, ReviewRecord>();
  readonly dataDir: string;

  private fenceCountThisHour = 0;
  private fenceHourStart = Date.now();
  private mrsThisHour = 0;
  private mrHourStart = Date.now();
  private maxFencesPerHour: number;
  private defaultFenceMode: "two_speed" | "pure_mr";
  private iacBackends: string[];
  private readonly dryRunOpts?: DryRunOptions;
  private readonly renderOpts?: RenderOptions;
  private readonly opening = new Set<string>();
  private readonly antexBatches = new Set<string>();
  private antexLastSeen: string | null = null;
  private antexLost = 0;
  private sweeping = false;
  private telemetryErrors = 0;
  private telemetryLastError: string | null = null;
  private readonly gitlab?: GitLabMrOrchestrator;
  private readonly architecturePath: string;
  private architectureReport: Record<string, unknown> | null = null;
  private antexRelayUrl: string | null;
  private antexIngestToken: string | null;
  private readonly ttlJitterPct: number;
  private jitterSeed = "";

  constructor(dataDir: string, store: TelemetryStore, opts?: {
    maxFencesPerHour?: number;
    maxMrsPerHour?: number;
    defaultFenceMode?: "two_speed" | "pure_mr";
    antexRelayUrl?: string;
    antexIngestToken?: string;
    safetyConfig?: SafetyConfig;
    gitlab?: GitLabMrOrchestrator;
    iacBackends?: string[];
    dryRunOpts?: DryRunOptions;
    renderOpts?: RenderOptions;
    architecturePath?: string;
  }) {
    this.dataDir = dataDir;
    this.store = store;
    this.signer = new Signer(join(dataDir, "keys"));
    // X3: a revoked/expired signing key fails closed (stops signing feeds and candidates).
    this.keyring = Keyring.load(dataDir);
    this.signer.keyGuard = () => this.keyring.isKeyValid(this.signer.fingerprint).valid;
    // X2: when the operator requires it, an unhealthy clock also fails signing closed.
    if (process.env.GTFO_REQUIRE_HEALTHY_CLOCK === "1") {
      this.signer.clockGuard = () => clockHealth.healthy();
    }
    this.maxFencesPerHour = opts?.maxFencesPerHour ?? DEFAULT_MAX_FENCES_PER_HOUR;
    this.defaultFenceMode = opts?.defaultFenceMode ?? "two_speed";
    this.iacBackends = opts?.iacBackends ?? ["pfsense", "nftables"];
    this.dryRunOpts = opts?.dryRunOpts;
    this.renderOpts = opts?.renderOpts;
    this.gitlab = opts?.gitlab;
    this.architecturePath = opts?.architecturePath ?? join(dataDir, "architecture-report.json");
    this.antexRelayUrl = opts?.antexRelayUrl ?? null;
    this.antexIngestToken = opts?.antexIngestToken ?? null;
    const safetyConf = opts?.safetyConfig ?? loadSafetyConfig(dataDir);
    safetyConf.maxFencesPerHour = this.maxFencesPerHour;
    if (opts?.maxMrsPerHour !== undefined) safetyConf.maxMrsPerHour = opts.maxMrsPerHour;
    this.planner = new FencePlanner(safetyConf);
    const jp = Number(process.env.GTFO_FENCE_TTL_JITTER_PCT);
    this.ttlJitterPct = Number.isFinite(jp) && jp >= 0 && jp <= 50 ? jp : 10;
    mkdirSync(dataDir, { recursive: true });
    this.jitterSeed = this.loadJitterSeed();
    this.loadState();
    this.loadArchitecture();
  }

  // A per-deployment nonce so the TTL jitter offset differs between sites and is not derivable from
  // the published defaults. Persisted once; never leaves the host.
  private loadJitterSeed(): string {
    const f = join(this.dataDir, "jitter.seed");
    try {
      if (existsSync(f)) return readFileSync(f, "utf8").trim();
      const seed = randomBytes(32).toString("hex");
      writeFileSync(f, seed, { mode: 0o600 });
      return seed;
    } catch {
      return randomBytes(32).toString("hex");
    }
  }

  private loadArchitecture(): void {
    if (!existsSync(this.architecturePath)) return;
    try {
      this.architectureReport = JSON.parse(readFileSync(this.architecturePath, "utf8")) as Record<string, unknown>;
    } catch { /* ignore unreadable architecture report */ }
  }

  getArchitectureReport(): Record<string, unknown> | null {
    return this.architectureReport;
  }

  setArchitectureReport(report: Record<string, unknown>): void {
    this.architectureReport = report;
    writeFileSync(this.architecturePath + ".tmp", JSON.stringify(report, null, 2));
    renameSync(this.architecturePath + ".tmp", this.architecturePath);
  }

  reconfigure(opts: {
    store?: TelemetryStore;
    safetyConfig?: SafetyConfig;
    defaultFenceMode?: "two_speed" | "pure_mr";
    iacBackends?: string[];
    antexRelayUrl?: string | null;
    antexIngestToken?: string | null;
  }): void {
    if (opts.store) this.store = opts.store;
    if (opts.safetyConfig) {
      this.maxFencesPerHour = opts.safetyConfig.maxFencesPerHour;
      this.planner = new FencePlanner(opts.safetyConfig);
    }
    if (opts.defaultFenceMode) this.defaultFenceMode = opts.defaultFenceMode;
    if (opts.iacBackends && opts.iacBackends.length) this.iacBackends = opts.iacBackends;
    if (opts.antexRelayUrl !== undefined) this.antexRelayUrl = opts.antexRelayUrl;
    if (opts.antexIngestToken !== undefined) this.antexIngestToken = opts.antexIngestToken;
  }

  private loadState(): void {
    const f = join(this.dataDir, "gtfo-state.json");
    if (!existsSync(f)) return;
    try {
      const s = JSON.parse(readFileSync(f, "utf8"));
      for (const w of s.watches ?? []) this.watches.set(w.id, w);
      for (const fence of s.fences ?? []) this.fences.set(fence.id, fence);
      for (const rv of s.reviews ?? []) this.reviews.set(rv.id, rv);
      if (s.counters) {
        this.fenceCountThisHour = Number(s.counters.fences) || 0;
        this.fenceHourStart = Number(s.counters.fences_since) || Date.now();
        this.mrsThisHour = Number(s.counters.mrs) || 0;
        this.mrHourStart = Number(s.counters.mrs_since) || Date.now();
      }
    } catch {
      // Keep the unreadable file: it lists what is fenced.
      renameSync(f, `${f}.corrupt-${Date.now()}`);
    }
  }

  saveState(): void {
    this.prune();
    const f = join(this.dataDir, "gtfo-state.json");
    const s = {
      watches: [...this.watches.values()], fences: [...this.fences.values()], reviews: [...this.reviews.values()],
      counters: { fences: this.fenceCountThisHour, fences_since: this.fenceHourStart, mrs: this.mrsThisHour, mrs_since: this.mrHourStart },
    };
    writeFileSync(f + ".tmp", JSON.stringify(s, null, 1));
    renameSync(f + ".tmp", f);
  }

  // Oldest first; never an active fence, a fence with cleanup left, or a pending review.
  private prune(): void {
    const trim = <T>(map: Map<string, T>, max: number, removable: (v: T) => boolean) => {
      if (map.size <= max) return;
      for (const [k, v] of map) {
        if (map.size <= max) return;
        if (removable(v)) map.delete(k);
      }
    };
    trim(this.watches, MAX_WATCHES, (w) => !w.fence_id || this.fences.get(w.fence_id)?.stage !== "active");
    trim(this.reviews, MAX_REVIEWS, (v) => v.status !== "pending");
    trim(this.reviews, MAX_REVIEWS * 5, () => true);
    trim(this.fences, MAX_CLOSED_FENCES, (x) => x.stage !== "active" && !this.needsCleanup(x));
  }

  ingest(events: GtfoEvent[]): void {
    this.events.push(...events);
    if (this.events.length > MAX_EVENTS) this.events.splice(0, this.events.length - MAX_EVENTS);
    const records: TelemetryRecord[] = events.map((e) => ({
      ts: e.ts, client: e.client, event: e.event, component: e.component,
      stage: e.stage, fence_id: e.fence_id, tool: e.tool,
      labels: { gtfo_stage: e.stage ?? "", fence_id: e.fence_id ?? "" },
      data: e as Record<string, unknown>,
    }));
    this.push(records);
  }

  private push(records: TelemetryRecord[]): void {
    this.store.push(records).catch((e: Error) => {
      this.telemetryErrors += records.length;
      this.telemetryLastError = e.message.slice(0, 200);
    });
  }

  private addEvidence(watch: WatchRecord, evidence: Record<string, unknown>[] | undefined): void {
    if (!evidence?.length) return;
    watch.evidence.push(...evidence);
    if (watch.evidence.length > MAX_EVIDENCE) watch.evidence.splice(0, watch.evidence.length - MAX_EVIDENCE);
    this.addFeatures(watch, evidence);
  }

  private addFeatures(watch: WatchRecord, items: Record<string, unknown>[]): void {
    const l7 = (watch.l7 ??= { ja4: [], userAgents: [], paths: [] });
    for (const e of items) {
      addTo(l7.ja4, strings(e.ja4).filter(isJa4), 5);
      addTo(l7.userAgents, strings(e.ua), 5);
      addTo(l7.paths, strings(e.path), 20);
    }
  }

  // Process an ANTEX signal (spec section 3.1).
  processAntexSignal(signal: AntexSignal): {
    watch?: WatchRecord; fence?: FenceRecord; evaluation?: FenceEvaluation; review?: ReviewRecord; renewed?: boolean;
  } {
    this.resetHourlyCounters();
    const existing = [...this.watches.values()].find((w) => w.client === signal.client);

    if (signal.stage === "watch") {
      const fenced = existing?.fence_id ? this.fences.get(existing.fence_id) : undefined;
      if (existing && existing.stage === "contain" && fenced?.stage === "active") return { watch: existing };
      const watch: WatchRecord = existing ?? {
        id: randomUUID(),
        client: signal.client,
        stage: "watch",
        antex_state: signal.antex_state,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        leadup_count: 0,
        evidence: [],
        fence_id: null,
      };
      watch.antex_state = signal.antex_state;
      watch.updated_at = new Date().toISOString();
      watch.stage = "watch";
      this.addEvidence(watch, signal.evidence);
      this.watches.set(watch.id, watch);
      this.ingest([mkEvent("control", { event: "watch_opened", client: signal.client, stage: "watch", detail: watch.id })]);
      this.saveState();
      return { watch };
    }

    // stage === "contain": trigger fence
    const watch = existing ?? {
      id: randomUUID(),
      client: signal.client,
      stage: "contain" as const,
      antex_state: signal.antex_state,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      leadup_count: 0,
      evidence: [],
      fence_id: null,
    };
    watch.stage = "contain";
    watch.antex_state = signal.antex_state;
    watch.updated_at = new Date().toISOString();
    this.addEvidence(watch, signal.evidence);
    this.watches.set(watch.id, watch);

    const indicators = signal.indicators ?? [signal.client];

    // The same client signaled again: keep one fence and move its expiry forward.
    const active = [...this.fences.values()].find((f) =>
      f.stage === "active" && f.client === signal.client && indicators.every((i) => f.indicators.includes(i)));
    if (active) {
      const until = new Date(Date.now() + this.fenceTtl(signal.antex_state, signal.client)).toISOString();
      if (until > active.expires_at) active.expires_at = until;
      watch.fence_id = active.id;
      this.ingest([mkEvent("fence", { event: "fence_renewed", client: signal.client, fence_id: active.id, detail: `expires ${active.expires_at}` })]);
      this.saveState();
      return { watch, fence: active, renewed: true };
    }

    // Safety rails evaluation (spec 4.4), including the cumulative blast-radius governor.
    const evaluation = this.planner.evaluate(indicators, this.fenceCountThisHour, this.mrsThisHour, false, this.activeFenceLoad());
    if (!evaluation.safe) {
      const review = this.queueReview(signal, indicators, evaluation);
      this.ingest([mkEvent("control", { event: "fence_safety_rejected", client: signal.client, detail: evaluation.reasons.join("; ") })]);
      this.saveState();
      return { watch, evaluation, review };
    }

    const fence = this.createFence(signal, evaluation);
    watch.fence_id = fence.id;
    this.saveState();
    return { watch, fence, evaluation };
  }

  private queueReview(signal: AntexSignal, indicators: string[], evaluation: FenceEvaluation): ReviewRecord {
    const now = new Date().toISOString();
    const same = [...this.reviews.values()].find((v) =>
      v.status === "pending" && v.client === signal.client && v.indicators.join() === indicators.join());
    const review: ReviewRecord = same ?? {
      id: randomUUID(), client: signal.client, indicators, antex_state: signal.antex_state,
      mode: signal.mode ?? this.defaultFenceMode, reasons: [], hard: false, status: "pending", signals: 0,
      created_at: now, updated_at: now, decided_by: null, fence_id: null,
    };
    Object.assign(review, { antex_state: signal.antex_state, reasons: evaluation.reasons, hard: evaluation.hard === true, updated_at: now });
    review.signals++;
    this.reviews.set(review.id, review);
    return review;
  }

  // An approver decides a refused fence. Hard protections are checked again and always win.
  decideReview(reviewId: string, approve: boolean, by: string): { review?: ReviewRecord; fence?: FenceRecord; error?: string } {
    const review = this.reviews.get(reviewId);
    if (!review || review.status !== "pending") return { error: "review not found or already decided" };
    const signal: AntexSignal = { client: review.client, stage: "contain", antex_state: review.antex_state, mode: review.mode, indicators: review.indicators };
    let fence: FenceRecord | undefined;
    if (approve) {
      const evaluation = this.planner.evaluate(review.indicators, 0, 0, true);
      if (!evaluation.safe) return { review, error: `not approvable: ${evaluation.reasons.join("; ")}` };
      this.resetHourlyCounters();
      fence = this.createFence(signal, evaluation, by);
      const watch = [...this.watches.values()].find((w) => w.client === review.client);
      if (watch) watch.fence_id = fence.id;
    }
    review.status = approve ? "approved" : "rejected";
    review.decided_by = by;
    review.updated_at = new Date().toISOString();
    review.fence_id = fence?.id ?? null;
    this.ingest([mkEvent("control", { event: `review_${review.status}`, client: review.client, fence_id: fence?.id, detail: `by ${by}` })]);
    this.saveState();
    return { review, fence };
  }

  // Concurrent active fences and the cumulative IPv4 address space they cover, for the
  // blast-radius governor (spec 4.4). Expired or released fences do not count.
  private activeFenceLoad(): { fences: number; addresses: number } {
    const now = new Date().toISOString();
    let fences = 0;
    let addresses = 0;
    for (const f of this.fences.values()) {
      if (f.stage !== "active") continue;
      if (f.expires_at && f.expires_at <= now) continue;
      fences++;
      for (const ind of f.indicators) {
        const r = parseRange(ind);
        if (r) addresses += r.hi - r.lo + 1;
      }
    }
    return { fences, addresses };
  }

  // Per-deployment jitter on the fence TTL (spec 4.2): the published default must not reveal the
  // exact expiry to an adversary who has read the design. Deterministic per client so renewals are
  // stable; seeded by a per-deployment nonce so the offset differs between sites.
  private fenceTtl(antexState: string, client = ""): number {
    const base = ttlMs(antexState === "confirmed" ? DEFAULT_FENCE_TTL_CONFIRMED : DEFAULT_FENCE_TTL_DYNAMIC);
    const pct = this.ttlJitterPct;
    if (pct <= 0 || !client) return base;
    const h = createHash("sha256").update(this.jitterSeed).update("\x00").update(client).digest();
    const unit = (h.readUInt32BE(0) / 0xffffffff) * 2 - 1; // -1 .. +1
    return Math.round(base * (1 + unit * (pct / 100)));
  }

  private resetHourlyCounters(): void {
    const now = Date.now();
    if (now - this.fenceHourStart > 3_600_000) {
      this.fenceCountThisHour = 0;
      this.fenceHourStart = now;
    }
    if (now - this.mrHourStart > 3_600_000) {
      this.mrsThisHour = 0;
      this.mrHourStart = now;
    }
  }

  private createFence(signal: AntexSignal, evaluation: FenceEvaluation, approvedBy?: string): FenceRecord {
    const now = new Date();
    const indicators = signal.indicators ?? [signal.client];
    const mode: "two_speed" | "pure_mr" = signal.mode ?? this.defaultFenceMode;
    const enforcement: "l3_block" | "l7_scoped" = evaluation.downgraded ? "l7_scoped" : "l3_block";

    // Filter indicators through safety rails for feed entries.
    // Option A (pure_mr) and CDN ASN L7-scoped rules never emit L3/L4 feed entries (spec 4.1, 4.4).
    const feedCheck = (mode === "two_speed" && enforcement === "l3_block")
      ? this.planner.evaluateForFeed(indicators, !!approvedBy)
      : { allowed: [] as string[], blocked: indicators, reasons: [] };

    const fence: FenceRecord = {
      id: randomUUID(),
      client: signal.client,
      indicators,
      mode,
      enforcement,
      stage: "active",
      created_at: now.toISOString(),
      expires_at: new Date(now.getTime() + this.fenceTtl(signal.antex_state, signal.client)).toISOString(),
      released_at: null,
      released_by: null,
      mr_iid: null,
      mr_branch: null,
      mr_url: null,
      mr_files: [],
      expiry_mr_iid: null,
      expiry_mr_branch: null,
      feed_entries: feedCheck.allowed,
      ...(approvedBy ? { approved_by: approvedBy } : {}),
    };
    this.fences.set(fence.id, fence);
    this.fenceCountThisHour++;
    this.ingest([mkEvent("fence", {
      event: "fence_created", client: signal.client, fence_id: fence.id,
      stage: "contain", detail: `${fence.mode} (${fence.enforcement}), expires ${fence.expires_at}`,
    })]);
    return fence;
  }

  async openFenceMr(fenceId: string): Promise<{ opened: boolean; mr_iid?: number; mr_url?: string; reason?: string }> {
    const fence = this.fences.get(fenceId);
    if (!fence || fence.stage !== "active") return { opened: false, reason: "fence not found or not active" };
    if (!this.gitlab) return { opened: false, reason: "GitLab not configured" };
    if (fence.mr_iid) return { opened: false, reason: "MR already open" };
    if (this.opening.has(fence.id)) return { opened: false, reason: "MR is being opened" };
    this.opening.add(fence.id);
    try {
      const res = await this.openMr(fence, this.gitlab);
      if (!res.opened) this.backoff(fence, res.reason ?? "unknown");
      return res;
    } finally { this.opening.delete(fence.id); }
  }

  // 1, 2, 4 ... 60 minutes.
  private backoff(fence: FenceRecord, reason: string): void {
    fence.mr_error = reason;
    fence.mr_attempts = (fence.mr_attempts ?? 0) + 1;
    fence.mr_next = Date.now() + Math.min(3_600_000, 60_000 * 2 ** (fence.mr_attempts - 1));
    this.saveState();
  }

  private clearRetry(fence: FenceRecord): void {
    delete fence.mr_error;
    delete fence.mr_attempts;
    delete fence.mr_next;
  }

  private async openMr(fence: FenceRecord, gitlab: GitLabMrOrchestrator): Promise<{ opened: boolean; mr_iid?: number; mr_url?: string; reason?: string }> {
    this.resetHourlyCounters();
    if (this.mrsThisHour >= this.planner.config.maxMrsPerHour) {
      return { opened: false, reason: "MR hourly rate limit exceeded" };
    }
    const watch = [...this.watches.values()].find((w) => w.client === fence.client);
    const ctx: FenceContext = {
      fenceId: fence.id,
      client: fence.client,
      indicators: fence.indicators,
      expiresAt: fence.expires_at,
      mode: fence.mode,
      enforcement: fence.enforcement,
      l7: watch?.l7,
    };
    const rules = this.iacBackends
      .map((b) => renderFence(ctx, b, this.renderOpts))
      .filter((r): r is NonNullable<typeof r> => r !== null);
    if (!rules.length) {
      return {
        opened: false,
        reason: fence.enforcement === "l7_scoped"
          ? "no L7 rule: it needs the haproxy or cloudflare backend, and a JA4 with a User-Agent or path from the client's lead-up"
          : "no IaC rules rendered",
      };
    }
    const dryRun = await runPreMrDryRun(ctx, this.iacBackends, this.dryRunOpts);
    // CI applies the same safety rails, so a fence that an approver let through is merged by a human.
    const auto = dryRun.ok && !fence.approved_by;
    const mr = await gitlab.createFenceMr(fence.id, fence.expires_at, rules, { dryRunPassed: auto });
    if (!mr) return { opened: false, reason: "GitLab MR creation failed" };
    fence.mr_iid = mr.iid;
    fence.mr_branch = mr.branch;
    fence.mr_url = mr.url;
    fence.mr_files = rules.map((r) => gitlab.repoPath(r.filename));
    if (auto) fence.auto_merge = "wait";
    this.clearRetry(fence);
    this.mrsThisHour++;
    this.saveState();
    this.ingest([mkEvent("fence", { event: "fence_mr_opened", client: fence.client, fence_id: fence.id, mr_iid: mr.iid, detail: mr.url })]);
    // Released or expired while the MR was being opened: the sweep cleans it up.
    return { opened: true, mr_iid: mr.iid, mr_url: mr.url };
  }

  releaseFence(fenceId: string, releasedBy: string): FenceRecord | null {
    const fence = this.fences.get(fenceId);
    if (!fence || fence.stage !== "active") return null;
    fence.stage = "released";
    fence.released_at = new Date().toISOString();
    fence.released_by = releasedBy;
    // G3: record dwell (how long the fence was active) so efficacy is measured, not assumed.
    const dwell_ms = Date.parse(fence.released_at) - Date.parse(fence.created_at);
    this.ingest([mkEvent("fence", { event: "fence_released", client: fence.client, fence_id: fenceId, detail: `by ${releasedBy}`, dwell_ms })]);
    this.saveState();
    return fence;
  }

  // G4: ANTEX retracts a verdict (client no longer confirmed). Release any active fence for that
  // client promptly rather than waiting out the TTL, and account for it as a retraction.
  processRetraction(client: string, reason = "antex_retraction"): FenceRecord[] {
    const released: FenceRecord[] = [];
    for (const fence of this.fences.values()) {
      if (fence.stage !== "active" || fence.client !== client) continue;
      fence.stage = "released";
      fence.released_at = new Date().toISOString();
      fence.released_by = reason;
      const dwell_ms = Date.parse(fence.released_at) - Date.parse(fence.created_at);
      this.ingest([mkEvent("fence", { event: "fence_revoked_on_retraction", client, fence_id: fence.id, detail: reason, dwell_ms })]);
      released.push(fence);
    }
    const watch = [...this.watches.values()].find((w) => w.client === client);
    if (watch) { watch.stage = "watch"; watch.antex_state = "normal"; }
    if (released.length) this.saveState();
    return released;
  }

  async releaseFenceWithExpiryMr(fenceId: string, releasedBy: string): Promise<FenceRecord | null> {
    const fence = this.releaseFence(fenceId, releasedBy);
    if (!fence) return null;
    await this.cleanUp(fence);
    return fence;
  }

  private needsCleanup(f: FenceRecord): boolean {
    return f.stage !== "active" && f.mr_files.length > 0 && !f.expiry_mr_iid && !f.expiry_done;
  }

  // Removes the durable rules of a closed fence: a cleanup MR, or closing a fence MR nobody merged.
  private async cleanUp(fence: FenceRecord): Promise<void> {
    if (!this.gitlab || !this.needsCleanup(fence) || this.opening.has(fence.id)) return;
    this.opening.add(fence.id);
    try {
      const state = fence.mr_iid ? await this.gitlab.mrState(fence.mr_iid) : null;
      if (state === "closed" || (state === "opened" && await this.gitlab.closeMr(fence.mr_iid!))) {
        fence.expiry_done = true;
        this.clearRetry(fence);
        this.saveState();
        this.ingest([mkEvent("fence", { event: "fence_mr_closed", client: fence.client, fence_id: fence.id, mr_iid: fence.mr_iid!, detail: "never merged" })]);
        return;
      }
      // Not limited per hour: this removes blocks.
      const mr = state === "opened" ? null : await this.gitlab.createExpiryMr(fence.id, fence.expires_at, fence.mr_files);
      if (!mr) return this.backoff(fence, "cleanup MR failed");
      fence.expiry_mr_iid = mr.iid;
      fence.expiry_mr_branch = mr.branch;
      fence.auto_merge = "wait";
      this.clearRetry(fence);
      this.mrsThisHour++;
      this.saveState();
      this.ingest([mkEvent("fence", { event: "fence_expiry_mr_opened", client: fence.client, fence_id: fence.id, mr_iid: mr.iid, detail: mr.branch })]);
    } finally { this.opening.delete(fence.id); }
  }

  // The timer: expires fences, retries what failed, and turns auto-merge on once a pipeline exists.
  async expireStaleWithMr(): Promise<FenceRecord[]> {
    const expired = this.expireStale();
    if (!this.gitlab || this.sweeping) return expired;
    this.sweeping = true;
    try {
      for (const fence of [...this.fences.values()]) {
        const due = (fence.mr_next ?? 0) <= Date.now();
        if (due && this.needsCleanup(fence)) await this.cleanUp(fence);
        else if (due && fence.stage === "active" && !fence.mr_iid) await this.openFenceMr(fence.id);
        if (fence.auto_merge === "wait") {
          const iid = fence.expiry_mr_iid ?? fence.mr_iid;
          const res = iid ? await this.gitlab.tryAutoMerge(iid) : { state: "failed" as const, detail: "no MR" };
          if (res.state !== "wait") {
            fence.auto_merge = res.state === "set" ? "set" : `failed: ${res.detail}`;
            this.ingest([mkEvent("fence", { event: `fence_auto_merge_${res.state}`, client: fence.client, fence_id: fence.id, mr_iid: iid ?? undefined, detail: res.detail })]);
            this.saveState();
          }
        }
      }
    } finally { this.sweeping = false; }
    return expired;
  }

  // Ingest pre-suspect lead-up buffer from ANTEX (spec section 3.1 Stage 1).
  // `state` "normal" marks sampled benign traffic: the history the 0-FP replay needs (spec 5.3).
  ingestLeadup(client: string, entries: LeadupEntry[], state: "pre_suspect" | "normal" = "pre_suspect"): void {
    const watch = [...this.watches.values()].find((w) => w.client === client);
    if (watch && state === "pre_suspect") {
      watch.leadup_count += entries.length;
      watch.updated_at = new Date().toISOString();
      this.addFeatures(watch, entries);
      this.saveState();
    }
    const records: TelemetryRecord[] = entries.map((e) => ({
      ts: isoOrNow(e.ts), client, event: state === "normal" ? "request" : "leadup", component: "ingest",
      stage: state, labels: { antex_state: state },
      data: e as unknown as Record<string, unknown>,
    }));
    this.push(records);
    if (state === "pre_suspect") this.ingest([mkEvent("ingest", { event: "leadup_ingested", client, detail: `${entries.length} entries` })]);
  }

  // ANTEX's own event record (spec 3.4): state changes, decoy activity, requests of clients it suspects.
  // Kept apart from `stage`, so that none of it counts as benign history for a replay. Throws when the
  // store is down: ANTEX then keeps its place in the log and sends the batch again.
  async ingestAntex(batch: string, events: Record<string, unknown>[], lost: number): Promise<{ stored: number; duplicate: boolean }> {
    if (this.antexBatches.has(batch)) return { stored: 0, duplicate: true };
    const records: TelemetryRecord[] = events.map((e) => ({
      ts: isoOrNow(e.ts), client: String(e.client ?? "unknown").slice(0, 128), event: String(e.event ?? "event").slice(0, 64), component: "antex",
      labels: { antex_state: "", source: "antex" }, data: e,
    }));
    try { await this.store.push(records); } catch (e) {
      // Records that the store will never take (too old, malformed) must not block everything after them.
      if (!/failed: 4(?!29)\d\d/.test((e as Error).message)) throw e;
      this.telemetryErrors += records.length;
      this.telemetryLastError = (e as Error).message.slice(0, 200);
    }
    this.antexBatches.add(batch);
    if (this.antexBatches.size > 2_000) this.antexBatches.delete(this.antexBatches.values().next().value!);
    this.antexLastSeen = new Date().toISOString();
    if (lost > 0) { this.antexLost += lost; this.ingest([mkEvent("ingest", { event: "antex_telemetry_gap", client: "control", detail: `ANTEX lost ${lost} bytes of its event log before they were sent` })]); }
    return { stored: records.length, duplicate: false };
  }

  // Relay external sensor signals to ANTEX (spec section 3.3).
  async relaySensorSignals(signals: Record<string, unknown>[]): Promise<{ relayed: number; stored: number }> {
    const records: TelemetryRecord[] = signals.map((sig) => ({
      ts: isoOrNow(sig.ts),
      client: (sig.client as string) ?? "unknown",
      event: "sensor_signal",
      component: "ingest",
      tool: sig.tool as string | undefined,
      labels: { signal_layer: (sig.layer as string) ?? "unknown" },
      data: sig,
    }));
    await this.store.push(records);

    let relayed = 0;
    if (this.antexRelayUrl && this.antexIngestToken) {
      try {
        const resp = await fetch(`${this.antexRelayUrl}/api/edge/network-signals`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${this.antexIngestToken}`,
          },
          body: JSON.stringify({ signals }),
        });
        if (resp.ok) relayed = signals.length;
      } catch { /* relay failure is non-fatal */ }
    }

    this.ingest([mkEvent("relay", {
      event: "sensor_relayed", client: "sensor",
      detail: `${records.length} stored, ${relayed} relayed to ANTEX`,
    })]);
    return { relayed, stored: records.length };
  }

  // Generate signed TTL feed content for pfSense URL-table or nftables dynamic set.
  // Feed entries are pre-filtered by safety rails at fence creation time.
  private feedEntries(): string[] {
    const now = new Date();
    return mergeRanges([...this.fences.values()]
      .filter((f) => f.stage === "active" && new Date(f.expires_at) >= now)
      .flatMap((f) => f.feed_entries));
  }

  generatePfSenseFeed(): { content: string; signature: string } {
    const content = this.feedEntries().map((e) => `${e}\n`).join("");
    return { content, signature: this.signer.signFeed(content) };
  }

  generateNftablesFeed(): { content: string; signature: string } {
    const entries = this.feedEntries();
    const content = `define gtfo_blocked = { ${entries.length ? `${entries.join(", ")} ` : ""}}\n`;
    return { content, signature: this.signer.signFeed(content) };
  }

  // Expire stale fences (called on a timer).
  expireStale(): FenceRecord[] {
    const now = new Date();
    const expired: FenceRecord[] = [];
    for (const fence of this.fences.values()) {
      if (fence.stage === "active" && new Date(fence.expires_at) < now) {
        fence.stage = "expired";
        const dwell_ms = now.getTime() - Date.parse(fence.created_at); // G3 dwell metric
        expired.push(fence);
        this.ingest([mkEvent("fence", { event: "fence_expired", client: fence.client, fence_id: fence.id, dwell_ms })]);
      } else if (fence.stage === "active" && !fence.stale_flagged) {
        // G4: an active fence whose client's watch is no longer in "contain" has outlived its
        // verdict -- a stale fence on a now-unconfirmed IP. Flag it once as its own incident class.
        const watch = [...this.watches.values()].find((w) => w.client === fence.client);
        if (watch && watch.stage !== "contain") {
          fence.stale_flagged = true;
          this.ingest([mkEvent("fence", { event: "stale_fence", client: fence.client, fence_id: fence.id, detail: `watch stage is ${watch.stage}, fence still active` })]);
        }
      }
    }
    if (expired.length || [...this.fences.values()].some((f) => f.stale_flagged)) this.saveState();
    return expired;
  }

  // X5: cheap anomaly scan over defender-side state. Emits control events an independent alerter
  // watches for: a fence-rate approaching the hourly ceiling, and (bundled store only) a broken
  // telemetry hash chain. Returns the anomalies raised this pass.
  anomalyScan(): { event: string; detail: string }[] {
    this.resetHourlyCounters();
    const out: { event: string; detail: string }[] = [];
    const spikeAt = Math.ceil(this.maxFencesPerHour * 0.8);
    if (this.fenceCountThisHour >= spikeAt) {
      out.push({ event: "fence_rate_spike", detail: `${this.fenceCountThisHour} fences this hour (>=80% of ${this.maxFencesPerHour})` });
    }
    const store = this.store as { verifyChain?: () => { ok: boolean; brokenAt?: number } };
    if (typeof store.verifyChain === "function") {
      const v = store.verifyChain();
      if (!v.ok) out.push({ event: "telemetry_chain_broken", detail: `hash chain broke at record ${v.brokenAt}` });
    }
    for (const a of out) this.ingest([mkEvent("control", { event: a.event, client: "", detail: a.detail })]);
    return out;
  }

  overview() {
    this.resetHourlyCounters();
    const ws = [...this.watches.values()];
    const fs = [...this.fences.values()];
    return {
      watches: { total: ws.length, watching: ws.filter((w) => w.stage === "watch").length, containing: ws.filter((w) => w.stage === "contain").length },
      fences: { active: fs.filter((f) => f.stage === "active").length, expired: fs.filter((f) => f.stage === "expired").length, released: fs.filter((f) => f.stage === "released").length },
      reviews: { pending: [...this.reviews.values()].filter((v) => v.status === "pending").length },
      mr_problems: fs.filter((f) => f.mr_error || f.auto_merge?.startsWith("failed")).length,
      telemetry: { failed_records: this.telemetryErrors, last_error: this.telemetryLastError },
      antex_telemetry: { last_seen: this.antexLastSeen, lost_bytes: this.antexLost },
      safety: {
        allowlist_cidrs: this.planner.config.allowlistCidrs.length,
        management_cidrs: this.planner.config.managementCidrs.length,
        infra_ips: this.planner.config.infraIps.length,
        max_fences_per_hour: this.planner.config.maxFencesPerHour,
        max_mrs_per_hour: this.planner.config.maxMrsPerHour,
        fences_this_hour: this.fenceCountThisHour,
      },
      key_fingerprint: this.signer.fingerprint,
    };
  }
}
