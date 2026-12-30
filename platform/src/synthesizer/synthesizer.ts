// Profile synthesizer orchestrator (spec section 5).
// Ties together: extractor -> optional LiteLLM annotation -> 0-FP replay -> dual signed outputs
// (ANTEX two-person signing queue + Suricata/Sigma/L7 continuous-prevention GitLab MR).
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { TelemetryStore } from "../telemetry/store.ts";
import { sodOk, type Signer } from "../shared/signing.ts";
import type { GitLabMrOrchestrator, MrResult } from "../iac/gitlab.ts";
import { extractProfile, type ExtractedProfile } from "./extractor.ts";
import { shadowReplay, type ReplayResult } from "./replay.ts";
import { renderSuricata, renderSigma, renderL7VirtualPatch } from "./ruleExport.ts";

export type SynthesizeRequest = {
  client?: string;
  ja4?: string;
  tool?: string;
  campaign?: string;
  windowDays?: number;
  benignWindowDays?: number;
  llmAnnotate?: boolean;
  createdBy?: string;
};

export type SynthesizeResult = {
  profile: ExtractedProfile;
  replay: ReplayResult;
  llmAnnotation?: string;
  rules: {
    suricata: string;
    sigma: string;
    l7Patch: string;
  };
  candidateId: string;
  signedPayload: string;
  /** X1: distinct confirmed actors whose telemetry fed this profile. */
  sourceCount: number;
  /** X1: "unverified" when derived from fewer than minSources confirmed actors -- cannot auto-push. */
  trust: "verified" | "unverified";
  approved: boolean;
  createdBy?: string;
  approvedBy?: string;
  pushedToAntex?: boolean;
  antexCandidateId?: string;
  pushedAt?: string;
  exportMrUrl?: string;
  exportMrIid?: number;
  exportAutoMerge?: string;
};

export type SynthesizerOptions = {
  llmEnabled?: boolean;
  llmUrl?: string;
  llmModel?: string;
  llmApiKey?: string;
  antexUrl?: string;
  antexToken?: string;
  fetchFn?: typeof fetch;
  /** Candidates are kept here across restarts. */
  statePath?: string;
  /** Benign records a replay needs before it can pass (default 1). */
  minBenignRecords?: number;
  /** X1: distinct confirmed actors a profile needs to count as "verified" (default 2). */
  minSources?: number;
  /**
   * M1 (authority concentration): principals reserved for automation/glue (Morrigan) or for a role
   * other than purple containment. They may never approve a push, so no single identity that already
   * drives the pipeline can also authorize containment. Compared case-insensitively.
   */
  reservedApprovers?: string[];
};

const MAX_CANDIDATES = 200;

let candidateCounter = 0;

export class ProfileSynthesizer {
  private store: TelemetryStore;
  private readonly signer: Signer;
  private opts: SynthesizerOptions;
  readonly candidates: Map<string, SynthesizeResult> = new Map();

  constructor(store: TelemetryStore, signer: Signer, llmOrOpts: boolean | SynthesizerOptions = false) {
    this.store = store;
    this.signer = signer;
    this.opts = typeof llmOrOpts === "boolean" ? { llmEnabled: llmOrOpts } : llmOrOpts;
    this.load();
  }

  // The setup wizard changes the telemetry store, the ANTEX binding and the LLM of a running process.
  reconfigure(store: TelemetryStore, opts: SynthesizerOptions): void {
    this.store = store;
    this.opts = { ...this.opts, ...opts };
  }

  private load(): void {
    const f = this.opts.statePath;
    if (!f || !existsSync(f)) return;
    try {
      for (const c of JSON.parse(readFileSync(f, "utf8")) as SynthesizeResult[]) this.candidates.set(c.candidateId, c);
    } catch { renameSync(f, `${f}.corrupt-${Date.now()}`); }
  }

  private save(): void {
    while (this.candidates.size > MAX_CANDIDATES) this.candidates.delete(this.candidates.keys().next().value!);
    const f = this.opts.statePath;
    if (!f) return;
    writeFileSync(f + ".tmp", JSON.stringify([...this.candidates.values()]), { mode: 0o600 });
    renameSync(f + ".tmp", f);
  }

  async synthesize(req: SynthesizeRequest): Promise<SynthesizeResult> {
    const windowDays = req.windowDays ?? 7;
    const benignWindowDays = req.benignWindowDays ?? 14;

    const profile = await extractProfile(this.store, { client: req.client, ja4: req.ja4, tool: req.tool, campaign: req.campaign }, windowDays);
    const replay = await shadowReplay(this.store, profile, benignWindowDays, this.opts.minBenignRecords);

    // X1: treat post-confirmation telemetry as adversarial. Count the distinct confirmed actors that
    // fed this profile; a detection derived from a single actor is "unverified" and cannot auto-push.
    const minSources = this.opts.minSources ?? 2;
    const since = new Date(Date.now() - windowDays * 86_400_000).toISOString();
    const { records: confirmed } = await this.store.query({ client: req.client, ja4: req.ja4, tool: req.tool, campaign: req.campaign, stage: "confirmed", since, limit: 100_000 });
    const sources = new Set(confirmed.map((r) => r.client).filter(Boolean));
    if (req.client) sources.add(req.client);
    const sourceCount = sources.size;
    const trust: "verified" | "unverified" = sourceCount >= minSources ? "verified" : "unverified";

    let llmAnnotation: string | undefined;
    if (this.opts.llmEnabled && req.llmAnnotate) {
      llmAnnotation = await this.annotateLlm(profile);
    }

    const suricata = renderSuricata(profile);
    const sigma = renderSigma(profile);
    const l7Patch = renderL7VirtualPatch(profile);

    const candidateId = `synth-${Date.now()}-${++candidateCounter}`;
    const signedPayload = this.signer.sign({
      candidate_id: candidateId,
      client: profile.client,
      confidence: profile.confidence,
      passed_replay: replay.passed,
      extracted_at: profile.extractedAt,
    });

    const result: SynthesizeResult = {
      profile,
      replay,
      llmAnnotation,
      rules: { suricata, sigma, l7Patch },
      candidateId,
      signedPayload,
      sourceCount,
      trust,
      approved: false,
      createdBy: req.createdBy,
    };

    this.candidates.set(candidateId, result);
    this.save();
    return result;
  }

  getCandidate(id: string): SynthesizeResult | undefined {
    return this.candidates.get(id);
  }

  listCandidates(): SynthesizeResult[] {
    return [...this.candidates.values()].reverse();
  }

  async approvePush(
    candidateId: string,
    approver: string,
    overrideUnverified = false,
  ): Promise<{ candidateId: string; pushed: boolean; antexCandidateId?: string; reason?: string }> {
    const candidate = this.candidates.get(candidateId);
    if (!candidate) return { candidateId, pushed: false, reason: "candidate not found" };
    if (!candidate.replay.passed || candidate.replay.falsePositives > 0) {
      return { candidateId, pushed: false, reason: `0-FP replay failed: ${candidate.replay.reason ?? "candidate has false positives"}` };
    }
    // X1: a profile from a single confirmed actor is poisoning-prone; an approver must explicitly
    // override to push it, which is recorded in the candidate's approval.
    if (candidate.trust === "unverified" && !overrideUnverified) {
      return { candidateId, pushed: false, reason: `POISONING_REVIEW: derived from ${candidate.sourceCount} confirmed actor(s); needs multi-source corroboration or an explicit override` };
    }
    // M1: a reserved automation/glue principal (or one bound to a non-containment role) may never
    // approve, so pipeline-driving authority and containment authority stay in different hands.
    const reserved = new Set((this.opts.reservedApprovers ?? []).map((s) => s.trim().toLowerCase()));
    if (reserved.has(approver.trim().toLowerCase())) {
      return { candidateId, pushed: false, reason: "AUTHORITY_CONCENTRATION: this principal is reserved (automation/glue or non-containment role) and may not approve a containment push" };
    }
    if (candidate.createdBy && !sodOk(candidate.createdBy, approver)) {
      return { candidateId, pushed: false, reason: "SOD_VIOLATION: drafter and approver must be different people" };
    }

    const { antexUrl, antexToken } = this.opts;
    if (antexUrl && !antexToken) {
      return { candidateId, pushed: false, reason: "no ANTEX ingest token: set GTFO_ANTEX_INGEST_TOKEN" };
    }
    if (antexUrl && antexToken) {
      try {
        const resp = await (this.opts.fetchFn ?? fetch)(`${antexUrl.replace(/\/+$/, "")}/api/gtfo/profile-candidates`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${antexToken}`,
          },
          body: JSON.stringify({
            candidate_id: candidate.candidateId,
            client: candidate.profile.client,
            profile: candidate.profile as unknown as Record<string, unknown>,
            replay: {
              passed: candidate.replay.passed,
              false_positives: candidate.replay.falsePositives,
              benign_window_days: candidate.replay.benignWindowDays,
            },
            signature: candidate.signedPayload,
            key_fingerprint: this.signer.fingerprint,
            submitted_by: approver,
            rules_summary: {
              has_suricata: candidate.rules.suricata.length > 0,
              has_sigma: candidate.rules.sigma.length > 0,
              has_l7_patch: candidate.rules.l7Patch.length > 0,
            },
          }),
        });
        if (!resp.ok) {
          const text = await resp.text().catch(() => "");
          return { candidateId, pushed: false, reason: `ANTEX rejected candidate: HTTP ${resp.status} ${text}`.trim() };
        }
        const data = await resp.json() as { antex_candidate_id?: string };
        candidate.approved = true;
        candidate.approvedBy = approver;
        candidate.pushedToAntex = true;
        candidate.antexCandidateId = data.antex_candidate_id;
        candidate.pushedAt = new Date().toISOString();
        this.save();
        return { candidateId, pushed: true, antexCandidateId: data.antex_candidate_id };
      } catch (e) {
        return { candidateId, pushed: false, reason: `ANTEX push failed: ${(e as Error).message}` };
      }
    }

    candidate.approved = true;
    candidate.approvedBy = approver;
    candidate.pushedToAntex = false;
    this.save();
    return { candidateId, pushed: true, reason: "approved here only: no ANTEX is configured" };
  }

  async exportRulesMr(
    candidateId: string,
    gitlab: GitLabMrOrchestrator,
  ): Promise<{ exported: boolean; mr?: MrResult; reason?: string }> {
    const candidate = this.candidates.get(candidateId);
    if (!candidate) return { exported: false, reason: "candidate not found" };
    if (!candidate.replay.passed || candidate.replay.falsePositives > 0) {
      return { exported: false, reason: "0-FP replay failed: refusing to export rules" };
    }
    const slug = candidate.candidateId.replace(/[^A-Za-z0-9_-]/g, "-");
    const mr = await gitlab.createProfileMr(candidate.candidateId, [
      { filename: `suricata/gtfo-${slug}.rules`, content: candidate.rules.suricata },
      { filename: `sigma/gtfo-${slug}.yml`, content: candidate.rules.sigma },
      { filename: `l7/gtfo-${slug}.cfg`, content: candidate.rules.l7Patch },
    ]);
    if (!mr) return { exported: false, reason: "GitLab profile MR creation failed" };
    candidate.exportMrIid = mr.iid;
    candidate.exportMrUrl = mr.url;
    candidate.exportAutoMerge = "wait";
    this.save();
    return { exported: true, mr };
  }

  // Turns auto-merge on for exported rule MRs once their pipeline exists. Called by the sweep timer.
  async sweepAutoMerge(gitlab: GitLabMrOrchestrator): Promise<void> {
    for (const c of this.candidates.values()) {
      if (c.exportAutoMerge !== "wait" || !c.exportMrIid) continue;
      const r = await gitlab.tryAutoMerge(c.exportMrIid);
      if (r.state === "wait") continue;
      c.exportAutoMerge = r.state === "set" ? "set" : `failed: ${r.detail}`;
      this.save();
    }
  }

  private async annotateLlm(profile: ExtractedProfile): Promise<string> {
    // Optional LiteLLM annotation (spec 5.2). Strictly advisory -- cannot alter
    // deterministic constraints, replay, or signing. Only sanitized summary metadata is sent.
    const fallback = `[LiteLLM advisory] Profile for ${profile.client}: ` +
      `TLS features: ${profile.tls.ja4 ?? "none"}, ` +
      `${profile.http.missingBrowserHeaders.length} missing browser headers, ` +
      `confidence ${(profile.confidence * 100).toFixed(0)}%`;

    const { llmUrl, llmApiKey, llmModel } = this.opts;
    if (!llmUrl) return fallback;

    const sanitizedSummary = {
      client: profile.client,
      tls: profile.tls,
      ordered_headers: profile.http.orderedHeaderNames.slice(0, 12),
      missing_browser_headers: profile.http.missingBrowserHeaders,
      ua_families: profile.http.uaFamilies.slice(0, 5),
      uri_templates: profile.http.uriTemplates.slice(0, 5),
      behavior: profile.behavior,
      confidence: profile.confidence,
    };

    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (llmApiKey) headers.Authorization = `Bearer ${llmApiKey}`;
      const resp = await (this.opts.fetchFn ?? fetch)(`${llmUrl.replace(/\/+$/, "")}/v1/chat/completions`, {
        method: "POST",
        headers,
        signal: AbortSignal.timeout(8000),
        body: JSON.stringify({
          model: llmModel ?? "local-default",
          temperature: 0.2,
          max_tokens: 300,
          messages: [
            { role: "system", content: "Summarize this sanitized threat detection profile for a SOC analyst in 2 concise sentences." },
            { role: "user", content: JSON.stringify(sanitizedSummary) },
          ],
        }),
      });
      if (!resp.ok) return fallback;
      const data = await resp.json() as { choices?: { message?: { content?: string } }[] };
      const text = data.choices?.[0]?.message?.content?.trim();
      return text ? `[LiteLLM advisory] ${text}` : fallback;
    } catch {
      return fallback;
    }
  }
}
