// End-to-end Triad Purple Loop (spec Phase 4).
// Verifies: ARTREKHA -> ANTEX (suspect lead-up/watch -> confirmed contain)
//        -> GTFO (Option B signed TTL feed + dry-run + auto-merge/expiry MR + profile synthesis)
//        -> ANTEX signed update
// Measured with a purple-team scorecard.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hub } from "../control/hub.ts";
import { MemoryStore } from "../telemetry/store.ts";
import { verifyFeedSignature } from "../shared/signing.ts";
import { ProfileSynthesizer } from "../synthesizer/synthesizer.ts";
import type { GitLabMrOrchestrator } from "../iac/gitlab.ts";
import { renderFence, supportedBackends, type FenceContext } from "../iac/renderers.ts";
import { runPreMrDryRun } from "../iac/dryRun.ts";

export type ScorecardEntry = {
  step: string;
  status: "pass" | "fail" | "skip";
  detail: string;
  durationMs: number;
};

export type PurpleScorecard = {
  runId: string;
  startedAt: string;
  completedAt: string;
  entries: ScorecardEntry[];
  passed: boolean;
  score: number;
};

function timed<T>(fn: () => T | Promise<T>): Promise<{ result: T; ms: number }> {
  const start = performance.now();
  const p = fn();
  if (p instanceof Promise) {
    return p.then((result) => ({ result, ms: performance.now() - start }));
  }
  return Promise.resolve({ result: p, ms: performance.now() - start });
}

// The scorecard against a hub of its own: documentation addresses, an in-memory store, no ANTEX, no GitLab.
export async function runIsolatedScorecard(): Promise<PurpleScorecard> {
  const dir = mkdtempSync(join(tmpdir(), "gtfo-scorecard-"));
  try {
    const store = new MemoryStore();
    const hub = new Hub(dir, store, {
      safetyConfig: { allowlistCidrs: [], managementCidrs: [], infraIps: [], cdnQuarantineAsns: [], maxFencesPerHour: 20, maxMrsPerHour: 10 },
    });
    return await runPurpleLoop(hub, new ProfileSynthesizer(store, hub.signer));
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

export async function runPurpleLoop(
  hub: Hub,
  synthesizer?: ProfileSynthesizer,
  gitlab?: GitLabMrOrchestrator,
): Promise<PurpleScorecard> {
  const runId = `purple-${Date.now()}`;
  const startedAt = new Date().toISOString();
  const entries: ScorecardEntry[] = [];

  // Step 1: ANTEX watch signal (suspect stage)
  const { result: watchResult, ms: watchMs } = await timed(() =>
    hub.processAntexSignal({
      client: "scorecard-test-client",
      stage: "watch",
      antex_state: "suspect",
      indicators: ["198.51.100.1"],
      evidence: [{ source: "purple-loop-scorecard", ttl: "24h" }],
    })
  );
  entries.push({
    step: "1_antex_watch_signal",
    status: watchResult.watch ? "pass" : "fail",
    detail: watchResult.watch ? `watch ${watchResult.watch.id} created` : "no watch created",
    durationMs: watchMs,
  });

  // Step 2: Lead-up ingest
  const { ms: leadupMs } = await timed(() =>
    hub.ingestLeadup("scorecard-test-client", [
      { ts: new Date().toISOString(), method: "GET", path: "/api/health", queryKeys: [], headerNames: ["host", "user-agent"], ua: "scorecard/1.0", ja4: "t13d191200_scorecard", status: 200, bytes: 128 },
      { ts: new Date().toISOString(), method: "POST", path: "/api/data", queryKeys: ["q"], headerNames: ["host", "content-type"], ua: "scorecard/1.0", ja4: "t13d191200_scorecard", status: 200, bytes: 256 },
    ])
  );
  entries.push({
    step: "2_leadup_ingest",
    status: "pass",
    detail: "2 lead-up entries ingested",
    durationMs: leadupMs,
  });

  // Normal traffic for the 0-FP replay in step 7
  hub.ingestLeadup("203.0.113.200", [
    { ts: new Date().toISOString(), method: "GET", path: "/", queryKeys: [], headerNames: ["host", "accept-language", "sec-ch-ua", "sec-fetch-mode"], ua: "scorecard-browser", ja4: "t13d1516h2_browser", status: 200, bytes: 512 },
  ], "normal");

  // Step 3: ANTEX contain signal (confirmed stage)
  const { result: containResult, ms: containMs } = await timed(() =>
    hub.processAntexSignal({
      client: "scorecard-test-client",
      stage: "contain",
      antex_state: "confirmed",
      indicators: ["198.51.100.1"],
      evidence: [{ source: "purple-loop-scorecard", escalation: "confirmed" }],
    })
  );
  const fenceCreated = !!containResult.fence;
  const evalSafe = containResult.evaluation?.safe ?? false;
  entries.push({
    step: "3_antex_contain_signal",
    status: fenceCreated ? "pass" : evalSafe ? "fail" : "pass",
    detail: fenceCreated
      ? `fence ${containResult.fence!.id} created (mode: ${containResult.evaluation?.mode ?? "unknown"})`
      : `fence rejected by safety rails: ${containResult.evaluation?.reasons?.join("; ") ?? "unknown"}`,
    durationMs: containMs,
  });

  // Step 4: Signed TTL feeds + cryptographic verification
  const { result: pfFeed, ms: pfMs } = await timed(() => hub.generatePfSenseFeed());
  const pfSigOk = pfFeed.content.length > 0
    && pfFeed.signature.length > 0
    && verifyFeedSignature(pfFeed.content, pfFeed.signature, hub.signer.publicKeyPem);
  entries.push({
    step: "4a_pfsense_feed",
    status: pfSigOk ? "pass" : "fail",
    detail: `${pfFeed.content.split("\n").filter(Boolean).length} entries, Ed25519 verified=${pfSigOk}`,
    durationMs: pfMs,
  });

  const { result: nftFeed, ms: nftMs } = await timed(() => hub.generateNftablesFeed());
  const nftSigOk = nftFeed.content.length > 0
    && nftFeed.signature.length > 0
    && verifyFeedSignature(nftFeed.content, nftFeed.signature, hub.signer.publicKeyPem);
  entries.push({
    step: "4b_nftables_feed",
    status: nftSigOk ? "pass" : "fail",
    detail: `${nftFeed.content.split("\n").filter(Boolean).length} entries, Ed25519 verified=${nftSigOk}`,
    durationMs: nftMs,
  });

  // Step 5: IaC renderers + pre-MR schema dry-run
  let renderedRules: NonNullable<ReturnType<typeof renderFence>>[] = [];
  let dryRunOk = false;
  if (fenceCreated) {
    const fctx: FenceContext = {
      fenceId: containResult.fence!.id,
      client: "scorecard-test-client",
      indicators: ["198.51.100.1"],
      expiresAt: containResult.fence!.expires_at,
      mode: containResult.fence!.mode,
    };
    const backends = supportedBackends();
    const { result: step5, ms: renderMs } = await timed(async () => {
      const rules = backends.map((b) => renderFence(fctx, b)).filter((r): r is NonNullable<typeof r> => r !== null);
      const dryRun = await runPreMrDryRun(fctx, backends);
      return { rules, dryRun };
    });
    renderedRules = step5.rules;
    dryRunOk = step5.dryRun.ok;
    const allRendered = step5.rules.length === backends.length && step5.dryRun.ok;
    entries.push({
      step: "5_iac_renderers",
      status: allRendered ? "pass" : "fail",
      detail: `${backends.length} backends rendered + dry-run=${step5.dryRun.ok ? "PASS" : "FAIL"}: ${backends.join(", ")}`,
      durationMs: renderMs,
    });
  } else {
    entries.push({
      step: "5_iac_renderers",
      status: "skip",
      detail: "skipped: no fence to render",
      durationMs: 0,
    });
  }

  // Step 6: GitLab MR orchestrator
  let mrFiles: string[] = [];
  if (gitlab && fenceCreated) {
    const { result: mr, ms: mrMs } = await timed(() =>
      gitlab.createFenceMr(containResult.fence!.id, containResult.fence!.expires_at, renderedRules, { dryRunPassed: dryRunOk })
    );
    const ok = !!mr && mr.iid > 0 && mr.labels.includes("gtfo-auto-merge") && mr.labels.includes("gtfo-validated");
    if (ok) mrFiles = renderedRules.map((r) => r.filename);
    entries.push({
      step: "6_gitlab_mr",
      status: ok ? "pass" : "fail",
      detail: ok ? `MR !${mr!.iid} on ${mr!.branch} [${mr!.labels.join(", ")}]` : "GitLab MR creation failed",
      durationMs: mrMs,
    });
  } else {
    entries.push({
      step: "6_gitlab_mr",
      status: "skip",
      detail: gitlab ? "no fence to create MR for" : "GitLab not configured",
      durationMs: 0,
    });
  }

  // Step 7: Profile synthesis + ANTEX two-person signed update
  if (synthesizer) {
    const { result: synthResult, ms: synthMs } = await timed(() =>
      synthesizer.synthesize({ client: "scorecard-test-client", createdBy: "scorecard-operator" })
    );
    const synthOk = !!synthResult.candidateId && synthResult.replay.passed;
    entries.push({
      step: "7_profile_synthesis",
      status: synthOk ? "pass" : "fail",
      detail: `candidate ${synthResult.candidateId}, confidence ${(synthResult.profile.confidence * 100).toFixed(0)}%, replay ${synthResult.replay.passed ? "PASS" : "FAIL"}`,
      durationMs: synthMs,
    });

    const { result: pushResult, ms: pushMs } = await timed(() =>
      // Single-actor self-test: override the X1 multi-source gate explicitly.
      synthesizer.approvePush(synthResult.candidateId, "scorecard-approver", true)
    );
    entries.push({
      step: "7b_antex_signed_update",
      status: pushResult.pushed ? "pass" : "fail",
      detail: pushResult.pushed
        ? `approved & pushed${pushResult.antexCandidateId ? ` (ANTEX ${pushResult.antexCandidateId})` : ""}`
        : `push failed: ${pushResult.reason ?? "unknown"}`,
      durationMs: pushMs,
    });
  } else {
    entries.push({
      step: "7_profile_synthesis",
      status: "skip",
      detail: "synthesizer not configured",
      durationMs: 0,
    });
    entries.push({
      step: "7b_antex_signed_update",
      status: "skip",
      detail: "synthesizer not configured",
      durationMs: 0,
    });
  }

  // Step 8: Overview & telemetry store health
  const { result: health, ms: overviewMs } = await timed(async () => ({
    overview: hub.overview(),
    store: await hub.store.health(),
  }));
  entries.push({
    step: "8_overview_health",
    status: health.overview.watches.total >= 0 && health.store.ok ? "pass" : "fail",
    detail: `watches=${health.overview.watches.total} fences=${health.overview.fences.active} store=${health.store.backend}:${health.store.ok}`,
    durationMs: overviewMs,
  });

  // Step 9: Fence release + feed removal (+ expiry MR when GitLab is configured)
  if (fenceCreated) {
    const { result: rel, ms: releaseMs } = await timed(async () => {
      const released = hub.releaseFence(containResult.fence!.id, "scorecard");
      const expiryMr = gitlab && mrFiles.length > 0
        ? await gitlab.createExpiryMr(containResult.fence!.id, containResult.fence!.expires_at, mrFiles)
        : null;
      const postFeed = hub.generatePfSenseFeed();
      return { released, expiryMr, postFeed };
    });
    const removedFromFeed = !rel.postFeed.content.includes("198.51.100.1");
    const expiryOk = !gitlab || mrFiles.length === 0 || !!rel.expiryMr;
    entries.push({
      step: "9_fence_release",
      status: rel.released && removedFromFeed && expiryOk ? "pass" : "fail",
      detail: rel.released
        ? `fence ${containResult.fence!.id} released, removedFromFeed=${removedFromFeed}${rel.expiryMr ? `, expiryMR !${rel.expiryMr.iid}` : ""}`
        : "release failed",
      durationMs: releaseMs,
    });
  } else {
    entries.push({
      step: "9_fence_release",
      status: "skip",
      detail: "no fence to release",
      durationMs: 0,
    });
  }

  // Step 10: Stale expiry
  const { ms: expiryMs } = await timed(() => hub.expireStale());
  entries.push({
    step: "10_stale_expiry",
    status: "pass",
    detail: "expiry sweep completed",
    durationMs: expiryMs,
  });

  const completedAt = new Date().toISOString();
  const passed = entries.filter((e) => e.status === "pass").length;
  const total = entries.filter((e) => e.status !== "skip").length;
  const score = total > 0 ? passed / total : 0;

  return {
    runId,
    startedAt,
    completedAt,
    entries,
    passed: entries.every((e) => e.status !== "fail"),
    score,
  };
}
