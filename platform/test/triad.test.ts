import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";
import { Hub } from "../src/control/hub.ts";
import { MemoryStore } from "../src/telemetry/store.ts";
import { ProfileSynthesizer } from "../src/synthesizer/synthesizer.ts";
import { Signer } from "../src/shared/signing.ts";
import { runPurpleLoop, type PurpleScorecard } from "../src/triad/loop.ts";
import type { SafetyConfig } from "../src/control/fencePlanner.ts";

function testDir(): string { return mkdtempSync(join(tmpdir(), "gtfo-triad-")); }

const OPEN_SAFETY: SafetyConfig = {
  allowlistCidrs: [],
  managementCidrs: [],
  infraIps: [],
  cdnQuarantineAsns: [],
  maxFencesPerHour: 100,
  maxMrsPerHour: 100,
};

describe("Purple Loop Scorecard", () => {
  let hub: Hub;
  let synth: ProfileSynthesizer;
  let scorecard: PurpleScorecard;

  before(async () => {
    const dir = testDir();
    const store = new MemoryStore();
    hub = new Hub(dir, store, { safetyConfig: OPEN_SAFETY });
    synth = new ProfileSynthesizer(store, hub.signer, false);
    scorecard = await runPurpleLoop(hub, synth);
  });

  it("completes all steps", () => {
    assert.ok(scorecard.entries.length >= 10);
    assert.ok(scorecard.runId.startsWith("purple-"));
  });

  it("creates watch on suspect signal", () => {
    const entry = scorecard.entries.find((e) => e.step === "1_antex_watch_signal");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
  });

  it("ingests lead-up data", () => {
    const entry = scorecard.entries.find((e) => e.step === "2_leadup_ingest");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
  });

  it("processes contain signal", () => {
    const entry = scorecard.entries.find((e) => e.step === "3_antex_contain_signal");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
  });

  it("generates signed feeds", () => {
    const pf = scorecard.entries.find((e) => e.step === "4a_pfsense_feed");
    const nft = scorecard.entries.find((e) => e.step === "4b_nftables_feed");
    assert.ok(pf);
    assert.ok(nft);
    assert.equal(pf.status, "pass");
    assert.equal(nft.status, "pass");
  });

  it("renders IaC for all backends", () => {
    const entry = scorecard.entries.find((e) => e.step === "5_iac_renderers");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
    assert.ok(entry.detail.includes("4 backends"));
  });

  it("runs profile synthesis", () => {
    const entry = scorecard.entries.find((e) => e.step === "7_profile_synthesis");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
    assert.ok(entry.detail.includes("candidate"));
  });

  it("checks overview health", () => {
    const entry = scorecard.entries.find((e) => e.step === "8_overview_health");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
  });

  it("releases fence", () => {
    const entry = scorecard.entries.find((e) => e.step === "9_fence_release");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
  });

  it("runs stale expiry", () => {
    const entry = scorecard.entries.find((e) => e.step === "10_stale_expiry");
    assert.ok(entry);
    assert.equal(entry.status, "pass");
  });

  it("overall scorecard passes", () => {
    assert.equal(scorecard.passed, true);
    assert.ok(scorecard.score > 0);
  });
});

describe("Purple Loop without synthesizer", () => {
  it("skips synthesis steps gracefully", async () => {
    const dir = testDir();
    const store = new MemoryStore();
    const hub = new Hub(dir, store, { safetyConfig: OPEN_SAFETY });
    const scorecard = await runPurpleLoop(hub);
    const synthEntry = scorecard.entries.find((e) => e.step === "7_profile_synthesis");
    assert.ok(synthEntry);
    assert.equal(synthEntry.status, "skip");
    assert.equal(scorecard.passed, true);
  });
});
