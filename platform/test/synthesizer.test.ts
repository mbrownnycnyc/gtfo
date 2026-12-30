import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { MemoryStore, type TelemetryRecord } from "../src/telemetry/store.ts";
import { extractProfile } from "../src/synthesizer/extractor.ts";
import { shadowReplay } from "../src/synthesizer/replay.ts";
import { renderSuricata, renderSigma, renderL7VirtualPatch } from "../src/synthesizer/ruleExport.ts";
import { ProfileSynthesizer } from "../src/synthesizer/synthesizer.ts";
import { GitLabMrOrchestrator } from "../src/iac/gitlab.ts";
import { Signer } from "../src/shared/signing.ts";
import { tmpdir } from "node:os";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";

function testDir(): string { return mkdtempSync(join(tmpdir(), "gtfo-synth-")); }

function rec(overrides: Partial<TelemetryRecord> & { client: string }): TelemetryRecord {
  return {
    ts: overrides.ts ?? new Date().toISOString(),
    event: overrides.event ?? "request",
    component: overrides.component ?? "test",
    labels: overrides.labels ?? {},
    data: overrides.data ?? {},
    client: overrides.client,
    stage: overrides.stage,
  };
}

describe("Deterministic extractor", () => {
  it("extracts profile from telemetry records", async () => {
    const store = new MemoryStore();
    const now = new Date();
    const records: TelemetryRecord[] = [];
    for (let idx = 0; idx < 10; idx++) {
      records.push(rec({
        ts: new Date(now.getTime() - idx * 60_000).toISOString(),
        client: "10.0.0.50",
        data: {
          ja4: "t13d191200_002f,0035,009c,009d_0601,0501,0401",
          headerNames: ["host", "user-agent", "accept"],
          ua: "curl/7.68.0",
          path: "/api/data",
          status: 200,
        },
      }));
    }
    await store.push(records);

    const profile = await extractProfile(store, "10.0.0.50", 7);
    assert.equal(profile.client, "10.0.0.50");
    assert.ok(profile.tls.ja4);
    assert.ok(profile.http.uaFamilies.includes("curl/7.68.0"));
    assert.ok(profile.http.missingBrowserHeaders.length >= 2);
    assert.ok(profile.indicators.includes("10.0.0.50"));
    assert.ok(profile.confidence > 0);
  });

  it("handles empty store", async () => {
    const store = new MemoryStore();
    const profile = await extractProfile(store, "1.2.3.4");
    assert.equal(profile.client, "1.2.3.4");
    assert.equal(profile.indicators.length, 0);
    assert.equal(profile.confidence, 0);
  });
});

describe("0-FP shadow replay", () => {
  it("passes when no benign matches", async () => {
    const store = new MemoryStore();
    await store.push([rec({
      client: "10.0.0.1", stage: "normal",
      data: { ja4: "different_fingerprint", headerNames: ["accept-language", "sec-ch-ua", "sec-fetch-mode"], ua: "Chrome/120" },
    })]);

    const profile = await extractProfile(store, "10.0.0.50");
    const replay = await shadowReplay(store, profile, 14);
    assert.equal(replay.passed, true);
    assert.equal(replay.falsePositives, 0);
  });

  it("fails when benign traffic matches profile JA4", async () => {
    const store = new MemoryStore();
    const ja4 = "t13d191200_matching";

    const suspectRecs: TelemetryRecord[] = [];
    for (let idx = 0; idx < 5; idx++) {
      suspectRecs.push(rec({
        ts: new Date(Date.now() - idx * 60_000).toISOString(),
        client: "10.0.0.50",
        data: { ja4, headerNames: ["host"], ua: "badbot/1.0" },
      }));
    }
    await store.push(suspectRecs);

    await store.push([rec({
      client: "192.0.2.1", stage: "normal",
      data: { ja4, headerNames: ["accept-language", "sec-ch-ua", "sec-fetch-mode"], ua: "Chrome/120" },
    })]);

    const profile = await extractProfile(store, "10.0.0.50", 7);
    const replay = await shadowReplay(store, profile, 14);
    assert.equal(replay.passed, false);
    assert.ok(replay.falsePositives >= 1);
  });
});

describe("Rule export", () => {
  it("renders Suricata rules", async () => {
    const store = new MemoryStore();
    await store.push([rec({
      client: "10.0.0.50",
      data: { ja3: "abc123", ja4: "t13d_xyz", ua: "badbot", headerNames: ["host"] },
    })]);
    const profile = await extractProfile(store, "10.0.0.50");
    const rules = renderSuricata(profile);
    assert.ok(rules.includes("alert tls"));
    assert.ok(rules.includes("abc123"));
    assert.ok(rules.includes("t13d_xyz"));
  });

  it("renders Sigma rules", async () => {
    const store = new MemoryStore();
    await store.push([rec({
      client: "10.0.0.50",
      data: { ja4: "t13d_sigma", ua: "scanner", headerNames: ["host"] },
    })]);
    const profile = await extractProfile(store, "10.0.0.50");
    const sigma = renderSigma(profile);
    assert.ok(sigma.includes("title:"));
    assert.ok(sigma.includes("t13d_sigma"));
    assert.ok(sigma.includes("logsource:"));
  });

  it("renders L7 virtual-patch rules", async () => {
    const store = new MemoryStore();
    await store.push([rec({
      client: "10.0.0.50",
      data: { ua: "exploit-tool", headerNames: ["host"], path: "/admin" },
    })]);
    const profile = await extractProfile(store, "10.0.0.50");
    const patch = renderL7VirtualPatch(profile);
    assert.ok(patch.includes("exploit-tool"));
    assert.ok(patch.includes("HAProxy"));
  });
});

describe("ProfileSynthesizer", () => {
  let synth: ProfileSynthesizer;
  let store: MemoryStore;

  before(() => {
    store = new MemoryStore();
    const signer = new Signer(join(testDir(), "keys"));
    synth = new ProfileSynthesizer(store, signer, { minSources: 1 }); // X1 gate exercised separately
    void store.push([rec({
      client: "203.0.113.9", stage: "normal",
      data: { ja4: "t13d1516h2_browser", headerNames: ["accept-language", "sec-ch-ua", "sec-fetch-mode"], ua: "Chrome/130" },
    })]);
  });

  it("synthesizes a profile end-to-end", async () => {
    await store.push([rec({
      client: "10.0.0.50",
      data: { ja4: "t13d_e2e", headerNames: ["host"], ua: "tool/1.0" },
    })]);

    const result = await synth.synthesize({ client: "10.0.0.50" });
    assert.ok(result.candidateId);
    assert.ok(result.signedPayload);
    assert.ok(result.rules.suricata.length > 0);
    assert.ok(result.rules.sigma.length > 0);
    assert.equal(result.approved, false);
  });

  it("approve-push requires replay pass", async () => {
    const result = await synth.synthesize({ client: "10.0.0.50", createdBy: "operator1" });
    const push = await synth.approvePush(result.candidateId, "approver1");
    assert.equal(push.pushed, result.replay.passed);
  });

  it("approve-push enforces separation of duties (SoD)", async () => {
    const result = await synth.synthesize({ client: "10.0.0.50", createdBy: "operator1" });
    const push = await synth.approvePush(result.candidateId, "operator1");
    assert.equal(push.pushed, false);
    assert.ok(push.reason?.includes("SOD_VIOLATION"));
  });

  it("approve-push rejects unknown candidate", async () => {
    const push = await synth.approvePush("nonexistent", "operator1");
    assert.equal(push.pushed, false);
    assert.ok(push.reason?.includes("not found"));
  });

  it("M1: a reserved automation/glue principal may not approve (authority concentration)", async () => {
    const signer = new Signer(join(testDir(), "keys"));
    const s = new ProfileSynthesizer(store, signer, { minSources: 1, reservedApprovers: ["morrigan", "ci-bot"] });
    const r = await s.synthesize({ client: "10.0.0.50", createdBy: "operator1" });
    const blocked = await s.approvePush(r.candidateId, "Morrigan"); // case-insensitive
    assert.equal(blocked.pushed, false);
    assert.ok(blocked.reason?.includes("AUTHORITY_CONCENTRATION"));
    const ok = await s.approvePush(r.candidateId, "approver1");
    assert.equal(ok.pushed, r.replay.passed);
  });

  it("X1: a single-actor profile is unverified and blocked for poisoning review unless overridden", async () => {
    await store.push([rec({
      client: "10.9.9.9", stage: "confirmed", labels: { antex_state: "confirmed" },
      data: { ja4: "t13d_x1", headerNames: ["host"], ua: "tool/1.0" },
    })]);
    const signer = new Signer(join(testDir(), "keys"));
    const s = new ProfileSynthesizer(store, signer, {}); // default minSources = 2
    const r = await s.synthesize({ client: "10.9.9.9", createdBy: "alice" });
    assert.equal(r.sourceCount, 1);
    assert.equal(r.trust, "unverified");
    const blocked = await s.approvePush(r.candidateId, "bob");
    assert.equal(blocked.pushed, false);
    assert.ok(blocked.reason?.includes("POISONING_REVIEW"));
    const overridden = await s.approvePush(r.candidateId, "bob", true);
    assert.equal(overridden.pushed, true); // no ANTEX configured -> approved locally
  });

  it("posts validated candidate to ANTEX signing queue and handles errors", async () => {
    const signer = new Signer(join(testDir(), "keys"));
    const posted: Record<string, unknown>[] = [];
    const okFetch = (async (_url: string, init?: RequestInit) => {
      posted.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response(JSON.stringify({ ok: true, antex_candidate_id: "V-antex-1" }), { status: 201 });
    }) as typeof fetch;

    const remoteSynth = new ProfileSynthesizer(store, signer, {
      antexUrl: "http://127.0.0.1:8950",
      antexToken: "tok",
      fetchFn: okFetch,
      minSources: 1,
    });
    const res = await remoteSynth.synthesize({ client: "10.0.0.50", createdBy: "alice" });
    const push = await remoteSynth.approvePush(res.candidateId, "bob");
    assert.equal(push.pushed, true);
    assert.equal(push.antexCandidateId, "V-antex-1");
    assert.equal(posted.length, 1);
    assert.equal(posted[0].submitted_by, "bob");

    const failSynth = new ProfileSynthesizer(store, signer, {
      antexUrl: "http://127.0.0.1:8950",
      antexToken: "tok",
      fetchFn: (async () => new Response("rejected", { status: 422 })) as typeof fetch,
      minSources: 1,
    });
    const res2 = await failSynth.synthesize({ client: "10.0.0.50", createdBy: "alice" });
    const push2 = await failSynth.approvePush(res2.candidateId, "bob");
    assert.equal(push2.pushed, false);
    assert.ok(push2.reason?.includes("422"));
  });

  it("calls LiteLLM for advisory annotation and falls back gracefully without altering replay", async () => {
    const signer = new Signer(join(testDir(), "keys"));
    const llmSynth = new ProfileSynthesizer(store, signer, {
      llmEnabled: true,
      llmUrl: "http://127.0.0.1:4000",
      llmModel: "qwen2.5",
      fetchFn: (async () => new Response(JSON.stringify({
        choices: [{ message: { content: "Likely Go HTTP scanner missing browser headers." } }],
      }), { status: 200 })) as typeof fetch,
    });
    const res = await llmSynth.synthesize({ client: "10.0.0.50", llmAnnotate: true });
    assert.ok(res.llmAnnotation?.includes("Likely Go HTTP scanner"));
    assert.equal(res.replay.passed, true);

    const fallbackSynth = new ProfileSynthesizer(store, signer, {
      llmEnabled: true,
      llmUrl: "http://127.0.0.1:4000",
      fetchFn: (async () => { throw new Error("timeout"); }) as typeof fetch,
    });
    const resFallback = await fallbackSynth.synthesize({ client: "10.0.0.50", llmAnnotate: true });
    assert.ok(resFallback.llmAnnotation?.startsWith("[LiteLLM advisory]"));
    assert.equal(resFallback.replay.passed, true);
  });

  it("exports validated rules to GitLab continuous-prevention MR", async () => {
    const signer = new Signer(join(testDir(), "keys"));
    const mockGitlabFetch = (async (url: string, init?: RequestInit) => {
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      if (url.endsWith("/repository/branches")) return new Response(JSON.stringify({ name: body.branch }), { status: 201 });
      if (url.endsWith("/repository/commits")) return new Response(JSON.stringify({ id: "c1" }), { status: 201 });
      if (url.endsWith("/merge_requests")) return new Response(JSON.stringify({ iid: 77, web_url: "https://gl/mr/77" }), { status: 201 });
      return new Response("", { status: 404 });
    }) as typeof fetch;
    const gitlab = new GitLabMrOrchestrator(
      { url: "https://gl", projectId: "p", token: "t", targetBranch: "main" },
      signer,
      mockGitlabFetch,
    );
    const res = await synth.synthesize({ client: "10.0.0.50" });
    const exported = await synth.exportRulesMr(res.candidateId, gitlab);
    assert.equal(exported.exported, true);
    assert.equal(exported.mr?.iid, 77);
  });
});
