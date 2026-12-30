// End-to-end live-HTTP Triad Purple Loop test (Spec Phase 4):
// ARTEX/Classifier -> ANTEX Control + GtfoHook -> GTFO Control -> Mock GitLab v4 + Mock LiteLLM
// -> Signed TTL feeds verified via public key -> Profile synthesis -> ANTEX two-person queue
// -> ANTEX approver signCandidate (SoD) -> GTFO fence release + expiry cleanup MR.
// When running standalone in example/gtfo CI (without sibling ../ANTEX checkout), skips gracefully.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

import { Hub as GtfoHub } from "../src/control/hub.ts";
import { createGtfoServer } from "../src/control/server.ts";
import { MemoryStore } from "../src/telemetry/store.ts";
import { ProfileSynthesizer } from "../src/synthesizer/synthesizer.ts";
import { GitLabMrOrchestrator, verifyCommitTrailers } from "../src/iac/gitlab.ts";
import { verifyFeedSignature } from "../src/shared/signing.ts";
import type { SafetyConfig } from "../src/control/fencePlanner.ts";

const ANTEX_ROOT = ["../../../ANTEX/", "../../../antex/"].map((p) => new URL(p, import.meta.url))
  .find((u) => existsSync(fileURLToPath(u))) ?? new URL("../../../ANTEX/", import.meta.url);
const ANTEX_HUB_URL = new URL("platform/src/control/hub.ts", ANTEX_ROOT);
const ANTEX_SERVER_URL = new URL("platform/src/control/server.ts", ANTEX_ROOT);
const ANTEX_CLS_URL = new URL("platform/src/edge/classifier.ts", ANTEX_ROOT);
const ANTEX_POLICY_URL = new URL("platform/src/shared/policy.ts", ANTEX_ROOT);
const ANTEX_EVENTS_URL = new URL("platform/src/shared/events.ts", ANTEX_ROOT);
const ANTEX_LOCAL_YAML = new URL("config/antex.local.yaml", ANTEX_ROOT);
const HAS_ANTEX = existsSync(fileURLToPath(ANTEX_HUB_URL)) && existsSync(fileURLToPath(ANTEX_LOCAL_YAML));

const ANTEX_TOKEN = "antex-e2e-machine-token-1234";
const GTFO_TOKEN = "gtfo-e2e-machine-token-12345";
const OPEN_SAFETY: SafetyConfig = {
  allowlistCidrs: [],
  managementCidrs: [],
  infraIps: [],
  cdnQuarantineAsns: [],
  maxFencesPerHour: 50,
  maxMrsPerHour: 50,
};

function listen(srv: Server): Promise<string> {
  return new Promise((resolve) => {
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address() as { port: number };
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

async function waitFor(fn: () => boolean | Promise<boolean>, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for async condition");
}

describe("Live HTTP Triad Purple Loop E2E", { skip: !HAS_ANTEX ? "sibling ../ANTEX repo not present (standalone CI)" : false }, () => {
  let tmpRoot = "";
  let antexServer: Server;
  let gtfoServer: Server;
  let gitlabServer: Server;
  let litellmServer: Server;
  let antexBase = "";
  let gtfoBase = "";
  let antexHub: {
    draft(t: string, d: string): void;
    sign(h: string, a: string): void;
    drafts: { hash: string }[];
    gtfoHook: unknown;
    ingest(evs: unknown[]): void;
    signCandidate(id: string, a: string): { signed?: unknown };
  };
  let gtfoHub: GtfoHub;
  let mkAntexEvent: (c: string, e: Record<string, unknown>) => unknown;
  let classifier: {
    observe(f: Record<string, unknown>): unknown;
    leadup: { peek(c: string): unknown[] };
  };

  const gitlabCommits: { branch: string; commit_message: string; actions: { action: string; file_path: string }[] }[] = [];
  const gitlabMrs: { iid: number; source_branch: string; labels: string; auto_merge?: boolean }[] = [];
  let mrSeq = 500;

  before(async () => {
    if (!HAS_ANTEX) return;
    const [
      { Hub: AntexHub, GtfoHook },
      { createControl: createAntexControl },
      { Classifier },
      { parsePolicy },
      { mkEvent },
    ] = await Promise.all([
      import(ANTEX_HUB_URL.href),
      import(ANTEX_SERVER_URL.href),
      import(ANTEX_CLS_URL.href),
      import(ANTEX_POLICY_URL.href),
      import(ANTEX_EVENTS_URL.href),
    ]);
    mkAntexEvent = mkEvent;

    tmpRoot = mkdtempSync(join(tmpdir(), "gtfo-triad-e2e-"));
    const antexDir = join(tmpRoot, "antex");
    const gtfoDir = join(tmpRoot, "gtfo");

    gitlabServer = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req as AsyncIterable<Buffer>) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      const url = req.url ?? "/";
      if (url.endsWith("/repository/branches")) {
        res.writeHead(201, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ name: body.branch }));
      }
      if (url.endsWith("/repository/commits")) {
        gitlabCommits.push(body);
        res.writeHead(201, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ id: `sha-${gitlabCommits.length}` }));
      }
      const one = /\/merge_requests\/(\d+)(\/merge)?$/.exec(url);
      if (one) {
        const mr = gitlabMrs.find((m) => m.iid === Number(one[1]))!;
        if (one[2]) mr.auto_merge = body.auto_merge;
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ iid: mr.iid, state: "merged", sha: "abc", head_pipeline: { status: "running" } }));
      }
      if (url.endsWith("/merge_requests")) {
        mrSeq++;
        gitlabMrs.push({ iid: mrSeq, ...body });
        res.writeHead(201, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ iid: mrSeq, web_url: `http://gitlab.local/mr/${mrSeq}` }));
      }
      res.writeHead(404);
      res.end();
    });
    const gitlabBase = await listen(gitlabServer);

    litellmServer = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req as AsyncIterable<Buffer>) chunks.push(c);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        choices: [{ message: { content: "Automated scanner exhibiting non-GREASE JA3 and missing browser Sec-Fetch headers." } }],
      }));
    });
    const litellmBase = await listen(litellmServer);

    antexHub = new AntexHub(antexDir);
    const antexPolicyText = readFileSync(fileURLToPath(ANTEX_LOCAL_YAML), "utf8");
    antexHub.draft(antexPolicyText, "alice");
    antexHub.sign(antexHub.drafts[0].hash, "bob");
    const ctrl = createAntexControl(antexHub, { dataDir: antexDir, ingestToken: ANTEX_TOKEN });
    antexServer = ctrl.server;
    antexBase = await listen(antexServer);

    const store = new MemoryStore();
    const dummyGitlabHub = new GtfoHub(gtfoDir, store, { safetyConfig: OPEN_SAFETY });
    const gitlab = new GitLabMrOrchestrator(
      { url: gitlabBase, projectId: "sec/iac", token: "glpat-e2e", targetBranch: "main" },
      dummyGitlabHub.signer,
    );
    gtfoHub = new GtfoHub(gtfoDir, store, {
      safetyConfig: OPEN_SAFETY,
      antexRelayUrl: antexBase,
      antexIngestToken: ANTEX_TOKEN,
      gitlab,
      iacBackends: ["pfsense", "nftables"],
    });
    const synthesizer = new ProfileSynthesizer(store, gtfoHub.signer, {
      llmEnabled: true,
      llmUrl: litellmBase,
      llmModel: "local-qwen",
      antexUrl: antexBase,
      antexToken: ANTEX_TOKEN,
    });
    const gtfo = createGtfoServer({ hub: gtfoHub, ingestToken: GTFO_TOKEN, synthesizer, gitlab, log: () => {} });
    gtfoServer = gtfo.server;
    gtfoBase = await listen(gtfoServer);

    classifier = new Classifier(parsePolicy(antexPolicyText));
    antexHub.gtfoHook = new GtfoHook({ url: gtfoBase, token: GTFO_TOKEN }, classifier.leadup);
  });

  after(() => {
    antexServer?.close();
    gtfoServer?.close();
    gitlabServer?.close();
    litellmServer?.close();
    if (tmpRoot) rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("executes full ARTEX -> ANTEX -> GTFO -> GitLab/Feeds -> ANTEX two-person signed update", async () => {
    const attackerIp = "203.0.113.88";

    await gtfoHub.store.push([{
      ts: new Date().toISOString(),
      client: "203.0.113.10",
      event: "request",
      component: "edge",
      stage: "normal",
      labels: { antex_state: "normal" },
      data: {
        ja4: "t13d1516h2_browser_legit",
        headerNames: ["accept-language", "sec-ch-ua", "sec-fetch-mode"],
        ua: "Mozilla/5.0 Chrome/130",
      },
    }]);

    for (let i = 0; i < 3; i++) {
      classifier.observe({
        client: attackerIp,
        method: "GET",
        path: `/api/public/${i}`,
        query: "v=1",
        headers: {
          host: "shop.acme-defense.example",
          "user-agent": "Go-http-client/2.0",
          accept: "*/*",
        },
        ua: "Go-http-client/2.0",
        body: "",
      });
    }
    assert.equal(classifier.leadup.peek(attackerIp).length, 3);

    antexHub.ingest([mkAntexEvent("edge", {
      event: "state_change",
      client: attackerIp,
      to: "suspect",
      signal: "D3_sentinel",
      detail: "/.git/config",
    })]);

    await waitFor(() => [...gtfoHub.watches.values()].some((w) => w.client === attackerIp && w.leadup_count === 3));
    const watch = [...gtfoHub.watches.values()].find((w) => w.client === attackerIp)!;
    assert.equal(watch.stage, "watch");

    const sensorResp = await fetch(`${gtfoBase}/api/ingest/signals`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${GTFO_TOKEN}` },
      body: JSON.stringify({
        signals: [{
          client: attackerIp,
          layer: "tls",
          signal: "go_tls_fingerprint",
          ja4: "t13d191200_attacker_go",
          detail: "Suricata Go TLS client without GREASE",
        }],
      }),
    });
    assert.equal(sensorResp.status, 200);
    const sensorBody = await sensorResp.json() as { stored: number; relayed: number };
    assert.equal(sensorBody.stored, 1);
    assert.equal(sensorBody.relayed, 1);

    antexHub.ingest([mkAntexEvent("edge", {
      event: "state_change",
      client: attackerIp,
      to: "confirmed",
      signal: "D4_honeytoken_use",
      detail: "planted aws key used",
    })]);

    await waitFor(() => [...gtfoHub.fences.values()].some((f) => f.client === attackerIp && f.mr_iid !== null));
    const fence = [...gtfoHub.fences.values()].find((f) => f.client === attackerIp)!;
    assert.equal(fence.stage, "active");
    assert.equal(fence.mode, "two_speed");

    const pem = await (await fetch(`${gtfoBase}/api/feeds/public-key.pem`)).text();
    const pfResp = await fetch(`${gtfoBase}/api/feeds/pfsense-blocklist.txt`);
    const pfBody = await pfResp.text();
    const pfSig = pfResp.headers.get("X-GTFO-Signature") ?? "";
    assert.ok(pfBody.includes(attackerIp));
    assert.equal(verifyFeedSignature(pfBody, pfSig, pem), true);

    const nftResp = await fetch(`${gtfoBase}/api/feeds/nftables-set.nft`);
    const nftBody = await nftResp.text();
    const nftSig = nftResp.headers.get("X-GTFO-Signature") ?? "";
    assert.ok(nftBody.includes(attackerIp));
    assert.equal(verifyFeedSignature(nftBody, nftSig, pem), true);

    assert.ok(gitlabMrs.length >= 1);
    const fenceMr = gitlabMrs[0];
    assert.ok(fenceMr.labels.includes("gtfo-auto-merge"));
    assert.ok(fenceMr.labels.includes("gtfo-validated"));
    await gtfoHub.expireStaleWithMr();
    assert.equal(fence.auto_merge, "set");
    const trailerCheck = verifyCommitTrailers(gitlabCommits[0].commit_message, pem, gtfoHub.signer.fingerprint);
    assert.equal(trailerCheck.valid, true);
    assert.equal(trailerCheck.action, "fence");
    assert.equal(trailerCheck.fenceId, fence.id);

    const synResp = await fetch(`${gtfoBase}/api/profiles/synthesize`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${GTFO_TOKEN}` },
      body: JSON.stringify({ client: attackerIp, llmAnnotate: true, createdBy: "alice" }),
    });
    assert.equal(synResp.status, 200);
    const synBody = await synResp.json() as { candidate_id: string; replay_passed: boolean; llm_annotation?: string };
    assert.equal(synBody.replay_passed, true);
    assert.ok(synBody.llm_annotation?.includes("Automated scanner"));

    const pushResp = await fetch(`${gtfoBase}/api/profiles/${synBody.candidate_id}/push-antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ override_unverified: true }), // single-actor fixture; X1 override
    });
    assert.equal(pushResp.status, 200);
    const pushBody = await pushResp.json() as { pushed: boolean; antexCandidateId?: string };
    assert.equal(pushBody.pushed, true);
    assert.ok(pushBody.antexCandidateId?.startsWith("V-"));

    assert.throws(() => antexHub.signCandidate(pushBody.antexCandidateId!, "gtfo:local"), /SOD_VIOLATION/);
    const signedCandidate = antexHub.signCandidate(pushBody.antexCandidateId!, "carol");
    assert.ok(signedCandidate.signed);

    const relResp = await fetch(`${gtfoBase}/api/fences/${fence.id}/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(relResp.status, 200);
    const relBody = await relResp.json() as { stage: string; expiry_mr_iid?: number; expiry_mr_branch?: string };
    assert.equal(relBody.stage, "released");
    assert.ok(relBody.expiry_mr_iid);
    assert.ok(relBody.expiry_mr_branch?.startsWith("gtfo/expire-"));

    const postPfBody = await (await fetch(`${gtfoBase}/api/feeds/pfsense-blocklist.txt`)).text();
    assert.ok(!postPfBody.includes(attackerIp));
  });
});
