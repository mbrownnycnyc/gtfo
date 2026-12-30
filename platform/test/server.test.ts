import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Hub } from "../src/control/hub.ts";
import { Accounts } from "../src/control/accounts.ts";
import { MemoryStore } from "../src/telemetry/store.ts";
import { createGtfoServer } from "../src/control/server.ts";
import { ProfileSynthesizer } from "../src/synthesizer/synthesizer.ts";
import { verifyFeedSignature } from "../src/shared/signing.ts";
import type { SafetyConfig } from "../src/control/fencePlanner.ts";

function tmpData(): string { return mkdtempSync(join(tmpdir(), "gtfo-srv-")); }

const TOKEN = "test-token-at-least-16-chars-long";
const OPEN_SAFETY: SafetyConfig = {
  allowlistCidrs: [], managementCidrs: [], infraIps: [],
  cdnQuarantineAsns: [], maxFencesPerHour: 20, maxMrsPerHour: 10,
};

const BROWSER_ENTRY = {
  ts: new Date().toISOString(), method: "GET", path: "/", queryKeys: [], headerNames: ["accept-language", "sec-ch-ua", "sec-fetch-mode"],
  ua: "Mozilla/5.0 Chrome/130", ja4: "t13d1516h2_browser", status: 200, bytes: 10,
};

describe("GTFO HTTP API", () => {
  let hub: Hub;
  let server: ReturnType<typeof createGtfoServer>["server"];
  let base: string;
  let dataDir: string;
  let store: MemoryStore;

  before(async () => {
    dataDir = tmpData();
    store = new MemoryStore();
    hub = new Hub(dataDir, store, { safetyConfig: OPEN_SAFETY });
    const synthesizer = new ProfileSynthesizer(store, hub.signer, false);
    const s = createGtfoServer({ hub, ingestToken: TOKEN, synthesizer, log: () => {} });
    server = s.server;
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address() as { port: number };
    base = `http://127.0.0.1:${addr.port}`;
  });
  after(() => { server.close(); rmSync(dataDir, { recursive: true, force: true }); });

  it("GET /healthz returns ok", async () => {
    const resp = await fetch(`${base}/healthz`);
    assert.equal(resp.status, 200);
    const body = await resp.json() as { status: string };
    assert.equal(body.status, "ok");
  });

  it("GET /api/overview returns empty state", async () => {
    const resp = await fetch(`${base}/api/overview`);
    assert.equal(resp.status, 200);
    const body = await resp.json() as { watches: { total: number } };
    assert.equal(body.watches.total, 0);
  });

  it("POST /api/signals/antex requires auth", async () => {
    const resp = await fetch(`${base}/api/signals/antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client: "10.0.0.1", stage: "watch", antex_state: "suspect" }),
    });
    assert.equal(resp.status, 401);
  });

  it("POST /api/signals/antex watch creates watch", async () => {
    const resp = await fetch(`${base}/api/signals/antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ client: "10.0.0.10", stage: "watch", antex_state: "suspect" }),
    });
    assert.equal(resp.status, 200);
    const body = await resp.json() as { watch_id: string };
    assert.ok(body.watch_id);
  });

  it("POST /api/signals/antex contain creates fence", async () => {
    const resp = await fetch(`${base}/api/signals/antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ client: "10.0.0.11", stage: "contain", antex_state: "confirmed", indicators: ["10.0.0.11"] }),
    });
    assert.equal(resp.status, 200);
    const body = await resp.json() as { fence_id: string };
    assert.ok(body.fence_id);
  });

  it("POST /api/ingest/leadup stores entries", async () => {
    await fetch(`${base}/api/signals/antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ client: "10.0.0.12", stage: "watch", antex_state: "suspect" }),
    });
    const resp = await fetch(`${base}/api/ingest/leadup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({
        client: "10.0.0.12",
        entries: [{ ts: new Date().toISOString(), method: "GET", path: "/", queryKeys: [], headerNames: ["user-agent"], ua: "test-agent/1.0", ja4: "t13d_srv_test", status: 200, bytes: 100 }],
      }),
    });
    assert.equal(resp.status, 200);
    const body = await resp.json() as { stored: number };
    assert.equal(body.stored, 1);
  });

  it("POST /api/ingest/signals stores and counts", async () => {
    const resp = await fetch(`${base}/api/ingest/signals`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ signals: [{ client: "10.0.0.13", layer: "tls", signal: "go_tls", detail: "test" }] }),
    });
    assert.equal(resp.status, 200);
    const body = await resp.json() as { stored: number; relayed: number };
    assert.equal(body.stored, 1);
    assert.equal(body.relayed, 0);
  });

  it("GET /api/feeds/* cryptographically verifies Ed25519 signatures and rejects tampering", async () => {
    const pemResp = await fetch(`${base}/api/feeds/public-key.pem`);
    assert.equal(pemResp.status, 200);
    const publicKeyPem = await pemResp.text();
    assert.ok(publicKeyPem.includes("BEGIN PUBLIC KEY"));

    // Verify pfSense feed (header signature + .sig endpoint)
    const pfResp = await fetch(`${base}/api/feeds/pfsense-blocklist.txt`);
    assert.equal(pfResp.status, 200);
    const pfSigHdr = pfResp.headers.get("X-GTFO-Signature") ?? "";
    assert.ok(pfSigHdr.length > 0);
    assert.equal(pfResp.headers.get("X-GTFO-Key-Fingerprint"), hub.signer.fingerprint);
    const pfBody = await pfResp.text();
    assert.ok(pfBody.includes("10.0.0.11"));
    assert.equal(verifyFeedSignature(pfBody, pfSigHdr, publicKeyPem), true);

    const pfSigFile = (await (await fetch(`${base}/api/feeds/pfsense-blocklist.txt.sig`)).text()).trim();
    assert.equal(verifyFeedSignature(pfBody, pfSigFile, publicKeyPem), true);
    assert.equal(verifyFeedSignature(pfBody + "9.9.9.9\n", pfSigFile, publicKeyPem), false);

    // Verify nftables feed (header signature + .sig endpoint)
    const nftResp = await fetch(`${base}/api/feeds/nftables-set.nft`);
    assert.equal(nftResp.status, 200);
    const nftSigHdr = nftResp.headers.get("X-GTFO-Signature") ?? "";
    const nftBody = await nftResp.text();
    assert.ok(nftBody.includes("define gtfo_blocked"));
    assert.ok(nftBody.includes("10.0.0.11"));
    assert.equal(verifyFeedSignature(nftBody, nftSigHdr, publicKeyPem), true);

    const nftSigFile = (await (await fetch(`${base}/api/feeds/nftables-set.nft.sig`)).text()).trim();
    assert.equal(verifyFeedSignature(nftBody, nftSigFile, publicKeyPem), true);
    assert.equal(verifyFeedSignature("tampered", nftSigFile, publicKeyPem), false);
  });

  it("GET /api/watches lists watch records", async () => {
    const resp = await fetch(`${base}/api/watches`);
    assert.equal(resp.status, 200);
    const body = await resp.json() as { watches: unknown[] };
    assert.ok(body.watches.length > 0);
  });

  it("GET /api/fences lists fence records", async () => {
    const resp = await fetch(`${base}/api/fences`);
    assert.equal(resp.status, 200);
    const body = await resp.json() as { fences: unknown[] };
    assert.ok(body.fences.length > 0);
  });

  it("POST /api/fences/:id/release releases a fence and removes it from signed feeds", async () => {
    const fencesResp = await fetch(`${base}/api/fences`);
    const { fences } = await fencesResp.json() as { fences: { id: string; stage: string }[] };
    const active = fences.find((f) => f.stage === "active");
    assert.ok(active, "need an active fence");
    const resp = await fetch(`${base}/api/fences/${active.id}/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ released_by: "somebody-else" }),
    });
    assert.equal(resp.status, 200);
    const body = await resp.json() as { stage: string; released_by: string };
    assert.equal(body.stage, "released");
    assert.equal(body.released_by, "local", "the name comes from the session, not the body");

    const postFeed = await (await fetch(`${base}/api/feeds/pfsense-blocklist.txt`)).text();
    assert.ok(!postFeed.includes("10.0.0.11"));
  });

  it("synthesizer, dry-run, events, and architecture endpoints work over HTTP", async () => {
    const benign = await fetch(`${base}/api/ingest/leadup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ client: "203.0.113.9", antex_state: "normal", entries: [BROWSER_ENTRY] }),
    });
    assert.equal(benign.status, 200);
    const synthResp = await fetch(`${base}/api/profiles/synthesize`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ client: "10.0.0.12", createdBy: "op1" }),
    });
    assert.equal(synthResp.status, 200);
    const synthBody = await synthResp.json() as { candidate_id: string; replay_passed: boolean };
    assert.ok(synthBody.candidate_id);
    assert.equal(synthBody.replay_passed, true);

    const listResp = await fetch(`${base}/api/profiles`);
    assert.equal(listResp.status, 200);
    const listBody = await listResp.json() as { candidates: unknown[] };
    assert.ok(listBody.candidates.length >= 1);

    const pushResp = await fetch(`${base}/api/profiles/${synthBody.candidate_id}/push-antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ override_unverified: true }), // single-actor fixture; X1 override
    });
    assert.equal(pushResp.status, 200);

    const dryResp = await fetch(`${base}/api/iac/dry-run`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({
        context: { fenceId: "f-dry", client: "198.51.100.9", indicators: ["198.51.100.9"], expiresAt: "2026-12-20T00:00:00Z", mode: "two_speed" },
        backends: ["pfsense", "nftables", "haproxy", "cloudflare"],
      }),
    });
    assert.equal(dryResp.status, 200);
    const dryBody = await dryResp.json() as { ok: boolean; results: unknown[] };
    assert.equal(dryBody.ok, true);
    assert.equal(dryBody.results.length, 4);

    const archSave = await fetch(`${base}/api/architecture`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${TOKEN}` },
      body: JSON.stringify({ report: { name: "lab", scope: "internal", strongestSuggestion: "Option B" } }),
    });
    assert.equal(archSave.status, 200);
    const archGet = await fetch(`${base}/api/architecture`);
    assert.equal(archGet.status, 200);
    const archBody = await archGet.json() as { report: { name: string } };
    assert.equal(archBody.report.name, "lab");

    const evResp = await fetch(`${base}/api/events`);
    assert.equal(evResp.status, 200);
    const evBody = await evResp.json() as { events: unknown[] };
    assert.ok(evBody.events.length > 0);
  });

  it("GET /api/telemetry/health returns store health", async () => {
    const resp = await fetch(`${base}/api/telemetry/health`);
    assert.equal(resp.status, 200);
    const body = await resp.json() as { ok: boolean; backend: string };
    assert.equal(body.ok, true);
    assert.equal(body.backend, "memory");
  });
});

describe("GTFO RBAC & Auth contract", () => {
  let server: ReturnType<typeof createGtfoServer>["server"];
  let base: string;
  let dir: string;

  before(async () => {
    dir = tmpData();
    const store = new MemoryStore();
    const hub = new Hub(dir, store, { safetyConfig: OPEN_SAFETY });
    const accounts = new Accounts(join(dir, "users.json"));
    const synthesizer = new ProfileSynthesizer(store, hub.signer, false);
    const s = createGtfoServer({ hub, ingestToken: TOKEN, synthesizer, accounts, requireAuth: true, features: ["mock"], log: () => {} });
    server = s.server;
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });
  after(() => { server.close(); rmSync(dir, { recursive: true, force: true }); });

  it("enforces setup, login, RBAC roles, and SoD", async () => {
    const st1 = await (await fetch(`${base}/api/auth/status`)).json() as { setupNeeded: boolean; features: { mock: boolean } };
    assert.equal(st1.setupNeeded, true);
    assert.equal(st1.features.mock, true);

    const unauth = await fetch(`${base}/api/overview`);
    assert.equal(unauth.status, 401);

    // Setup first admin
    const setup = await fetch(`${base}/api/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin1", password: "correct-horse-battery" }),
    });
    assert.equal(setup.status, 201);

    // Login as admin1
    const loginAdmin = await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin1", password: "correct-horse-battery" }),
    });
    assert.equal(loginAdmin.status, 200);
    const adm = await loginAdmin.json() as { token: string };

    // Create viewer, operator, approver
    for (const [u, r] of [["v1", "viewer"], ["op1", "operator"], ["ap1", "approver"]]) {
      const cr = await fetch(`${base}/api/users`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${adm.token}` },
        body: JSON.stringify({ username: u, password: "correct-horse-battery", role: r }),
      });
      assert.equal(cr.status, 201);
    }

    const loginOp = await (await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "op1", password: "correct-horse-battery" }),
    })).json() as { token: string };

    const loginAp = await (await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "ap1", password: "correct-horse-battery" }),
    })).json() as { token: string };

    const seed = await fetch(`${base}/api/ingest/leadup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({ client: "203.0.113.9", antex_state: "normal", entries: [BROWSER_ENTRY] }),
    });
    assert.equal(seed.status, 200);

    // Operator can synthesize, cannot push-antex (approver required)
    const syn = await fetch(`${base}/api/profiles/synthesize`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${loginOp.token}` },
      body: JSON.stringify({ client: "198.51.100.77" }),
    });
    assert.equal(syn.status, 200);
    const synBody = await syn.json() as { candidate_id: string };

    const opPush = await fetch(`${base}/api/profiles/${synBody.candidate_id}/push-antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${loginOp.token}` },
      body: JSON.stringify({}),
    });
    assert.equal(opPush.status, 403);

    // The ingest token drafts, and never decides (separation of duties)
    for (const p of [`/api/profiles/${synBody.candidate_id}/push-antex`, "/api/fences/x/release", "/api/reviews/x/approve"]) {
      const r = await fetch(`${base}${p}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ approver: "ap1", released_by: "ap1" }),
      });
      assert.equal(r.status, 403, p);
    }
    const machineUsers = await fetch(`${base}/api/users`, { headers: { Authorization: `Bearer ${TOKEN}` } });
    assert.equal(machineUsers.status, 403);

    // Approver can push-antex
    const apPush = await fetch(`${base}/api/profiles/${synBody.candidate_id}/push-antex`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${loginAp.token}` },
      body: JSON.stringify({ override_unverified: true }), // single-actor fixture; X1 override
    });
    assert.equal(apPush.status, 200);
  });
});
