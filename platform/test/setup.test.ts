import { ProfileSynthesizer } from "../src/synthesizer/synthesizer.ts";
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Hub } from "../src/control/hub.ts";
import { Accounts } from "../src/control/accounts.ts";
import { createGtfoServer } from "../src/control/server.ts";
import { ElasticStore, LokiStore, MemoryStore } from "../src/telemetry/store.ts";

describe("GTFO First-Run Setup Wizard", () => {
  let dir: string;
  let hub: Hub;
  let server: ReturnType<typeof createGtfoServer>["server"];
  let base: string;
  let setupTok: string;

  let synthesizer: ProfileSynthesizer, synthOpts: { antexUrl?: string; antexToken?: string } = {};
  before(async () => {
    dir = mkdtempSync(join(tmpdir(), "gtfo-setup-test-"));
    hub = new Hub(dir, new MemoryStore());
    const accounts = new Accounts(join(dir, "users.json"));
    synthesizer = new ProfileSynthesizer(hub.store, hub.signer, {});
    synthesizer.reconfigure = (_store, opts) => { synthOpts = opts; };
    const s = createGtfoServer({
      hub,
      synthesizer,
      antexIngestToken: "antex-token-from-the-environment",
      ingestToken: "gtfo-setup-machine-token-1234",
      accounts,
      dataDir: dir,
      requireAuth: true,
      bundledLokiUrl: "http://loki:3100",
      log: () => {},
    });
    server = s.server;
    setupTok = s.ensureSetupToken() ?? "";
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  after(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it("advertises wizard=true and writes setup-token", async () => {
    assert.ok(setupTok.length >= 16);
    assert.ok(existsSync(join(dir, "setup-token")));
    const st = await (await fetch(`${base}/api/auth/status`)).json() as {
      wizard: boolean; setupNeeded: boolean; tokenFile: string | null;
    };
    assert.equal(st.wizard, true);
    assert.equal(st.setupNeeded, true);
    assert.ok(st.tokenFile);
  });

  it("gates forwarded peers without setup token", async () => {
    const denied = await fetch(`${base}/api/setup/state`, {
      headers: { "x-forwarded-for": "192.0.2.50" },
    });
    assert.equal(denied.status, 403);

    const ok = await fetch(`${base}/api/setup/state`, {
      headers: { "x-forwarded-for": "192.0.2.50", "x-setup-token": setupTok },
    });
    assert.equal(ok.status, 200);
  });

  it("enforces two-person admin + approver, supports bundled/external Loki & Elastic, hot-reconfigures, and returns 410 after complete", async () => {
    const adm = await fetch(`${base}/api/setup/admin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin1", password: "correct-horse-battery" }),
    });
    assert.equal(adm.status, 201);

    // Same username refused for approver
    const sameApr = await fetch(`${base}/api/setup/approver`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin1", password: "correct-horse-battery" }),
    });
    assert.equal(sameApr.status, 400);

    const apr = await fetch(`${base}/api/setup/approver`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "approver1", password: "correct-horse-battery" }),
    });
    assert.equal(apr.status, 201);

    // Preview external Elastic
    const pvElastic = await fetch(`${base}/api/setup/preview`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        engagement: "lab-elastic",
        roe_ack: true,
        telemetry_mode: "external_elastic",
        telemetry_url: "http://198.51.100.113:9200",
        fence_mode: "pure_mr",
        iac_backends: ["pfsense"],
      }),
    });
    assert.equal(pvElastic.status, 200);
    const pvElasticBody = await pvElastic.json() as { telemetry_mode: string; config_json: string };
    assert.equal(pvElasticBody.telemetry_mode, "external_elastic");
    assert.ok(pvElasticBody.config_json.includes('"backend": "elastic"'));

    // Preview bundled Loki
    const pvBodyObj = {
      engagement: "lab-loki",
      roe_ack: true,
      telemetry_mode: "bundled_loki",
      antex_url: "http://203.0.113.10:8950",
      fence_mode: "two_speed",
      iac_backends: ["pfsense", "nftables"],
      allowlist_cidrs: ["198.51.100.0/28"],
      management_cidrs: ["10.0.0.0/8"],
      max_fences_per_hour: 25,
      max_mrs_per_hour: 12,
    };
    const pvLoki = await (await fetch(`${base}/api/setup/preview`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pvBodyObj),
    })).json() as { hash: string; telemetry_mode: string; config_json: string };
    assert.equal(pvLoki.telemetry_mode, "bundled_loki");
    assert.ok(pvLoki.config_json.includes("http://loki:3100"));

    // Hash mismatch rejected
    const badHash = await fetch(`${base}/api/setup/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...pvBodyObj, confirm_hash: "0".repeat(64) }),
    });
    assert.equal(badHash.status, 409);

    // Complete with matching hash
    const done = await fetch(`${base}/api/setup/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...pvBodyObj, confirm_hash: pvLoki.hash }),
    });
    assert.equal(done.status, 201);
    assert.ok(hub.store instanceof LokiStore);
    assert.equal(synthOpts.antexToken, "antex-token-from-the-environment", "an empty wizard field keeps the environment's token");
    assert.equal(hub.planner.config.maxFencesPerHour, 25);
    assert.deepEqual(hub.planner.config.allowlistCidrs, ["198.51.100.0/28"]);
    assert.ok(existsSync(join(dir, "runtime-config.json")));
    assert.ok(existsSync(join(dir, "safety.json")));
    assert.equal(existsSync(join(dir, "setup-token")), false);

    // Runtime config persisted
    const saved = JSON.parse(readFileSync(join(dir, "runtime-config.json"), "utf8")) as { telemetry: { backend: string } };
    assert.equal(saved.telemetry.backend, "loki");

    // Wizard returns 410 after completion
    const afterDone = await fetch(`${base}/api/setup/state`);
    assert.equal(afterDone.status, 410);

    // Also verify ElasticStore instantiation works cleanly
    assert.ok(new ElasticStore("http://127.0.0.1:9200") instanceof ElasticStore);
  });
});
