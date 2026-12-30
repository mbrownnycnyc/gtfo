import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Hub, type AntexSignal } from "../src/control/hub.ts";
import { GitLabMrOrchestrator } from "../src/iac/gitlab.ts";
import { MemoryStore } from "../src/telemetry/store.ts";
import type { SafetyConfig } from "../src/control/fencePlanner.ts";

function tmpData(): string { return mkdtempSync(join(tmpdir(), "gtfo-test-")); }

// Tests use RFC1918 addresses; disable default management CIDR blocking.
const OPEN_SAFETY: SafetyConfig = {
  allowlistCidrs: [], managementCidrs: [], infraIps: [],
  cdnQuarantineAsns: [], maxFencesPerHour: 20, maxMrsPerHour: 10,
};
function testHub(dir?: string): Hub { return new Hub(dir ?? tmpData(), new MemoryStore(), { safetyConfig: OPEN_SAFETY }); }

describe("Hub", () => {
  let dataDir: string;
  let hub: Hub;

  before(() => {
    dataDir = tmpData();
    hub = testHub(dataDir);
  });
  after(() => rmSync(dataDir, { recursive: true, force: true }));

  it("overview starts empty", () => {
    const o = hub.overview();
    assert.equal(o.watches.total, 0);
    assert.equal(o.fences.active, 0);
    assert.ok(o.key_fingerprint.length > 0);
  });

  it("processAntexSignal watch creates watch record", () => {
    const signal: AntexSignal = { client: "10.0.0.1", stage: "watch", antex_state: "suspect" };
    const { watch, fence } = hub.processAntexSignal(signal);
    assert.ok(watch);
    assert.equal(watch.stage, "watch");
    assert.equal(watch.client, "10.0.0.1");
    assert.equal(fence, undefined);
    assert.equal(hub.overview().watches.watching, 1);
  });

  it("processAntexSignal contain creates fence", () => {
    const signal: AntexSignal = { client: "10.0.0.2", stage: "contain", antex_state: "confirmed", indicators: ["10.0.0.2"] };
    const { watch, fence } = hub.processAntexSignal(signal);
    assert.ok(watch);
    assert.equal(watch.stage, "contain");
    assert.ok(fence);
    assert.equal(fence.stage, "active");
    assert.equal(fence.mode, "two_speed");
    assert.equal(fence.client, "10.0.0.2");
    assert.ok(fence.expires_at > new Date().toISOString());
  });

  it("watch then contain upgrades and creates fence", () => {
    const watchSig: AntexSignal = { client: "10.0.0.3", stage: "watch", antex_state: "suspect" };
    hub.processAntexSignal(watchSig);
    const containSig: AntexSignal = { client: "10.0.0.3", stage: "contain", antex_state: "confirmed" };
    const { watch, fence } = hub.processAntexSignal(containSig);
    assert.ok(watch);
    assert.equal(watch.stage, "contain");
    assert.ok(fence);
    assert.equal(watch.fence_id, fence.id);
  });

  it("duplicate watch does not create second record", () => {
    const before = hub.watches.size;
    hub.processAntexSignal({ client: "10.0.0.1", stage: "watch", antex_state: "suspect" });
    assert.equal(hub.watches.size, before);
  });

  it("contain signal includes indicators in fence", () => {
    const signal: AntexSignal = { client: "10.0.0.4", stage: "contain", antex_state: "confirmed", indicators: ["10.0.0.4", "10.0.0.0/24"] };
    const { fence } = hub.processAntexSignal(signal);
    assert.ok(fence);
    assert.deepEqual(fence.indicators, ["10.0.0.4", "10.0.0.0/24"]);
  });

  it("releaseFence marks fence released", () => {
    const { fence } = hub.processAntexSignal({ client: "10.0.0.5", stage: "contain", antex_state: "confirmed" });
    assert.ok(fence);
    const released = hub.releaseFence(fence.id, "operator1");
    assert.ok(released);
    assert.equal(released.stage, "released");
    assert.equal(released.released_by, "operator1");
  });

  it("releaseFence returns null for unknown id", () => {
    assert.equal(hub.releaseFence("nonexistent", "op"), null);
  });

  it("ingestLeadup stores entries and updates watch", () => {
    hub.processAntexSignal({ client: "10.0.0.6", stage: "watch", antex_state: "suspect" });
    hub.ingestLeadup("10.0.0.6", [
      { ts: new Date().toISOString(), method: "GET", path: "/api/users", queryKeys: [], headerNames: ["user-agent"], ua: "curl/8.0", status: 200, bytes: 500 },
      { ts: new Date().toISOString(), method: "POST", path: "/api/login", queryKeys: [], headerNames: ["user-agent", "content-type"], ua: "curl/8.0", status: 401, bytes: 50 },
    ]);
    const watch = [...hub.watches.values()].find((w) => w.client === "10.0.0.6");
    assert.ok(watch);
    assert.equal(watch.leadup_count, 2);
  });

  it("circuit breaker limits fences per hour", () => {
    const small = new Hub(tmpData(), new MemoryStore(), { maxFencesPerHour: 2, safetyConfig: { ...OPEN_SAFETY, maxFencesPerHour: 2 } });
    small.processAntexSignal({ client: "1.1.1.1", stage: "contain", antex_state: "confirmed" });
    small.processAntexSignal({ client: "1.1.1.2", stage: "contain", antex_state: "confirmed" });
    const { fence } = small.processAntexSignal({ client: "1.1.1.3", stage: "contain", antex_state: "confirmed" });
    assert.equal(fence, undefined); // breaker tripped
  });
});

describe("Signed feeds", () => {
  it("pfSense feed includes active fence entries", () => {
    const hub = testHub();
    hub.processAntexSignal({ client: "192.0.2.100", stage: "contain", antex_state: "confirmed", indicators: ["192.0.2.100"] });
    const { content, signature } = hub.generatePfSenseFeed();
    assert.ok(content.includes("192.0.2.100"));
    assert.ok(signature.length > 0);
  });

  it("nftables feed wraps entries in define", () => {
    const hub = testHub();
    hub.processAntexSignal({ client: "10.0.0.99", stage: "contain", antex_state: "confirmed" });
    const { content } = hub.generateNftablesFeed();
    assert.ok(content.includes("define gtfo_blocked"));
    assert.ok(content.includes("10.0.0.99"));
  });

  it("empty feed produces valid output", () => {
    const hub = testHub();
    const { content } = hub.generatePfSenseFeed();
    assert.equal(content, "");
    const { content: nft } = hub.generateNftablesFeed();
    assert.ok(nft.includes("define gtfo_blocked = { }"));
  });
});

describe("Fence expiry", () => {
  it("expireStale expires past-due fences", () => {
    const hub = testHub();
    hub.processAntexSignal({ client: "10.0.0.90", stage: "contain", antex_state: "confirmed" });
    const fence = [...hub.fences.values()][0];
    // Backdate expiry
    fence.expires_at = new Date(Date.now() - 1000).toISOString();
    const expired = hub.expireStale();
    assert.equal(expired.length, 1);
    assert.equal(expired[0].stage, "expired");
  });
});

describe("Containment modes & GitLab MR lifecycle", () => {
  it("Option A (pure_mr) and CDN downgrade (l7_scoped) do not emit L3/L4 feed entries", () => {
    const pureMrHub = new Hub(tmpData(), new MemoryStore(), { safetyConfig: OPEN_SAFETY, defaultFenceMode: "pure_mr" });
    const { fence: fPure } = pureMrHub.processAntexSignal({ client: "198.51.100.2", stage: "contain", antex_state: "confirmed" });
    assert.ok(fPure);
    assert.equal(fPure.mode, "pure_mr");
    assert.equal(fPure.enforcement, "l3_block");
    assert.deepEqual(fPure.feed_entries, []);
    assert.equal(pureMrHub.generatePfSenseFeed().content, "");

    const cdnHub = new Hub(tmpData(), new MemoryStore(), {
      safetyConfig: { ...OPEN_SAFETY, cdnQuarantineAsns: ["AS13335"] },
    });
    const { fence: fCdn } = cdnHub.processAntexSignal({ client: "198.51.100.3", stage: "contain", antex_state: "confirmed" });
    assert.ok(fCdn);
    assert.equal(fCdn.mode, "two_speed");
    assert.equal(fCdn.enforcement, "l7_scoped");
    assert.deepEqual(fCdn.feed_entries, []);
  });

  it("opens fence MR, release expiry MR, and stale expiry MR", async () => {
    const dir = tmpData();
    const calls: string[] = [];
    let iid = 100;
    const mockFetch = (async (url: string, init?: RequestInit) => {
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      calls.push(url);
      if (url.endsWith("/repository/branches")) return new Response(JSON.stringify({ name: body.branch }), { status: 201 });
      if (url.endsWith("/repository/commits")) return new Response(JSON.stringify({ id: "abc" }), { status: 201 });
      if (url.endsWith("/merge_requests")) {
        iid++;
        return new Response(JSON.stringify({ iid, web_url: `https://gl/mr/${iid}` }), { status: 201 });
      }
      return new Response("", { status: 404 });
    }) as typeof fetch;

    const dummyHub = new Hub(dir, new MemoryStore(), { safetyConfig: OPEN_SAFETY });
    const gitlab = new GitLabMrOrchestrator(
      { url: "https://gl", projectId: "sec/iac", token: "tok", targetBranch: "main" },
      dummyHub.signer,
      mockFetch,
    );
    const hub = new Hub(dir, new MemoryStore(), { safetyConfig: OPEN_SAFETY, gitlab });
    const { fence } = hub.processAntexSignal({ client: "198.51.100.4", stage: "contain", antex_state: "confirmed" });
    assert.ok(fence);

    const mrRes = await hub.openFenceMr(fence.id);
    assert.equal(mrRes.opened, true);
    assert.ok(fence.mr_iid);
    assert.ok(fence.mr_files.length >= 1);

    const released = await hub.releaseFenceWithExpiryMr(fence.id, "approver1");
    assert.ok(released);
    assert.ok(released.expiry_mr_iid);
    assert.ok(released.expiry_mr_branch?.startsWith("gtfo/expire-"));

    const { fence: f2 } = hub.processAntexSignal({ client: "198.51.100.5", stage: "contain", antex_state: "confirmed" });
    assert.ok(f2);
    await hub.openFenceMr(f2.id);
    f2.expires_at = new Date(Date.now() - 1000).toISOString();
    const expired = await hub.expireStaleWithMr();
    assert.equal(expired.length, 1);
    assert.ok(f2.expiry_mr_iid);
  });
});
