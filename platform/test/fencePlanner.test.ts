import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FencePlanner, loadSafetyConfig, type SafetyConfig } from "../src/control/fencePlanner.ts";
import { join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";

function cfg(overrides: Partial<SafetyConfig> = {}): SafetyConfig {
  return {
    allowlistCidrs: [],
    managementCidrs: [],
    infraIps: [],
    cdnQuarantineAsns: [],
    maxFencesPerHour: 20,
    maxMrsPerHour: 10,
    ...overrides,
  };
}

describe("FencePlanner", () => {
  it("allows fence when no safety rules match", () => {
    const planner = new FencePlanner(cfg());
    const result = planner.evaluate(["10.0.0.1"], 0, 0);
    assert.equal(result.safe, true);
    assert.equal(result.mode, "l3_block");
    assert.equal(result.downgraded, false);
  });

  it("rejects fence when target overlaps allowlist CIDR", () => {
    const planner = new FencePlanner(cfg({ allowlistCidrs: ["172.16.1.0/24"] }));
    const result = planner.evaluate(["172.16.1.100"], 0, 0);
    assert.equal(result.safe, false);
    assert.equal(result.mode, "rejected");
    assert.ok(result.reasons[0].includes("allowlist"));
  });

  it("rejects fence when target overlaps management CIDR", () => {
    const planner = new FencePlanner(cfg({ managementCidrs: ["10.0.0.0/8"] }));
    const result = planner.evaluate(["10.0.0.5"], 0, 0);
    assert.equal(result.safe, false);
    assert.ok(result.reasons[0].includes("management"));
  });

  it("rejects fence when target is protected infra IP", () => {
    const planner = new FencePlanner(cfg({ infraIps: ["172.16.10.1"] }));
    const result = planner.evaluate(["172.16.10.1"], 0, 0);
    assert.equal(result.safe, false);
    assert.ok(result.reasons[0].includes("infrastructure"));
  });

  it("rejects fence when fences/hour exceeded", () => {
    const planner = new FencePlanner(cfg({ maxFencesPerHour: 5 }));
    const result = planner.evaluate(["10.0.0.1"], 5, 0);
    assert.equal(result.safe, false);
    assert.ok(result.reasons[0].includes("circuit breaker"));
  });

  it("rejects fence when MRs/hour exceeded", () => {
    const planner = new FencePlanner(cfg({ maxMrsPerHour: 3 }));
    const result = planner.evaluate(["10.0.0.1"], 0, 3);
    assert.equal(result.safe, false);
    assert.ok(result.reasons[0].includes("MR rate limit"));
  });

  it("downgrades to L7 when CDN ASNs configured", () => {
    const planner = new FencePlanner(cfg({ cdnQuarantineAsns: ["AS13335"] }));
    const result = planner.evaluate(["1.2.3.4"], 0, 0);
    assert.equal(result.safe, true);
    assert.equal(result.mode, "l7_scoped");
    assert.equal(result.downgraded, true);
  });

  it("handles CIDR indicators", () => {
    const planner = new FencePlanner(cfg({ allowlistCidrs: ["10.0.0.0/8"] }));
    const result = planner.evaluate(["10.5.6.7/32"], 0, 0);
    assert.equal(result.safe, false);
    assert.ok(result.reasons[0].includes("allowlist"));
  });

  it("evaluateForFeed filters protected indicators", () => {
    const planner = new FencePlanner(cfg({
      allowlistCidrs: ["172.16.1.0/24"],
      infraIps: ["10.0.0.1"],
    }));
    const result = planner.evaluateForFeed(["1.2.3.4", "172.16.1.50", "10.0.0.1", "5.6.7.8"]);
    assert.deepEqual(result.allowed, ["1.2.3.4", "5.6.7.8"]);
    assert.deepEqual(result.blocked, ["172.16.1.50", "10.0.0.1"]);
    assert.equal(result.reasons.length, 2);
  });

  it("evaluateForFeed rejects non-IP indicators", () => {
    const planner = new FencePlanner(cfg());
    const result = planner.evaluateForFeed(["not-an-ip", "10.0.0.1"]);
    assert.deepEqual(result.allowed, ["10.0.0.1"]);
    assert.deepEqual(result.blocked, ["not-an-ip"]);
  });

  // G1: carrier-grade NAT (RFC 6598) is shared infrastructure and must never be auto-fenced.
  it("defaults soft-refuse a fence inside the CGNAT range (shared infra)", () => {
    const dir = mkdtempSync(join(tmpdir(), "gtfo-safety-"));
    const planner = new FencePlanner(loadSafetyConfig(dir)); // no safety.json -> defaults
    const res = planner.evaluate(["100.64.5.5"], 0, 0);
    assert.equal(res.safe, false);
    assert.equal(res.hard, false); // an approver may still override with explicit marking
    assert.ok(res.reasons[0].includes("management"));
  });
  it("keeps CGNAT protected even when the operator supplies their own management set", () => {
    // simulate an operator safety.json that omits CGNAT: loadSafetyConfig must union it back in
    const p = new FencePlanner(cfg({ managementCidrs: ["10.0.0.0/8", "100.64.0.0/10"] }));
    assert.equal(p.evaluate(["100.64.9.9"], 0, 0).safe, false);
  });

  // G2: cumulative blast-radius governor -- caps concurrent fences and total address space.
  it("blast radius: refuses when active fence count is at the cap (approver can override)", () => {
    const planner = new FencePlanner(cfg({ maxActiveFences: 2 }));
    const refused = planner.evaluate(["203.0.113.10"], 0, 0, false, { fences: 2, addresses: 0 });
    assert.equal(refused.safe, false);
    assert.equal(refused.hard, false);
    assert.ok(refused.reasons[0].includes("blast radius"));
    const approved = planner.evaluate(["203.0.113.10"], 0, 0, true, { fences: 2, addresses: 0 });
    assert.equal(approved.safe, true);
  });
  it("blast radius: refuses when total fenced address space would exceed the cap", () => {
    const planner = new FencePlanner(cfg({ maxFencedAddresses: 512 }));
    // a /24 is 256 addresses; 400 already fenced + 256 = 656 > 512
    const res = planner.evaluate(["203.0.113.0/24"], 0, 0, false, { fences: 1, addresses: 400 });
    assert.equal(res.safe, false);
    assert.ok(res.reasons[0].includes("addresses"));
  });
  it("blast radius: allows a fence that stays within both caps", () => {
    const planner = new FencePlanner(cfg({ maxActiveFences: 10, maxFencedAddresses: 65536 }));
    const res = planner.evaluate(["203.0.113.10"], 0, 0, false, { fences: 3, addresses: 1000 });
    assert.equal(res.safe, true);
  });
});
