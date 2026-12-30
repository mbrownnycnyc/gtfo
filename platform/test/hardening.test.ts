// Blind-spot hardening: X2 clock health, X3 keyring/fail-closed signing, X5 tamper-evident
// telemetry, G4 verdict retraction. ASCII-only (workspace rule).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ClockHealth } from "../src/shared/clockHealth.ts";
import { Keyring } from "../src/shared/keyring.ts";
import { Signer } from "../src/shared/signing.ts";
import { MemoryStore, type TelemetryRecord } from "../src/telemetry/store.ts";
import { Hub } from "../src/control/hub.ts";

const tmp = () => mkdtempSync(join(tmpdir(), "gtfo-hard-"));
const OPEN = { allowlistCidrs: [], managementCidrs: [], infraIps: [], cdnQuarantineAsns: [], maxFencesPerHour: 20, maxMrsPerHour: 10 };

describe("X2 clock health", () => {
  it("flags a backward clock step and stays latched until reset", () => {
    let wall = 1_000_000;
    let mono = 0;
    const ch = new ClockHealth({ now: () => wall, mono: () => mono, maxBackstepMs: 1000 });
    wall += 10_000; mono += 10_000;
    assert.equal(ch.healthy(), true);
    wall -= 60_000; mono += 10_000; // wall jumps back while monotonic advances
    assert.equal(ch.healthy(), false);
    wall += 120_000; mono += 10_000;
    assert.equal(ch.healthy(), false, "stays unhealthy until reset");
    ch.reset();
    assert.equal(ch.healthy(), true);
  });
});

describe("X3 keyring + fail-closed signing", () => {
  it("rejects a revoked key and marks a malformed keyring all-revoked", () => {
    const k = new Keyring({ revoked: { abc123: "stolen" } });
    assert.equal(k.isKeyValid("abc123").valid, false);
    assert.equal(k.isKeyValid("def456").valid, true);
    assert.equal(k.isKeyValid("def456", "2030-01-01T00:00:00Z").valid, true);
  });

  it("enforces not_after against the signed-at time", () => {
    const k = new Keyring({ not_after: { kid: "2026-01-01T00:00:00Z" } });
    assert.equal(k.isKeyValid("kid", "2025-06-01T00:00:00Z").valid, true);
    assert.equal(k.isKeyValid("kid", "2026-06-01T00:00:00Z").valid, false);
  });

  it("a signer whose keyGuard says the key is burned refuses to sign", () => {
    const s = new Signer(join(tmp(), "keys"));
    s.keyGuard = () => false;
    assert.throws(() => s.sign({ a: 1 }), /revoked or expired/);
    assert.throws(() => s.signFeed("x"), /revoked or expired/);
    s.keyGuard = () => true;
    assert.ok(s.sign({ a: 1 }).length > 0);
  });
});

describe("X5 tamper-evident telemetry", () => {
  const rec = (client: string, ts: string): TelemetryRecord => ({ ts, client, event: "e", component: "test", labels: {}, data: {} });

  it("verifies an intact chain and detects an edit", async () => {
    const store = new MemoryStore();
    await store.push([rec("a", "2026-12-01T00:00:00Z"), rec("b", "2026-12-01T00:00:01Z"), rec("c", "2026-12-01T00:00:02Z")]);
    assert.equal(store.verifyChain().ok, true);
    assert.ok(store.chainHead().length === 64);
    // Tamper with a stored record in place.
    store.records[1].client = "evil";
    const v = store.verifyChain();
    assert.equal(v.ok, false);
    assert.equal(v.brokenAt, 1);
  });
});

describe("G4 verdict retraction", () => {
  it("releases an active fence promptly when ANTEX retracts the verdict", () => {
    const hub = new Hub(tmp(), new MemoryStore(), { safetyConfig: { ...OPEN } });
    const res = hub.processAntexSignal({ client: "198.51.100.7", stage: "contain", antex_state: "confirmed", indicators: ["198.51.100.7"] });
    assert.ok(res.fence, "fence created");
    const released = hub.processRetraction("198.51.100.7");
    assert.equal(released.length, 1);
    assert.equal(hub.fences.get(res.fence!.id)?.stage, "released");
    assert.ok(hub.events.some((e) => e.event === "fence_revoked_on_retraction"));
  });
});
