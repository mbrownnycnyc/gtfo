// M3 (untested defensive failure) -- defensive chaos drills. A containment system's failure modes are
// the ones that are never exercised: the clock guard that should latch unhealthy, the keyring that
// should fail closed, the signer that should refuse. These drills inject each fault and assert the
// fail-SAFE outcome, so an operator can run them on demand and prove the safety rails still fire.
// Every drill is in-memory, with no fs/network/time side effects, so it is safe to run against a live
// process. ASCII-only (workspace rule).
import { ClockHealth } from "../shared/clockHealth.ts";
import { Keyring } from "../shared/keyring.ts";

export type DrillResult = { name: string; passed: boolean; detail: string };

export const DRILL_NAMES = [
  "clock_backstep_latches_unhealthy",
  "clock_skew_detected",
  "revoked_key_rejected",
  "key_past_not_after_rejected",
  "malformed_keyring_fails_closed",
] as const;
export type DrillName = (typeof DRILL_NAMES)[number];

function drill(name: DrillName): DrillResult {
  switch (name) {
    case "clock_backstep_latches_unhealthy": {
      // Inject a wall clock that jumps backward, then recovers. The guard must stay unhealthy (latch).
      let wall = 1_000_000;
      let mono = 0;
      const ch = new ClockHealth({ now: () => wall, mono: () => mono, maxBackstepMs: 1000 });
      wall -= 10_000; mono += 50; // big backward step
      const first = ch.check();
      wall += 20_000; mono += 50; // time "recovers"
      const second = ch.check();
      const passed = !first.healthy && !second.healthy; // unhealthy and still latched
      return { name, passed, detail: passed ? "backstep detected and latched" : `expected latched-unhealthy, got first=${first.healthy} second=${second.healthy}` };
    }
    case "clock_skew_detected": {
      // Wall advances far more than monotonic: skew beyond the ceiling must read unhealthy.
      let wall = 1_000_000;
      let mono = 0;
      const ch = new ClockHealth({ now: () => wall, mono: () => mono, maxSkewMs: 5000 });
      wall += 60_000; mono += 100; // ~59.9s skew
      const st = ch.check();
      return { name, passed: !st.healthy, detail: st.healthy ? "skew not detected" : `skew detected: ${st.reason}` };
    }
    case "revoked_key_rejected": {
      const kr = new Keyring({ revoked: { deadbeefdeadbeef: "compromised in drill" } });
      const v = kr.isKeyValid("deadbeefdeadbeef", new Date().toISOString());
      return { name, passed: !v.valid, detail: v.valid ? "revoked key accepted" : `rejected: ${v.reason}` };
    }
    case "key_past_not_after_rejected": {
      const kr = new Keyring({ not_after: { abc123: "2020-01-01T00:00:00Z" } });
      const v = kr.isKeyValid("abc123", "2026-01-01T00:00:00Z");
      return { name, passed: !v.valid, detail: v.valid ? "expired key accepted" : `rejected: ${v.reason}` };
    }
    case "malformed_keyring_fails_closed": {
      // A keyring with the wildcard-revoke sentinel (as Keyring.load sets on a parse failure) must
      // reject every fingerprint, not just known ones.
      const kr = new Keyring({ revoked: { "*": "keyring.json unreadable" } });
      const a = kr.isKeyValid("anything", new Date().toISOString());
      const b = kr.isKeyValid("other", new Date().toISOString());
      const passed = !a.valid && !b.valid;
      return { name, passed, detail: passed ? "all keys rejected (fail-closed)" : "fail-closed sentinel did not reject all keys" };
    }
  }
}

export function runDrill(name: DrillName): DrillResult {
  return drill(name);
}

export function runAllDrills(): { allPassed: boolean; results: DrillResult[] } {
  const results = DRILL_NAMES.map((n) => drill(n));
  return { allPassed: results.every((r) => r.passed), results };
}
