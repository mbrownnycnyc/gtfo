// M3: the defensive chaos drills must all report their fail-SAFE outcome.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DRILL_NAMES, runAllDrills, runDrill } from "../src/control/drills.ts";

describe("M3 defensive chaos drills", () => {
  it("every drill passes: the safety rails fire under injected faults", () => {
    const { allPassed, results } = runAllDrills();
    for (const r of results) assert.ok(r.passed, `${r.name}: ${r.detail}`);
    assert.equal(allPassed, true);
    assert.equal(results.length, DRILL_NAMES.length);
  });

  it("each named drill is runnable individually", () => {
    for (const name of DRILL_NAMES) {
      const r = runDrill(name);
      assert.equal(r.name, name);
      assert.equal(typeof r.detail, "string");
    }
  });
});
