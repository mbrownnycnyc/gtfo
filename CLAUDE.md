# CLAUDE.md (GTFO)

GTFO (Governed Threat Fence Orchestrator) is an out-of-band containment orchestrator and
telemetry-to-profile synthesizer. Spec: `docs/SPEC.md`. Code: `platform/` (Node 26 + TS
control plane, telemetry, fence engine, MR orchestrator, synthesizer), `web/` (purple
Obsidian Command console).

- Toolchain lives in `.venv` (Python venv + Node 26.4.0 via nodeenv): `. .venv\Scripts\Activate.ps1`,
  then `npm test`, `npm run typecheck`, `npm run build`. Never use the global Node.
- `docs/SPEC.md` is the locked design (v1.0); implementation must match it.
- Sibling repos: `../ANTEX` (inline deception, L7 inspection; GTFO receives signals from ANTEX
  and relays sensor data to it) and `../ARTREKHA` (governed ARTEX fleet; the evaluation harness).
- Core invariant: GTFO never sits inline. ANTEX owns client state; GTFO acts only on ANTEX signals.
- Workspace rules: PowerShell 7 only, Python only in a venv, ASCII-only code and logs.
