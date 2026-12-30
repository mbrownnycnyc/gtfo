---
name: gtfo-runbook
description: Interview the operator, then write and build a step-by-step PDF runbook for deploying GTFO (Governed Threat Fence Orchestrator) as the out-of-band containment layer for an ANTEX engagement. Use when someone wants to add GTFO fencing to an existing or new ANTEX deployment, plan GTFO containment for their network, or asks for a GTFO runbook/PDF.
---

# GTFO deployment runbook

Produces one runbook per engagement:

- `RUNBOOK_GTFO.md`/`.pdf`: Deploys GTFO as the purple (out-of-band) containment orchestrator
  alongside an existing or planned ANTEX deployment. Covers signal wiring (ANTEX -> GTFO),
  telemetry store binding, signed TTL feed setup (pfSense/nftables/Cloudflare), GitLab MR
  orchestrator, and circuit breaker tuning.

The runbook follows the GTFO spec (`docs/SPEC.md`) and must respect the core invariant:
**GTFO never sits inline. ANTEX owns client state; GTFO acts only on ANTEX signals.**

## Requirements (any OS)

- Python 3.10+ in a venv: `python -m pip install -r requirements.txt`.
- A Chromium-family browser (Edge, Chrome or Chromium; found automatically, or `--browser`).
- For diagrams: Java 11+ and `plantuml.jar` (`PLANTUML_JAR` or `-PlantUml`). Without them the PDF shows
  a placeholder instead of the diagram.
- `scripts/Build-Runbook.ps1` needs PowerShell 7; `scripts/build-runbook.sh` is its bash twin.

## Workflow

Track steps in `TASKS.md`.

1. **Analyze the environment.** Run the `analyze-service-architecture` skill (same repository). Its
   report is chapter 1 of the runbook; its blockers come before every other phase. Adopt its exclusions,
   telemetry binding and sensor gaps. Then complete it with `references/discovery.md`, read-only.

2. **Interview** (`references/interview.md`), only what the analysis did not answer.

3. **Decide scope.** Confirm:
   - Option B (zero-drift signed feed) vs Option A (MR-only) vs both.
   - Two-stage default (watch on suspect, contain on confirmed) or policy override.
   - Present the plan in one short message; wait for confirmation.

4. **Write** `<out>/RUNBOOK_GTFO.md` from `references/template-runbook.md`, with every "Always" rule of
   `references/building-blocks.md`. Default `<out>`: `docs/runbooks/<engagement>/` in the
   infrastructure repo. Copy `assets/diagrams/` to `<out>/diagrams/` and replace every `{{NAME}}`.
   `<FILL: what>` marks anything unknown; the build refuses to print while one remains.

5. **Build.** `scripts/Build-Runbook.ps1 -Doc <md> -PlantUml <jar> -Python <venv python>` or
   `scripts/build-runbook.sh <md>`. Default theme GTFO purple; a heading that names only ANTEX is blue;
   `{.gtfo}` / `{.antex}` / `{.artrekha}` force it. `--draft` allows placeholders.

6. **Verify.** Open `<out>/.qa/<name>/sheet.png` and each page that looks wrong. Confirm all placeholders are filled, and the runbook matches
   the operator's answers.
