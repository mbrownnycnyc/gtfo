---
name: analyze-service-architecture
description: Discover an environment read-only (containers, ARTREKHA/ANTEX/GTFO consoles, infrastructure code, targets) and report which controls apply, which are excluded, which sensors are missing and what blocks a deployment. Use first, before artrekha-runbook, antex-runbook or gtfo-runbook, or when someone asks what is deployed, what is missing, or which containment and telemetry fit their network.
---

# Analyze the service architecture

The first step of every ARTREKHA, ANTEX or GTFO deployment. It produces:

- `manifest.json`: what is there, with the source of every fact;
- a report: scope, strongest suggestion, **blockers**, controls that apply, exclusions, sensor gaps.
  GTFO shows the JSON form under **Capabilities**; the Markdown form is chapter 1 of a runbook.

The same files live in the ARTREKHA, ANTEX and GTFO repositories. Change all three together.

## Rules

- **Read-only.** Never read an environment variable, a secret file or a policy key on a host.
- **Never contact a target, an edge or a decoy.** Give them with `--target`; they are recorded only.
  Touching a deception edge marks the machine that does it as an attacker.
- Only analyze systems the owner operates.
- The manifest holds host names and addresses: keep it in the private infrastructure repository.

## Workflow

1. **Find the inputs** in the conversation and the workspace before you ask: the Docker host, the three
   console URLs, the infrastructure repositories (firewall, proxy, host, observability), the targets
   from the active ANTEX policy (`protected_apps[].listen`, `decoy_nodes[]`).

2. **Discover** (needs Python 3.10+ and an SSH key for the host; nothing is installed):

    ```sh
    scripts/analyze-service-architecture.sh discover --name <engagement> \
      --host root@<docker host> \
      --console artrekha=https://<host>:8790 --console antex=https://<host>:8950 \
      --console gtfo=http://<host>:8960 \
      --iac <firewall repo> --iac <host repo> --iac <service config repo> \
      --target <name>=<address:port> --out manifest.json
    ```

    Use `--cafile` for consoles with a private CA. `--insecure` accepts a self-signed console; it is
    acceptable only because the status pages are public and nothing is sent to them.
    PowerShell: `scripts/Analyze-ServiceArchitecture.ps1 discover ...` with the same options.

3. **Analyze**:

    ```sh
    scripts/analyze-service-architecture.sh analyze --input manifest.json --format markdown
    scripts/analyze-service-architecture.sh analyze --input manifest.json --out report.json
    ```

4. **Check the evidence.** Open the file and line of every component the report relies on. A match shows
   that the name is configured, not that the service runs. Correct the manifest where it is wrong and
   analyze again; never edit the report.

5. **Clear the blockers** in this order: unhealthy containers, missing roles, unfinished wizards,
   unsigned policy, no cell, a cell gateway that is not enforcing the signed scope. Run discover
   again after each change.

   A cell egress gateway reports `LOCKDOWN_BASELINE` (fail-closed deny-all) even when its container
   is healthy, so a signed scope can be unreachable without any unhealthy container. Discover reads
   each gateway's `gateway-status.json`; the report blocks unless the state is `ENFORCING`, and the
   `detail` field says why (e.g. a ruleset `nft` refused).

6. **Read the one-door coverage.** The report's `oneDoorCoverage` (a "One-door coverage" section in the
   markdown) names the doors ANTEX fronts and the doors it does not see (direct-to-origin, non-fronted
   services, east-west, and non-HTTP when no network sensor is present). Treat a low confirmed-attacker
   count as possibly an uncovered door, not proof of safety; close or monitor the uncovered doors.

7. **Hand over.** Continue with `artrekha-runbook`, `antex-runbook` or `gtfo-runbook`, which skip every
   question the manifest answers. An operator can post the JSON report to GTFO:
   `POST /api/architecture` with `{"report": ...}` and the ingest token.

## Limits

- Presence in code is found by name. An unusual setup needs a look by a person.
- `scope: auto` looks at the target addresses only: a private address that is published through a tunnel
  is external. Pass `--scope` then.
- Tests: `python3 -I tests/test_analyzer.py`.
