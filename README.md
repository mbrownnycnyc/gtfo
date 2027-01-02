<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/gtfo-white.png">
    <img alt="GTFO" src="assets/logo/gtfo.png" width="120">
  </picture>
</p>

<h1 align="center">GTFO</h1>

<p align="center"><b>Purple &middot; out-of-band</b> &mdash; Governed Threat Fence Orchestrator: reversible containment and a signed blocklist the perimeter polls. Never inline.</p>

---

GTFO is an out-of-band containment orchestrator and telemetry-to-profile synthesizer. It is the
Purple component of the Morrigan apparatus: it pairs with `../ANTEX` to close the loop between attack
telemetry, preventative containment and continuous detection updates. It never sits in the live
request path &mdash; ANTEX owns client classification and signals GTFO when containment is warranted,
and GTFO relays sensor data back to ANTEX.

Status: **implemented against the locked v1.0 spec** (`docs/SPEC.md`). Platform tests and typecheck
wired, purple Obsidian Command console built, container and OpenTofu deployment defined. Out-of-band
by construction: GTFO acts only on ANTEX signals and never sits inline.

> Note: Safety rails live in `safety.json` in the data directory (`allowlist_cidrs`,
> `management_cidrs`, `infra_ips`, `cdn_cidrs`, `cdn_quarantine_asns`, `fenceable_cidrs`). If the file
> cannot be read, **every fence goes to review** &mdash; fail closed. The allowlist, infrastructure
> addresses and ranges wider than /24 can only ever be rejected, never fenced.

---

## Key Capabilities

1. **Out-of-band fence orchestration (`platform/`)**
   - Reversible containment driven entirely by ANTEX signals; GTFO is never in the request path.
2. **Signed blocklist feed**
   - A blocklist the perimeter polls, signed so the firewall can verify it. The public key stays open;
     set `GTFO_FEED_PASSWORD` to require HTTP Basic (user `GTFO_FEED_USER`) or a bearer token.
3. **Two-person governance**
   - The ingest token (ANTEX, sensors) reads and drafts only. Releasing a fence, deciding a review,
     pushing or exporting a profile and every admin action require a signed-in person. Refused fences
     wait in the console under Fences (`GET /api/reviews`) for an approver.
4. **Safety rails, fail-closed**
   - `safety.json` defines allowlist / management / infra / CDN ranges; an unreadable file sends every
     fence to review (see the note above).
5. **Telemetry-to-profile synthesizer**
   - Profiles pass a 0-false-positive replay against at least `GTFO_MIN_BENIGN_RECORDS` normal
     requests (`POST /api/ingest/leadup` with `antex_state: "normal"`) before they can ship.
6. **Detection rule manager (`packs/`)**
   - Keeps, tests, approves and deploys log detection rules on Loki, Elastic or OpenSearch. See [below](#detection-rule-manager).
   - Keeps ANTEX's event record in the same log store (`POST /api/ingest/antex`).
7. **Merge-request orchestrator**
   - Opens MRs for fence changes, retries failures and enables auto-merge once the pipeline exists
     (`deploy/gitlab/gtfo-fence-ci.yml`; read its header for the required settings).
8. **Purple Obsidian Command console (`web/`)**
   - React console in the purple Obsidian Command design, HTTPS by default.

`GTFO_FEATURES=mock` adds a switch to invented demo data; leave it unset in production. All settings
are documented in `deploy/.env.example`; the locked design is `docs/SPEC.md`.

---

## Detection rule manager

GTFO also manages the rules that watch your logs, as a SIEM's rule manager does. **It does not watch logs itself:** your log system runs the
rules, and you can replace that system without losing rules, history or approvals.

**A detection raises an alert and never fences.** Containment follows only ANTEX signals.

### What it does

- **Rules as versions.** Sigma rules for logs and Suricata rules (`alert` only) for the network, in packs. A changed rule is a new version;
  the approved one runs until the new one is approved, and every approved version can be restored.
- **Tests before use.** Each Sigma rule must be right on its own samples, then run against 1 to 30 days of your real logs. A person judges every
  hit, and one false positive stops the rule.
- **Two people.** Whoever imported a rule or judged its hits cannot approve it. Approvals are signed (Ed25519).
- **Upkeep.** Every minute GTFO compares the engine with what was approved and puts back what somebody changed or removed. Every hour it reports
  log sources that went silent, because a rule without logs looks healthy and sees nothing.
- **Exclusions that end.** One exact value or a small address range, with a reason, for 90 days at most.

| Engine | How rules get there |
|---|---|
| `loki` | rule files of the Loki ruler, or its API |
| `elastic_rules` | Kibana's detection engine API (Elastic Security) |
| `opensearch_security` | OpenSearch Security Analytics: a Sigma rule and a detector each. Rules it cannot run become Alerting monitors |
| `opensearch_alerting` | one monitor per rule in the OpenSearch Alerting plugin |
| `none` | you fetch the signed feed `/api/feeds/detections.json` and load it into any other system |

Suricata sensors fetch `/api/feeds/suricata.rules`, which is signed as well. The Elastic and OpenSearch adapters were checked
against live servers (Elasticsearch and Kibana 9.6.0, OpenSearch 3.10.1).

### Shipped packs

48 Sigma files and 11 network rules. All start as drafts: nothing runs until you approve it.

| Pack | For |
|---|---|
| [`baseline-first-rules`](packs/baseline-first-rules/README.md) | **Start here.** 15 rules for common attacks in web, Entra ID, AWS, Windows and Linux logs |
| [`aof-web-edge`](packs/aof-web-edge/README.md) | AI attack agents in web access logs |
| [`aof-lab-measured`](packs/aof-lab-measured/README.md) | how such agents send requests, from a published lab study |
| [`aof-host-post-exploitation`](packs/aof-host-post-exploitation/README.md) | what they leave on Windows and Linux hosts |
| [`aof-cloud-identity`](packs/aof-cloud-identity/README.md) | their traces in AWS, Entra ID and Kubernetes |
| [`aof-own-network-and-console-feed`](packs/aof-own-network-and-console-feed/README.md) | somebody running such a tool inside your own network |

Every rule is mapped to MITRE ATT&CK, D3FEND, the security pillars of AWS, Azure and Google Cloud, the Microsoft cloud security benchmark
(Entra ID and Azure), CIS Controls v8.1 and NYDFS Part 500. The console shows which items your running rules support. **Support is not
compliance:** a detection never meets an item alone.

### Use it

1. Open **Detections** in the console. As an admin, set the engine and say where each kind of log is. Start from
   `deploy/detection-engine.example.json`. An API key goes into `GTFO_DETECT_API_KEY`, never into these settings.
2. Look at **Logs the rules need**: are the logs connected, do they arrive, and which fields are missing?
3. Open a rule from `baseline-first-rules` and run **Backtest 14 days**. Mark each hit as an attack or a false positive.
4. Somebody else approves the rule. GTFO puts it on the engine and shows it as running.
5. Alerts show under Detections. Loki lists what fires now; to keep or forward its alerts, connect an Alertmanager.

To add your own pack, choose its folder in the console or send it to `POST /api/detections/import`. The layout is in `docs/SPEC.md` section 8. Check a
pack first with `python3 tools/check_sigma.py` (needs pySigma in a venv).

ARTREKHA can send rules for the tools it uses, as drafts: see [the intel cycle](docs/INTEL-CYCLE.md).

---

## Quick Start (Local Workstation)

Everything runs from the project venv (`.venv`: a Python venv with Node 26.4.0 installed by nodeenv);
no global Node or packages.

```powershell
. .venv\Scripts\Activate.ps1
npm install
npm test          # platform tests
npm run typecheck # full type check
npm run dev:web   # purple Obsidian Command console (Vite)
```

---

## Deployment Targets

Container deployment is defined by `deploy/docker-compose.yml` (the GTFO console on `8960` plus a
bundled lightweight Loki). For declarative, reproducible provisioning and teardown on a local Docker
engine, the **Terraform / OpenTofu IaC entry point is `deploy/iac/terraform/`** (the `docker/`
module) &mdash; it drives that same compose file and exposes the TLS, feed-auth, image and port knobs
as variables. See `deploy/iac/terraform/README.md`.

The console serves **HTTPS by default**: the entrypoint (`docker/ensure-tls.sh`) generates a
self-signed certificate (EC P-256) into `/data/tls/console.crt`+`console.key` on first run and serves
HTTPS natively (TLSv1.2+) on `127.0.0.1:8960` with the `Secure` cookie flag. Tune it with
`GTFO_TLS_CN` / `GTFO_TLS_SAN`, supply your own `GTFO_TLS_CERT` + `GTFO_TLS_KEY` (both or neither), or
set `GTFO_TLS_DISABLE=1` to serve plain HTTP behind a TLS-terminating reverse proxy (then set
`GTFO_COOKIE_SECURE=1`).

The perimeter side &mdash; wiring the signed feed into pfSense / nftables / Cloudflare &mdash; is
generated by the `.claude/skills/gtfo-firewall-integration` skill, and the `.claude/skills/gtfo-runbook`
skill writes a step-by-step deployment runbook for adding GTFO fencing to an ANTEX engagement.

---

## Contributing

Contributions are welcome on GitHub &mdash; open an issue or a pull request. See **[CONTRIB.md](CONTRIB.md)**.

## License

Released under the **[WTFPL](LICENSE)** (Do What The Fuck You Want To Public License, Version 2).
