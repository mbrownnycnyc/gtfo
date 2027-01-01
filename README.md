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
   - Collects Sigma and Suricata rules as versions, tests them on samples and on your own log history, needs a second person
     to approve, pushes them to Loki or Elastic, and puts back what somebody edits there. GTFO is not the engine, and a
     detection alerts only: it never fences. Design: `docs/SPEC.md` section 8.
   - Ships 33 rule files and 11 network rules as drafts, mapped to ATT&CK, D3FEND, the AWS, Azure and Google Cloud security
     pillars, the Microsoft cloud security benchmark (Entra ID), CIS Controls v8.1 and NYDFS Part 500. Mapped means "supports", not "compliant".
   - Keeps ANTEX's event record in the same log store (`POST /api/ingest/antex`).
7. **Merge-request orchestrator**
   - Opens MRs for fence changes, retries failures and enables auto-merge once the pipeline exists
     (`deploy/gitlab/gtfo-fence-ci.yml`; read its header for the required settings).
8. **Purple Obsidian Command console (`web/`)**
   - React console in the purple Obsidian Command design, HTTPS by default.

`GTFO_FEATURES=mock` adds a switch to invented demo data; leave it unset in production. All settings
are documented in `deploy/.env.example`; the locked design is `docs/SPEC.md`.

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
