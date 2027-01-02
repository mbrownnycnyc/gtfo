# GTFO -- Governed Threat Fence Orchestrator Specification

**Status:** Approved Direction (v1.0 -- Locked via Design Interview)
**Date:** 2026-12-13
**Repository:** `./AOFD/gtfo` (standalone git repo matching ANTEX stack)
**Role in Triad:** Purple -- Out-of-Band Containment Orchestrator & Telemetry-to-Profile Synthesizer
**Triad Color Coding:**
- **ARTREKHA / ARTEX (Offense Governance):** Red (`#DC2626`)
- **ANTEX (Inline Deception & L7 Inspection):** Blue (`#3B82F6`)
- **GTFO (Containment & Detection Orchestrator):** Purple (`#9333EA` / Obsidian Command purple tokens)

---

## Decision Log (Q1-Q8 Locked Direction)

| Question | Topic | Approved Decision |
|---|---|---|
| Q1 | Repo Layout & Stack | Own git repo at `./AOFD/gtfo`, matching ANTEX (Node 26 + TypeScript `platform/`, React/Vite purple Obsidian Command `web/`, shared AuthUi/RBAC/SoD/Ed25519/`MOCK \| LIVE` gating). |
| Q2 | ANTEX -> GTFO Signal Semantics | Two-stage default with policy override: `normal -> suspect` ships pre-suspect lead-up buffer (`POST /api/ingest/leadup`) and opens a watch record (`stage: "watch"`, preserving ANTEX deception dwell); `suspect -> confirmed` triggers Option B active fence (`stage: "contain"`). Signed ANTEX policy can override via `gtfo.trigger_on: "confirmed" \| "suspect"`. |
| Q3 | Option B Fast Fence Mechanics | Zero-drift signed URL-table feed + ANTEX edge block: IaC declares pfSense URL-table alias (or nftables dynamic set / Cloudflare custom list when external) once; GTFO serves an Ed25519-signed TTL feed polled by the firewall alongside instant ANTEX L7 edge block while the GitLab MR lands durable rules. |
| Q4 | GitLab Auto-Merge & Lifecycle | Dual-gate labels (`gtfo-auto-merge`, `gtfo-validated`, `fence-ttl-*`) + branch `gtfo/fence-<id>` + Ed25519 commit signature trailer; CI validates signature, safety rails, pre-MR API schema dry-run, and `tofu validate`/`plan`, then auto-merges via MWPS. Automated expiry opens cleanup MR `gtfo/expire-<id>` at TTL expiration (`24h` dynamic IP / `7d` confirmed infra). |
| Q5 | Telemetry Store & Sensor Routing | Lightweight **Loki bundled** by default when no external store exists, plus **external Loki or external Elastic** bind (`GTFO_TELEMETRY_BACKEND=loki\|elastic`); direct sensor ingest (`POST /api/ingest/signals`) logs ECS lines and relays normalized signals to ANTEX (`/api/edge/network-signals`) so ANTEX keeps classification authority. Standalone ANTEX keeps direct `suricata-feed`. |
| Q6 | Profile Synthesizer | Deterministic invariant extractor first (v1) gated strictly by 0-benign-FP shadow replay and ANTEX two-person signing; optional local LiteLLM adds narrative/Sigma enrichment only (never bypasses deterministic checks, 0-FP replay, or signing). |
| Q7 | Runbook & Skill Parity | Create `GTFO/.claude/skills/gtfo-runbook/` (interactive interview + purple Obsidian Command PDF runbook, wired to `analyze-service-architecture` in Step 2b) and add an optional interview + PDF Architecture Assessment export mode to `analyze-service-architecture`. Keep the 3 `build-*` skills as concise engineering workflows. |
| Q8 | Detections & Engine (2027-01-01) | GTFO manages two things: containment signals (sections 3-4) and the **rules** of log detection (section 8): collecting, versioning, testing, two-person approval, pushing to a detection engine, and watching that the engine runs exactly what was approved. GTFO is not the engine and does not read the logs. The engine is replaceable: bundled or external Loki, Kibana detection rules, OpenSearch Security Analytics or Alerting, or any that pulls the signed feed. ANTEX keeps its own inline detections, which decide client state; they are not copied here. A log detection alerts, never fences. |

---

## 1. Purpose, Repo Layout, and Architectural Position

**GTFO (Governed Threat Fence Orchestrator)** is an out-of-band, non-inline containment
orchestrator and detection-history synthesizer. It pairs with **ANTEX** (inline deception and
L7 HTTP inspection) and **ARTREKHA** (governed offensive testing) to close the loop between
attack telemetry, preventative containment, and continuous detection updates.

**Repository & Runtime Stack (Q1):**
GTFO lives in its own independent git repository at `./AOFD/gtfo` mirroring
ANTEX's architecture:
- `platform/`: Node 26 + TypeScript HTTP API server, policy/fence engine, telemetry connectors,
  GitLab MR orchestrator, and deterministic synthesizer.
- `web/`: React + Vite console using **Obsidian Command** tokens themed purple (`#9333EA`),
  sharing AuthUi, RBAC (`viewer`, `operator`, `approver`, `admin`), separation-of-duties (SoD),
  Ed25519 signing contracts, and `MOCK | LIVE` gating (`GTFO_FEATURES=mock`).

### Core Invariants

1. **Never inline:** GTFO never sits in the live client-to-origin request path. A failure
   or slow query in GTFO cannot interrupt legitimate application traffic.
2. **ANTEX-signaled only (`antex_signaled_only`):** GTFO does not initiate containment on
   its own. ANTEX owns the client state machine (`normal -> suspect -> confirmed -> blocked`)
   and explicitly signals GTFO when a threat warrants a watch record, soft containment, or
   hard fencing. External sensors routed through GTFO are relayed to ANTEX so ANTEX makes
   all state decisions.
3. **Architecture-aware scope:** Every deployment begins with `analyze-service-architecture`
   (`Analyze-ServiceArchitecture.ps1`) so GTFO activates only controls relevant to the target
   scope (for example, omitting Cloudflare WAF/Tunnel for internal RFC1918 labs) and binds
   to existing telemetry stores (external Loki/Elastic or bundled lightweight Loki).
4. **Zero-drift GitOps with immediate stop-gap (Option B default):** By default, GTFO stops
   fast autonomous agents immediately via ANTEX L7 edge block + an Ed25519-signed TTL
   URL-table feed declared once in IaC, and persists durable state via a dual-gate
   auto-merging GitLab MR with scheduled TTL expiry. Pure-MR mode (Option A) remains selectable
   per policy.
5. **Two-person and 0-FP safety gates:** Any synthesized detection profile pushed back to
   ANTEX enters ANTEX's two-person signing queue and must pass zero-false-positive shadow
   validation against recorded benign traffic first.

```text
  [Suricata / Zeek / HAProxy / Nginx] ----(optional direct sensor ingest)----+
                                                                              |
  [HAProxy / Nginx / Cloudflare] ---> [ANTEX Edge] (Inline L7 + Deception)    |
                 ^                         |  ^                               |
                 |   (1a) suspect: lead-up |  | (1b) normalized signal relay  |
                 |        + watch stage    |  |      (/api/edge/network-sig)  |
                 |   (1c) confirmed:       |  |                               |
                 |        contain trigger  v  | (4) Signed profile candidates |
                 |               +-----------------------+ <------------------+
                 |               |         GTFO          |
                 |               | - Bundled Loki / Ext  |
                 |               |   Loki or Elastic     |
                 |               | - Signed URL Feeds    |
                 |               | - MR Fence Engine     |
                 |               | - Profile Synthesizer |
                 |               +-----------+-----------+
                 |                           |
   (2a) Option B fast signed TTL feed        |  (2b) Option B/A durable GitLab MR
        (pfSense URL table / nftables set    |       branch: gtfo/fence-<id>
         / Cloudflare list -- 0 IaC drift)   |       labels: gtfo-auto-merge, gtfo-validated
                 +---------------------------+---> [GitLab CI (MWPS) -> pfSense / CF / nft]
                                             |
                                    (3) TTL expiry cleanup MR: gtfo/expire-<id>
```

---

## 2. Architecture Onboarding and Strongest Suggestion Alignment

Before generating an implementation runbook or wiring GTFO into an engagement, operators run
`.claude/skills/analyze-service-architecture/scripts/Analyze-ServiceArchitecture.ps1`
(wired into `antex-runbook`, `artrekha-runbook`, and `gtfo-runbook` Step 2b).

For a typical internal lab (e.g. `internal-element-lab`: pfSense + HAProxy + Loki + Vault,
no Cloudflare, no Suricata yet), the analyzer's strongest suggestion dictates:
- **Exclude:** Cloudflare WAF/Tunnel and ARTREKHA public DNS corroboration.
- **L7 Inspection:** Keep primary HTTP L7 inspection inside **ANTEX edge**.
- **Telemetry:** Bind GTFO and ANTEX ECS-aligned JSON logs to existing external **Loki**
  (avoiding redundant storage), or use bundled lightweight Loki / external Elastic where specified.
- **Containment:** Run **Option B (two-speed fence)** gated exclusively on ANTEX signals.
- **Sensor Gaps:** Surface upstream gaps directly (`deploy/edge/haproxy-ja3.cfg` for JA3/JA4,
  `deploy/edge/suricata-feed.{ps1,sh}` for non-HTTP TLS/SMB/KRB5/TCP tools).

For external targets (`external-matrix-edge`), the analyzer adds Cloudflare short-TTL list +
Terraform MR targets and preserves right-to-left `X-Forwarded-For` trust ordering.

### 2.1 Runbook and Skill Parity (Q7)

- **`GTFO/.claude/skills/gtfo-runbook/`:** Interactive operator interview + purple Obsidian
  Command PDF implementation runbook generator (paralleling `ANTEX/.claude/skills/antex-runbook/`
  in blue and `ARTREKHA/.claude/skills/artrekha-runbook/` in red). Invokes
  `analyze-service-architecture` in Step 2b to tailor scope, exclusions, telemetry binding, and
  sensor gap remediation.
- **`.claude/skills/analyze-service-architecture/`:** Add an optional interactive interview +
  PDF Architecture Assessment export mode alongside its automated PowerShell analyzer CLI.
- **Engineering Workflow Skills (Concise Code/CLI Only):** `.agents/skills/build-artex-tool-profiles/`,
  `.agents/skills/build-artrekha-tradecraft-packs/`, and `.agents/skills/build-antex-countermeasures/`
  remain focused engineering workflow skills without interactive interview or PDF runbook generation.

---

## 3. Telemetry Contract: Signal Semantics, Bundled Loki / External Elastic, and Sensor Relay

### 3.1 Two-Stage ANTEX -> GTFO Signal Semantics (Q2)

Currently ANTEX emits point-in-time `state_change` events and a 10-item evidence slice on
`confirmed`. To preserve ANTEX deception dwell while ensuring GTFO captures full attack
history immediately:

- **ANTEX Pre-Suspect Ring Buffer:** ANTEX `Classifier` maintains a bounded per-client rolling
  ring buffer (`LEADUP_MAX = 50` requests or `5 minutes`, whichever is smaller), evicting
  benign records first via `BoundedMap`.
- **Sanitized Metadata Only (RoE 4):** Each buffered entry records strictly non-secret HTTP/TLS
  features (`ts`, `method`, `path`, `queryKeys`, `headerNames` ordered for JA4H, `hdrPrint`,
  `ua`, `ja3`, `ja4`, `jarm`, `status`, `bytes`, `interRequestMs` -- never raw passwords, tokens,
  or cookies).
- **Stage 1 (`normal -> suspect`, default `stage: "watch"`):**
  ANTEX flushes the pre-suspect lead-up buffer to `POST /api/ingest/leadup` and sends
  `POST /api/signals/antex` with `stage: "watch"`. GTFO persists the lead-up trace, opens a
  watch record, and (when configured) renders an observe-only MR preview without triggering
  an active block -- allowing ANTEX decoys/tarpits to collect adversary tradecraft.
- **Stage 2 (`suspect -> confirmed`, default `stage: "contain"`):**
  ANTEX sends `POST /api/signals/antex` with `stage: "contain"` plus confirmation evidence,
  triggering Option B active fencing (or Option A if configured).
- **Policy Override Toggle:** Signed ANTEX policy exposes `gtfo.trigger_on: "confirmed" | "suspect"`
  so high-sensitivity engagements can fence immediately on `suspect` if desired.

### 3.2 Telemetry Storage: Bundled Loki + External Loki / Elastic (Q5)

1. **Bundled Lightweight Loki (Default Self-Contained Store):**
   - When no external telemetry store is configured, GTFO Compose/NixOS bundles a single
     lightweight **Loki** instance for concise ECS-JSON ingestion and LogQL history queries.
   - Heavy Elasticsearch/Kibana services are never bundled by default.
2. **External Loki or External Elastic Binding:**
   - Deployments with existing telemetry infrastructure bind directly via configuration:
     `GTFO_TELEMETRY_BACKEND=loki|elastic` and `GTFO_TELEMETRY_URL`.
   - For Loki (bundled or external): GTFO pushes ECS-aligned JSON log lines to
     `/loki/api/v1/push` using low-cardinality stream labels (`service="gtfo"`, `engagement`,
     `antex_state`, `signal_layer`, `fence_mode`) and structured fields (`client`, `ja4`,
     `tool`, `mr_iid`, `fence_id`) for LogQL queries (`/loki/api/v1/query_range`).
   - For external Elastic: GTFO reads/writes identical ECS documents matching ANTEX `toEcs()`.
3. **Storage Interface:** All query, ingest, and replay paths sit behind `TelemetryStore`
   (`LokiStore` | `ElasticStore` | `MemoryStore` for deterministic unit tests).
4. **Tamper-evidence & defender anomaly alerts (X5):** the bundled `MemoryStore` maintains a
   hash chain over appended records (`hash = sha256(prevHash + record)`), and `verifyChain()`
   detects any edit, reorder or deletion; external Loki/Elastic rely on their own WORM/ILM
   integrity. A cheap `anomalyScan()` raises control events an independent alerter watches:
   `fence_rate_spike` (fences this hour >= 80% of the hourly ceiling) and `telemetry_chain_broken`.

### 3.3 External Sensor Ingest & Relay to ANTEX (Q5)

- **GTFO Sensor Ingest (`POST /api/ingest/signals`):** External sensors (Suricata `eve.json`,
  Zeek, HAProxy/Nginx JA3/JA4 shippers, or firewall feeds) can post directly to GTFO when
  ANTEX + GTFO are deployed together.
- **ECS Logging + Mandatory ANTEX Relay:** GTFO writes normalized ECS records to `TelemetryStore`
  and forwards normalized network signals (`ja3`, `ja4`, `jarm`, `krb5`, `smb`, `dns_oob`, etc.)
  to ANTEX `POST /api/edge/network-signals`. ANTEX retains sole client-state classification
  authority, preserving `antex_signaled_only`.
- **Standalone Parity:** Standalone ANTEX deployments without GTFO continue using
  `deploy/edge/suricata-feed.{ps1,sh}` pointed directly at ANTEX.

### 3.4 ANTEX Event Record (Q8)

ANTEX sends its event record to `POST /api/ingest/antex` (machine token), and GTFO writes it to the configured store, so ANTEX
needs to know neither the store nor its credentials.

- **Cache:** ANTEX's own `events.jsonl` plus a saved read position. An outage of GTFO or the store, or a restart of ANTEX, loses
  nothing until that log has rotated twice; the gap is then reported as `antex_telemetry_gap`.
- **At least once:** each batch carries an id. A repeat is recognised while GTFO runs; after a restart of GTFO one batch can be stored twice.
- **Back-pressure:** when the store is down GTFO answers 503 and ANTEX keeps its place. Records that the store refuses for good are
  counted as failed and skipped, so they do not block the rest.
- **Separate from benign history:** stored as `component="antex"`, without a `normal` state, and left out of profile extraction
  (section 5), so nothing here can count as a clean request in a replay.
- **What it does not hold:** requests of clients ANTEX considers normal. ANTEX leaves them out for privacy. Detections over all visitors
  need the access log of the front proxy, sent to the engine directly.

Containment signals stay separate (3.1). They are repeated for at most 10 minutes, and dropped when an operator resets or
allowlists the client, so a late one cannot fence somebody who was cleared.

---

## 4. Governed Containment Orchestrator (Option B Default, Option A Selectable)

GTFO exposes `POST /api/signals/antex` (machine-authenticated) which evaluates the signaled
client against the active **Fence Policy** and executes the configured mode:

### 4.1 Containment Options

| Mode | Trigger | Immediate Action | Durable IaC Action |
|---|---|---|---|
| **Option B (Default): `two_speed`** | ANTEX signals `watch` on `suspect` (records lead-up + watch entry; or fences immediately if `gtfo.trigger_on = "suspect"`) and `contain` on `confirmed`. | 1. Confirm/enforce ANTEX L7 edge block.<br>2. Publish client/indicator to GTFO's **Ed25519-signed TTL URL-table feed** (`/api/feeds/pfsense-blocklist.txt`, `/api/feeds/nftables-set.nft`, or Cloudflare list when external). | Open GitLab MR (`gtfo/fence-<id>`) against the owning IaC repo (`pfsense-iac`, `cloudflare-iac`, or `host-nft-iac`) using dual-gate auto-merge labels and TTL tracking. |
| **Option A: `pure_mr`** | ANTEX signals `contain` on `confirmed` (or policy-selected `suspect`). | ANTEX inline deception / edge block holds the attacker in real time while GitLab CI/approver acts. | Open GitLab MR (manual approval or dual-gate CI MWPS); firewall changes apply strictly through CI `apply`. |

### 4.2 Zero-Drift Signed URL-Table Fast Fence (Q3)

- **Single-Declaration IaC:** Terraform/OpenTofu declares the pfSense URL-table alias (or
  nftables dynamic set / Cloudflare custom list when `scope != internal`) **once** via MR.
- **Signed Dynamic Feeds:** GTFO updates and serves authenticated, Ed25519-signed TTL lists
  over HTTPS (`/api/feeds/pfsense-blocklist.txt`, `/api/feeds/nftables-set.nft`, with
  `X-GTFO-Signature` header and `.sig` endpoint) polled on a short interval by the firewall.
- **Zero Drift:** Because managed Terraform/OpenTofu resources reference only the alias URL
  and not individual dynamic TTL entries, `tofu plan` reports zero drift while immediate
  fencing takes effect within seconds alongside ANTEX L7 blocking.
- **Pre-MR API Discovery:** Per repository IaC workflow rules, any new payload schema for
  `pfrest` or Cloudflare is validated directly against the live credentialed API (dry-run /
  create-then-delete) before emitting Terraform/OpenTofu code in an MR.

### 4.3 Dual-Gate GitLab Auto-Merge & Automated Expiry Contract (Q4)

When GTFO opens a durable containment MR under Option B (or Option A when auto-merge is enabled):
1. **Branch Naming:** Containment MRs use branch `gtfo/fence-<fenceId>`; automated expiry
   cleanup MRs use branch `gtfo/expire-<fenceId>`.
2. **Required Dual-Gate Labels:** Every auto-mergeable MR carries:
   - `gtfo-auto-merge` (requests automated MWPS)
   - `gtfo-validated` (stamped only after GTFO pre-MR checks pass)
   - TTL label: `fence-ttl-24h` (default dynamic IP), `fence-ttl-7d` (default confirmed
     attacker infrastructure), or `fence-ttl-custom` (`fence-expiry` on cleanup MRs).
3. **Signed Commit Trailers:** The MR commit carries machine-verifiable trailers:
   - `GTFO-Fence-Id: <fenceId>`
   - `GTFO-Expires-At: <ISO8601 UTC timestamp>`
   - `GTFO-Content-SHA256: <digest of every added or deleted file>` (covered by the signature)
   - `GTFO-Signature: ed25519:<keyId>:<base64urlSignature>`
4. **GitLab CI Verification & MWPS Gate:** GitLab CI merges via **Merge When Pipeline Succeeds (MWPS)**
   only when all checks pass:
   - Verify `GTFO-Signature` against the pinned GTFO signing public key.
   - Verify required dual-gate labels (`gtfo-auto-merge` + `gtfo-validated`).
   - Run hard safety-rails verification on the MR diff (no protected/allowlist/CDN CIDR violations).
   - Run pre-MR / dry-run API schema validation (`pfrest` / Cloudflare / `nft -c`).
   - Pass `tofu validate` + `tofu plan` (or nixos build check) with zero errors.
5. **Automated TTL Expiry Cleanup MRs:** GTFO persists `expires_at` (`24h` dynamic IP / `7d`
   confirmed infra) per durable fence and automatically opens a cleanup MR (`gtfo/expire-<id>`,
   same dual-gate labels + signed trailer) at expiry -- or immediately if an approver triggers
   `POST /api/fences/:id/release`.
6. **Per-Deployment TTL Jitter:** the base TTLs are public in this document, so GTFO offsets each
   fence's expiry by a bounded jitter (`GTFO_FENCE_TTL_JITTER_PCT`, default `+/-10%`, max `50`)
   before persisting `expires_at`. The offset is deterministic per client (renewals stay stable)
   and seeded by a per-deployment nonce held in `<data dir>/jitter.seed`, so an adversary who has
   read the spec cannot predict the exact release moment to time a return.

### 4.4 Hard Containment Safety Rails

GTFO refuses any automatic fence (and fails CI validation) if any check fails, escalating to
manual `approver` review:
- Target IP overlaps `allowlist.cidrs`, management/console VLANs, DNS/NTP/Vault/LiteLLM infra,
  or RFC1918 peer gateways unless explicitly marked fenceable.
- Target IP belongs to **shared infrastructure that is never one actor**: carrier-grade NAT
  (RFC 6598, `100.64.0.0/10`) or link-local (RFC 3927, `169.254.0.0/16`). These are always held
  in the management set -- even when the operator supplies their own `management_cidrs` the shared
  ranges are unioned back in -- so fencing them requires an explicit `fenceable_cidrs` marking and
  approver review.
- Target IP belongs to a shared CDN/cloud ASN (`cdn_quarantine_asns`): L3/L4 IP blocking is
  forbidden; GTFO downgrades to **L7 scoped rule** (JA4 + path + header/cookie fingerprint).
- Circuit breaker: exceeds max fences/hour (`GTFO_MAX_FENCES_PER_HOUR`, default `20`) or MR
  rate limit (`GTFO_MAX_MRS_PER_HOUR`, default `10`).
- **Blast-radius governor:** a single verdict must not fence the whole estate. GTFO refuses (to
  approver review) when the fence would push the concurrent active-fence count past
  `max_active_fences` (default `200`) or the cumulative fenced address space past
  `max_fenced_addresses` (default `65536`, a /16-equivalent). Both are approver-overridable and are
  measured over currently active, unexpired fences only.
- **Containment keys beyond IP (G3):** an indicator may be an IPv4 address/CIDR, a JA3 or JA4
  fingerprint, or an ASN (`AS<digits>`). Fingerprint- and ASN-only keys cannot be L3-blocked and are
  rendered as L7 scoped rules. Every fence records its **dwell** (`dwell_ms`, active duration) on
  release/expiry so containment efficacy is measured, not assumed.
- **Clock integrity (X2):** when `GTFO_REQUIRE_HEALTHY_CLOCK=1`, a shared clock-health check (wall
  vs. monotonic skew + backward-step guard) is a fail-closed input to the signer: GTFO refuses to
  sign feeds or candidates while time is untrustworthy, rather than mint a wrong TTL window.
- **Signing-key lifecycle (X3):** signed artifacts carry the key's SHA-256 fingerprint. A governed
  `keyring.json` (revocation list + per-key `not_after`) is loaded at start; a key that is revoked or
  past its valid-until is the signer's own fail-closed guard -- a burned key stops signing without a
  redeploy. A malformed keyring fails closed (all keys revoked).
- **Verdict retraction (G4):** on an ANTEX retraction GTFO releases the client's active fences at
  once (`fence_revoked_on_retraction`) instead of waiting out the TTL; a fence that outlives its
  backing `contain` verdict raises a one-shot `stale_fence` event as its own incident class.
- **Defensive chaos drills (M3):** a built-in, in-memory drill set (`control/drills.ts`, safe to run
  against a live process) injects each fail-safe's trigger -- a backward clock step and excess skew,
  a revoked and a past-`not_after` key, and the malformed-keyring sentinel -- and asserts the
  fail-SAFE outcome, so failure modes that never occur in normal operation are still exercised.

---

## 5. History-to-Detection-Profile Synthesizer (`POST /api/profiles/synthesize`)

Operators (or scheduled policies) can signal GTFO to analyze historical telemetry in Loki or
Elastic for a `client`, `ja4`, `tool`, `campaign`, or time window and emit new detection
intelligence for both **ANTEX** and **continuous prevention**:

1. **Deterministic Invariant Extractor (v1 Core -- Q6):**
   Pull lead-up + post-suspect history and deterministically extract stable features:
   - **TLS:** JA3 (GREASE absence), JA4 (`ver/ciphers/exts/alpn`), JARM prefix/suffix.
   - **L7 HTTP:** Ordered header names (JA4H), missing browser headers (`accept-language`,
     `sec-ch-ua`, `sec-fetch-mode`), UA families, cookie/nonce regexes, URI/param templates.
   - **Behavior:** Inter-request interval variance, polymorphic payload hash bursts, 404/401 ratios.
2. **Optional Local LiteLLM Annotation (Strictly Advisory -- Q6):**
   When enabled (`GTFO_SYNTH_LLM_ANNOTATE=true`), a local LiteLLM model may enrich candidate
   descriptions, operator rationales, and Sigma metadata tags using sanitized summaries. LLM
   output is never required and **cannot** alter or bypass deterministic candidate constraints,
   0-FP shadow replay, or two-person signing.
3. **Mandatory 0-Benign-FP Shadow Replay:**
   Every synthesized candidate replays against trailing N days of `state="normal"` traffic in
   `TelemetryStore`. Any candidate matching `>= 1` benign request is auto-tightened or rejected.
   A replay over fewer than `GTFO_MIN_BENIGN_RECORDS` benign requests does not pass. ANTEX supplies them:
   sampled, sanitized entries of clients that stayed normal (`POST /api/ingest/leadup`,
   `antex_state: "normal"`).
3a. **Poisoning-resistant provenance (X1):** post-confirmation telemetry is treated as adversarial
   input. Each candidate records `source_count`, the distinct confirmed actors whose history fed it;
   a candidate from fewer than `GTFO_SYNTH_MIN_SOURCES` (default `2`) is `trust: "unverified"` and
   **cannot be pushed** without an explicit approver override (`POISONING_REVIEW`), so a single
   confirmed actor cannot author a signed detection that reshapes coverage.
3b. **Authority separation on push (M1):** beyond the drafter != approver SoD rule, principals listed
   in `GTFO_RESERVED_APPROVERS` (automation/glue identities such as Morrigan, or any identity bound to
   a non-containment role) may never approve a push (`AUTHORITY_CONCENTRATION`), so the authority that
   drives the pipeline and the authority that authorizes containment stay in different hands.
4. **Emit Dual Signed Outputs:**
   - **To ANTEX (two-person approval queue):** Submit a signed detection-profile candidate
     (`ToolSignature` / `client_fingerprints` / classifier rule) so future sessions are detected
     on request #1 after two-person approval.
   - **To Continuous Prevention (IaC MR):** Render Suricata rules (`.rules`), Sigma rules
     (`.yml`), and HAProxy/Nginx/Cloudflare L7 virtual-patch rules into a validated GitLab MR.

---

## 6. Console UI, API Surface & Auth Contract

GTFO shares the **Obsidian Command** design language, RBAC roles (`viewer`, `operator`,
`approver`, `admin`), separation-of-duties (`SoD`), Ed25519 signing, and `MOCK | LIVE`
feature gating (`GTFO_FEATURES=mock`) used by ARTREKHA (red) and ANTEX (blue):

- **Theme Tokens:** Purple accent (`--accent-primary: #9333EA`, `--accent-primary-rgb: 147, 51, 234`).
- **Modules:**
  - `Overview`: Active fences, watch queue, ANTEX signal health, Loki/Elastic health, MR status.
  - `Signals & Lead-Up`: Timeline of ANTEX `suspect`/`confirmed` triggers, relayed sensor events, and pre-suspect requests.
  - `Fences`: Option B active signed TTL feeds, Option A/B GitLab MRs (`gtfo-auto-merge` / expiry status), manual release.
  - `Synthesizer`: History query -> deterministic candidate extraction -> optional LLM note -> 0-FP replay report -> push to ANTEX / export Sigma/Suricata.
  - `Detections`: Rules with versions, backtests, verdicts and approvals; what fires now; which logs arrive; support per framework.
  - `Capabilities`: Embedded view of the latest `analyze-service-architecture` report and open sensor gaps.
  - `System`: Policy/fence guardrails, GitLab/pfSense/Loki/Elastic/ANTEX credentials (Vault-friendly), Accounts, Audit.

**Deployment note (operational, not a design change):** The console/API serves HTTPS by default. The container entrypoint (`docker/ensure-tls.sh`) generates a self-signed certificate into `<data dir>/tls/console.crt`+`console.key` on first run (knobs: `GTFO_TLS_CN`, `GTFO_TLS_SAN`); supplying both `GTFO_TLS_CERT` and `GTFO_TLS_KEY` (PEM paths) uses an operator/CA cert instead (both-or-neither; setting exactly one fails closed), and `GTFO_TLS_DISABLE=1` opts out to plain HTTP behind a TLS-terminating reverse proxy (`GTFO_COOKIE_SECURE=1`) as before.

### Core API Endpoints

- `POST /api/signals/antex` (machine token): Receive ANTEX `suspect` (`stage: "watch"`) or `confirmed` (`stage: "contain"`) signal and evaluate fence policy.
- `POST /api/ingest/leadup` (machine token): Receive pre-suspect ring buffer & sanitized ECS lead-up batch.
- `POST /api/ingest/signals` (machine token): Receive Suricata/Zeek/proxy sensor signals, store in Loki/Elastic, and relay normalized signals to ANTEX `/api/edge/network-signals`.
- `GET /api/feeds/pfsense-blocklist.txt` & `/api/feeds/nftables-set.nft` (plus `.sig`): Authenticated Ed25519-signed TTL feeds for Option B zero-drift fencing.
- `POST /api/fences/:id/release` (approver): Early release of active TTL feed entry + automated expiry cleanup MR.
- `GET /api/reviews` (viewer), `POST /api/reviews/:id/approve|reject` (approver): Fences the safety rails refused (4.4).
- `POST /api/profiles/synthesize` (operator): Run deterministic L3-L7 extraction + 0-FP shadow replay (plus optional LiteLLM annotation).
- `POST /api/profiles/:id/push-antex` (approver): Submit validated candidate to ANTEX signing queue.
- `POST /api/ingest/antex` (machine token): ANTEX's event record (3.4).
- `GET /api/detections`, `/api/detections/:id`, `/coverage`, `/alerts`, `/frameworks` (viewer): Rules, log sources, firing alerts, framework support.
- `POST /api/detections/import` (operator, machine token, or ARTREKHA's token for packs named `artrekha-*`), `/:id/backtest` (operator or machine token), `/:id/verdict`, `/:id/tested-outside` (signed-in operator): Draft and test.
- `POST /api/detections/:id/approve|rollback|retire`, `POST|DELETE /api/detections/:id/exclusions` (signed-in approver): Decide.
- `PUT /api/detections/engine` (admin): Engine and log sources.
- `GET /api/feeds/detections.json`, `/api/feeds/suricata.rules` (plus `.sig`): Signed feeds of the approved rules.
- `GET /api/architecture` (viewer): Return latest `analyze-service-architecture` capability report.

---

## 7. Phased Implementation Roadmap

- **Phase 0 (Contracts, Repo, Telemetry Bridge & Runbook Parity):**
  - Initialize `GTFO/` git repo (`platform/` Node 26 + TS + `web/` purple Obsidian Command React/Vite, `.venv` tooling).
  - Implement `TelemetryStore` (`MemoryStore`, bundled/external `LokiStore`, external `ElasticStore`) and `POST /api/ingest/signals` -> ANTEX `/api/edge/network-signals` relay.
  - Add bounded pre-suspect lead-up ring buffer (`LEADUP_MAX = 50` / `5m`) and two-stage `gtfo` hook (`watch` on `suspect`, `contain` on `confirmed`, policy override) in `ANTEX/`.
  - Create `GTFO/.claude/skills/gtfo-runbook/` (interactive interview + purple Obsidian Command PDF runbook) and add interview + PDF Architecture Assessment export mode to `.claude/skills/analyze-service-architecture/`.
- **Phase 1 (Option B Fast Fence & Safety Rails):**
  - Implement `FencePlanner`, hard CIDR/CDN/circuit-breaker safety rails, Ed25519-signed TTL feed endpoints (`pfsense-blocklist.txt`, `nftables-set.nft`, `.sig`), and feed verification tests.
- **Phase 2 (GitLab MR Orchestrator, Option A/B Toggle & TTL Expiry):**
  - Implement IaC renderers (`pfsense` / `nftables` / `haproxy` / `cloudflare`), direct API dry-run schema validation, GitLab MR client (`gtfo/fence-<id>`, labels `gtfo-auto-merge` + `gtfo-validated` + `fence-ttl-*`, signed commit trailers, MWPS CI template), and scheduled `gtfo/expire-<id>` cleanup MRs.
- **Phase 3 (History-to-Profile Synthesizer):**
  - Implement deterministic L3-L7 invariant extractor, 0-FP shadow replay against `TelemetryStore` benign history, optional local LiteLLM annotation, ANTEX two-person queue submission, and Suricata/Sigma/L7 virtual-patch MR export.
- **Phase 4 (End-to-End Triad Purple Loop):**
  - Wire ARTREKHA (`antex-edge-lab`) -> ANTEX (`suspect` lead-up/watch -> `confirmed` contain) -> GTFO (Option B signed TTL feed + auto-merge/expiry MR + profile synthesis) -> ANTEX signed update, measured end-to-end with purple-team scorecard.

---

## 8. Detection Rules (Q8)

GTFO is the rule manager; the log system is the engine. Code: `platform/src/detections/`. Shipped packs: `packs/`.

### 8.1 Packs and rules

- A pack is `<id>/sigma/*.yml`, `<id>/suricata/*.rules`, `<id>/tests/sigma.jsonl` and `<id>/frameworks.json`. Shipped packs load as drafts at start.
- Sigma: field tests, conditions, and the correlations `event_count` and `value_count`. An ordered sequence of different rules loads and is
  tested against its samples, but no engine adapter runs it. Anything not understood is refused, never skipped.
- Suricata: `alert` rules only, sids 10260100-10299999. Other actions are refused: a detection never blocks. Sensors pull the signed feed.
- An id belongs to the pack that brought it first. Another pack cannot replace the rule.

### 8.2 Life of a version

`draft -> ready -> deployed -> retired`. A changed rule becomes a new version; the approved one keeps running until the new one is approved.

1. **Samples:** at least one event that must match and one that must not, all correct.
2. **Backtest** on the engine's own history (1-30 days, at least `GTFO_MIN_BENIGN_RECORDS` events, not older than 7 days). Every hit needs a
   verdict from a person. One false positive blocks the version. Where the engine cannot run the rule, a person writes down how it was tested.
3. **Approval** by a signed-in approver who neither imported the version nor gave a verdict on it, and is not in `GTFO_RESERVED_APPROVERS`.
   The record is signed (Ed25519) over id, version, content hash, approver and time.
4. **Push** to the engine, and an MR with the rule text when GitLab is configured. Any approved version can be restored.

**Exclusions** name one exact value or a range of /16 or narrower, have a reason and an end (90 days at most), are compiled into the
query, and make the backtest of a waiting version void.

### 8.3 Engines

| Engine | How the rule gets there | Notes |
|---|---|---|
| `loki` | rule file in the ruler's directory, or the ruler API | The API needs Loki with an object store. The bundled Loki uses files |
| `elastic_rules` | Kibana detection engine API, `/api/detection_engine/rules`, in the space `kibana_space` | Alerts go to Elastic Security |
| `opensearch_security` | Security Analytics rule API (the Sigma text) and one detector per rule | Single-event rules only. See below |
| `opensearch_alerting` | Alerting API: one monitor per rule, per bucket when the rule has an actor | Same query as the backtest. Runs every rule except sequences |
| `none` | signed feed `detections.json` | For any other engine: convert and load it yourself |

**OpenSearch.** Security Analytics gets a rule only if it runs it the way it was tested. These become Alerting monitors on the same cluster:
rules that count events, compare numbers, exclude something, or test for an absent field; rules with a pattern it cannot take; and log
sources with an extra filter, several indexes or an index pattern. Checked on OpenSearch 3.10.1:

- It respects upper and lower case and Sigma does not. GTFO sends text tests as patterns that accept both (`[bB][aA][dD]`).
- Its built-in log types rename fields. GTFO makes a log type `gtfo` and sends the field names of the index, so no mapping is needed there.
- A detector takes one index or alias, no pattern such as `logs-proxy-*`. Give the log source an alias to keep its rules in Security Analytics.
- Each exclusion of a rule would skip events that lack the field. This is why rules with `not` run as monitors.

The plugins rewrite what they store. So GTFO compares a monitor with what OpenSearch returned when GTFO last wrote it, and writes the approved
rule once more after a restart. An edit made while GTFO was down is overwritten then, and shows once as `changed`.

Settings are in `<data dir>/detection-engine.json` (example: `deploy/detection-engine.example.json`), the key in `GTFO_DETECT_API_KEY`. Each
log source says where its logs are, which field names the actor, and how fields are called.

Every minute GTFO compares what the engine runs with what was approved, puts back what is missing or edited, and raises
`detection_drift`. Every hour it looks for log sources without an event in 24 hours (`detection_source_silent`): a rule without logs looks
healthy and sees nothing.

### 8.4 Frameworks

`packs/frameworks.json` is the catalogue: MITRE ATT&CK and D3FEND, the security pillars of AWS, Azure and Google Cloud, the Microsoft cloud
security benchmark (Entra ID and Azure), CIS Controls v8.1 and NYDFS 23 NYCRR 500. Each pack's `frameworks.json` maps its rules to items of
the catalogue; an unknown item is refused. An item counts as running only through rules that are approved, present on the engine and fed by logs.

**This shows support, not compliance.** A detection helps to meet an item; it never meets one alone. The mapping is not part of the signed rule.

### 8.5 Rules from ARTREKHA

A tool that ARTREKHA puts to use arrives as a draft rule in the pack `artrekha-tools`, through `POST /api/detections/import` with
`GTFO_TRADECRAFT_TOKEN`. That token imports into packs named `artrekha-*` and opens nothing else. The whole cycle: `docs/INTEL-CYCLE.md`.

### 8.6 Limits

- Engines evaluate by event time. Events that arrive late, after an ANTEX or store outage, are kept but may not raise an alert.
- Loki evaluates once a minute and lists only what fires now; history of alerts needs an Alertmanager. Without one, alerts show only in the console.
- The adapters were run against live servers on 2027-01-01: OpenSearch 3.10.1, and Elasticsearch with Kibana 9.6.0. Every shipped rule that
  compiles was accepted, and test events raised alerts. No other version was tried. The automated tests use stand-ins.
- A sequence of different rules, and a pattern with an anchor inside it, run on neither Elastic nor OpenSearch.
