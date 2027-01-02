# GTFO deployment - <FILL: engagement> (<FILL: internal or external>)

<div class="meta" markdown="1">
**What this does:** adds GTFO as the out-of-band containment layer to the ANTEX at <FILL: ANTEX URL>.
**Time:** <FILL: estimate>. **You need:** <FILL: access and the two people for approvals>.
**Console:** `<FILL: GTFO URL>`.
</div>

GTFO never sits in the request path. ANTEX decides who is an attacker; GTFO fences on its signal and
removes the fence when it expires. If GTFO stops, traffic is not affected and ANTEX keeps blocking at L7.

## At a glance

| Phase | What happens | Who | Gate |
|---|---|---|---|
| 0 | Prerequisites | operator | G0 |
| 1 | Deploy and first-run wizard | admin | G1 |
| 2 | Safety rails | admin, approver | G2 |
| 3 | ANTEX signals | operator | G3 |
| 4 | Firewall polls the feed | operator | G4 |
| 5 | Durable MRs in GitLab | operator, approver | G5 |
| 6 | Benign history and profiles | operator, approver | G6 |
| 7 | Detection engine and log sources | admin, operator, approver | G7 |

## Architecture

![Topology](diagrams/d01-topology.png)

## Values you will type

| Where | Field | Value | Why |
|---|---|---|---|
| Wizard | Telemetry | <FILL: backend and URL> | history for profiles |
| Wizard | Management CIDRs | <FILL: ranges> | never fenced without an approver |
| Wizard | Infrastructure IPs | <FILL: DNS, NTP, Vault, gateways> | never fenced at all |
| Wizard | CDN ranges | <FILL: ranges or none> | L7 rule instead of an IP block |
| Detections | Engine and log sources | <FILL: engine, URL, one entry per log source> | where the rules run |
| ANTEX | `ANTEX_GTFO_URL`, `ANTEX_GTFO_TOKEN` | <FILL: URL>, token kept at <FILL: secret location> | signals and event record |
| Service | `GTFO_IAC_BACKENDS` | <FILL: backends> | rules in the MR |
| Service | `GTFO_FEED_PASSWORD` | kept at <FILL: secret location> | feed credentials |

## Phase 0 - Before you start {.newpage}

### G0 Prerequisites

1. <FILL: how to confirm the deployed revision, the network path from ANTEX and the firewall to GTFO>

**Pass condition:** <FILL: expected output>

**Fail condition:** <FILL: what a problem looks like>

**Failure tolerance:** none; do not continue.

## Phase 1 - Deploy GTFO and run the wizard {.newpage}

1. <FILL: deploy command or the deployment MR>

2. Read the setup token on the host: <FILL: command>

3. Open the console and answer the wizard with the values above. It creates an admin and an approver:
two different people.

### G1 Console

**Pass condition:** `GET /healthz` answers 200, both people can sign in, there is no MOCK switch.

**Fail condition:** a setup page returns, or the console says that the control plane does not answer.

**Failure tolerance:** none.

## Phase 2 - Safety rails {.newpage}

### G2 A protected address is refused

1. <FILL: contain signal for a management address, sent with the ingest token>

**Pass condition:** no fence is created; the request is listed under Fences > Waiting for an approver.
Reject it.

**Fail condition:** the address is in the feed. Release the fence at once.

**Failure tolerance:** none.

## Phase 3 - ANTEX signals GTFO {.newpage .gtfo}

1. Set `ANTEX_GTFO_URL` and `ANTEX_GTFO_TOKEN` for ANTEX: <FILL: where>

### G3 Watch record

**Pass condition:** a test client that ANTEX marks `suspect` appears in Signals & Lead-Up.

**Fail condition:** nothing appears within a minute.

**Failure tolerance:** ANTEX keeps protecting the origin; fix before Phase 4.

## Phase 4 - The firewall polls the feed {.newpage .gtfo}

1. <FILL: URL table alias or nftables timer, poll interval, feed credentials, block rule>

### G4 Test fence

1. <FILL: contain signal for 192.0.2.10, and the firewall command that lists the table>

2. Release the fence in the console and check the table again.

**Pass condition:** the address appears after one poll and is gone one poll after the release.

**Fail condition:** it does not appear, or it stays. Check that the firewall empties a table whose list
is empty.

**Failure tolerance:** none for the release.

## Phase 5 - Durable MRs {.newpage .gtfo}

1. Include `deploy/gitlab/gtfo-fence-ci.yml` in <FILL: IaC project>, set `GTFO_PUBLIC_KEY_PEM` and
`GTFO_SAFETY_JSON`, and turn on "Pipelines must succeed".

### G5 Fence and cleanup MR

**Pass condition:** the test fence opens an MR that merges after its pipeline, and its release opens a
cleanup MR that removes the file.

**Fail condition:** a red pipeline, or an MR that merged without one.

**Failure tolerance:** feeds work without this phase; leave GitLab unset until it passes.

## Phase 6 - Benign history and profiles {.newpage .gtfo}

1. <FILL: what sends sampled normal traffic to GTFO>

### G6 Honest replay

**Pass condition:** a synthesized candidate shows its replay over at least <FILL: minimum> normal records.

**Fail condition:** "only n benign record(s)". No profile may be pushed.

**Failure tolerance:** containment works without profiles.

## Phase 7 - Detection engine and log sources {.newpage}

1. Sign in as admin, open Detections, and set the engine and one entry per log source.

2. Under Logs the rules need, check that each connected source shows events in 24 hours and no missing field.

3. Backtest one rule, give a verdict on every hit, and let a second person approve it.

### G7 A rule runs, and its logs arrive

1. <FILL: one harmless request that matches the approved rule, from an address you own>

**Pass condition:** the rule shows RUNNING, the alert appears under Firing now within three minutes and reaches <FILL: alert recipient>,
and an ANTEX event of today is found in the log store (`component="antex"`).

**Fail condition:** NOT ON ENGINE, NO LOGS, or no alert.

**Failure tolerance:** sources marked "not connected" may stay so if the operator accepts in writing that their rules see nothing.

## Stop and roll back {.newpage}

1. Release every active fence and wait for the cleanup MRs to merge.

2. Unset `ANTEX_GTFO_URL` in ANTEX. Remove the firewall alias and rule after the table is empty.

3. <FILL: stop command>. Keep the data directory: it holds the signing key and the audit history.
