---
name: gtfo-firewall-integration
description: Interview the operator, then emit the firewall-side integration config/IaC stub that wires GTFO's signed blocklist feed into the perimeter. Use when someone wants to connect a pfSense/nftables/Cloudflare firewall to GTFO's feed, set up feed polling, define the management/allowlist safe set, or asks for a GTFO firewall integration config. Not for the GTFO console itself (that is the runbook).
---

# GTFO firewall integration

GTFO never sits inline: it publishes a signed, TTL-bounded blocklist that the perimeter firewall pulls
and enforces. This skill interviews the operator about *their* firewall and emits the **firewall-side**
integration stub -- the alias/table/list definition, the poll job that fetches and verifies the feed,
and the safe set that must never be fenced. It does not touch the GTFO console (use `gtfo-runbook` for
that) and it never enforces anything itself.

The signed feeds GTFO serves (see `docs/SPEC.md` section 4.2):

- `GET /api/feeds/pfsense-blocklist.txt` (+ `.txt.sig`) -- one CIDR per line, Ed25519-signed.
- `GET /api/feeds/nftables-set.nft` (+ `.nft.sig`) -- an `nft` set the firewall includes.
- `GET /api/feeds/public-key.pem` -- the always-open verification key; its fingerprint rides in the
  `X-GTFO-Key-Fingerprint` header and the detached signature in `X-GTFO-Signature`.

Core invariant: **GTFO acts only on ANTEX signals and only out of band.** The firewall owns enforcement;
GTFO owns the feed. A feed the firewall cannot verify must fail closed (keep the last good set, alarm).

## Rules

- **Read-only discovery first, no real values committed.** Collect the operator's addresses, hostnames
  and tokens at run time and write them only into local, gitignored or build-time config -- never into
  this repository. Examples in the stub use placeholders (`gtfo.example.lan`, the `192.0.2.0/24` /
  `198.51.100.0/24` / `203.0.113.0/24` documentation ranges) which the operator replaces.
- **Never ask for a secret value.** Ask *where* it is kept (Vault path, env file, pfSense secret) and
  record that location, not the secret.
- **Never widen a block past what was asked.** The management/allowlist safe set below is subtractive:
  the firewall must refuse to block it even if the feed ever lists it.

## Workflow

1. **Analyze the environment.** Run the `analyze-service-architecture` skill (same repository) as the
   read-only first step: it reports the firewall repo, the GTFO console URL, and the targets. Adopt its
   findings and skip every question it answers. Do not contact the firewall, an edge or a decoy.

2. **Interview** -- at most four `AskUserQuestion` rounds, then one message listing what is still needed.
   Skip anything discovery already answered.

   1. **Firewall type.** Which perimeter enforces the block, and how:
      - **pfSense native** -- a URL Table (IP) alias polling the `.txt` feed, applied in a floating
        drop rule. Which interface(s) (`wan` default)?
      - **pfSense REST API** -- the pfSense-pkg REST/`pfrest` provider updating the alias out of band
        (where is the API key kept?).
      - **nftables** -- a named set that `include`s the `.nft` feed, reloaded by a timer.
      - **Cloudflare** -- an IP List / WAF rule updated from the feed (which account, which zone?).
   2. **Feed polling.** How often the firewall pulls (default 5 min, honour the feed TTL), where it
      fetches from (the GTFO console URL + feed path), and how it **verifies** the Ed25519 signature
      against `public-key.pem` before applying -- plus the fail-closed behaviour when verification or
      the fetch fails (keep last good, alarm).
   3. **Safe set.** The CIDRs the firewall must never block even if listed:
      - **management CIDRs** -- the RFC1918 safe set `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` by
        default (narrow it to the real management ranges where known);
      - **allowlist** -- DNS/NTP/Vault and other infrastructure, monitors, and known-good egress.
      Both are expressed as a firewall-side exception that precedes the drop rule.
   4. **Feed auth.** Does GTFO require feed credentials (`GTFO_FEED_PASSWORD`: HTTP Basic as
      `GTFO_FEED_USER`, or the password as a bearer token)? Record where the firewall keeps that
      credential. The public key endpoint stays open.

3. **Decide scope.** Present in one short message: firewall type + provider, poll interval, the feed
   URL/path, the safe set, and where each credential lives. Wait for confirmation.

4. **Emit the integration stub** into the operator's firewall IaC repo (default: a gitignored path they
   name, never this repo). Produce exactly the artifacts the chosen firewall needs:

   - **pfSense native:** the URL Table alias definition, the drop rule on the chosen interface(s), the
     safe-set pass rule that precedes it, and a cron/script entry that pulls the `.txt` feed and
     verifies the signature before swapping the alias.
   - **pfSense REST API:** the same, expressed as REST/Terraform `pfrest` resources plus the out-of-band
     updater that verifies and PUTs the alias members.
   - **nftables:** the named set, the `include` of the fetched `.nft` file, the safe-set `return` rule
     before the drop, and the systemd timer + verify-then-reload unit.
   - **Cloudflare:** the IP List + WAF rule, and the updater that verifies the feed and syncs the list.

   Every real value is a `<FILL: what>` placeholder or a documentation-range example; the verify step is
   mandatory and fail-closed in each. Keep the stub self-contained and commented so a reviewer can read
   it end to end.

5. **Verify.** Re-read the emitted stub: the safe set precedes the drop everywhere, the signature is
   verified before any apply, the TTL/poll interval match, and no real address, hostname or secret has
   been written into a tracked file.
