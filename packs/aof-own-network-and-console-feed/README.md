# ARTEX on our network, and console addresses

**Pack id:** `aof-own-network-and-console-feed` | **Status:** draft, not deployed | **Action:** alert only, never an automatic fence

Two different questions. Is someone running ARTEX inside our network? And is a known ARTEX console talking to us? The second is a weak sign and is handled as an alert that expires.

## Needs

Proxy logs, container host process events, Suricata 7 or later on egress. A fresh address list for the last two Suricata rules.

## Sigma rules

| File | Finds | Level | ATT&CK | Samples: match / no match |
|---|---|---|---|---|
| `sigma/container_artex_worker.yml` | ARTEX Worker Container Started | high | T1204.003, T1588.002 | 2 / 2 |
| `sigma/proxy_artex_update_check.yml` | ARTEX Is Running On Your Network | high | T1588.002 | 1 / 1 |

## Other files

- `suricata/aof-own-network-and-console-feed.rules`
- `tools/console_feed.py`

## Edge cases and false positives

- A console address does not prove an attack. StopARTEX says only 27 of 317 attack addresses also hosted a console, so the list misses most attacks.
- Addresses change hands. `tools/console_feed.py` refuses a list older than seven days. Schedule a fresh download or remove the two rules.
- Never load the site's `reported-ips.txt` as a block list; the site says not to.
- Do not feed this list to GTFO fences. Its own rule is at least two sources and an approver.
- Your red team runs ARTEX on purpose. Keep an approved-host list next to the alert.

## Sources (retrieved 2027-01-01)

- https://stopartex.com/iocs and https://stopartex.com/ttps
- StopARTEX indicator page
- offensive.agency, server data by ONYPHE (CC BY 4.0)
- ThreatDefence image findings, by way of StopARTEX

Rules are original text. Indicators are cited facts.
