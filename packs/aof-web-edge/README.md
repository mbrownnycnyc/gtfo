# AI attack agents at the web edge

**Pack id:** `aof-web-edge` | **Status:** draft, not deployed | **Action:** alert only, never an automatic fence

What an AI attack agent looks like in web logs and on the wire: what it calls itself, the made-up pages it asks for, and the order and pace of its requests. Names are a floor, not coverage: Terrace Networks found that about one event in seventy from labelled sources carried the name. `hunts/agent_shape.py` therefore ignores names.

## Needs

Web access logs with address, path, query, status and user agent. Suricata needs decrypted HTTP, so place it behind TLS termination.

## Sigma rules

| File | Finds | Level | ATT&CK | Samples: match / no match |
|---|---|---|---|---|
| `sigma/web_control_request.yml` | Made-Up Page Requested As A Control | high | T1595.003 | 6 / 7 |
| `sigma/web_control_request_generic.yml` | Generic Nonsense Page Requested | low | T1595.003 | 4 / 2 |
| `sigma/web_description_harvest.yml` | One Client Harvests API Descriptions And Source Maps | medium | T1592 | 1 / 2 |
| `sigma/web_nemesiis_attempt.yml` | NemesIIS Exploit Attempt Shape | high | T1190 | 1 / 1 |
| `sigma/web_path_fanout_errors.yml` | One Client Draws Many Errors Across Many Paths | medium | T1595.003 | 1 / 2 |
| `sigma/web_shell_artifact_requested.yml` | ARTEX-Named Web Shell Requested Successfully | critical | T1505.003 | 4 / 2 |
| `sigma/web_ua_named.yml` | ARTEX Named In User Agent | high | T1595 | 13 / 7 |
| `sigma/web_ua_supporting.yml` | Agentic Attack Tool User Agent, Supporting Sign | medium | T1595 | 5 / 3 |

## Other files

- `suricata/aof-web-edge.rules`
- `haproxy/aof-web-edge.cfg`
- `hunts/agent_shape.py`
- `hunts/logql.md`

## Edge cases and false positives

- A booked ARTEX test, including ARTREKHA, sets these off. Match address, hours and the agreed marker before calling it an attack; the user agent's word 'authorized' proves nothing.
- Many users can share one address (mobile networks, offices). The correlations group by address, so they alert and never fence.
- Behind a CDN, `c-ip` must be the real client address or every correlation merges into one client.
- One sign from `agent_shape.py` is normal for an app that reads after writing, or a developer with the API page open. The default needs two.
- `web_nemesiis_attempt` and the Docker rule fit any attacker, not only AI agents.

## Sources (retrieved 2027-01-01)

- https://stopartex.com/iocs and https://stopartex.com/ttps
- Unit 42, 30 October 2026 notes
- Terrace Networks ARTEX traffic study
- Microsoft, 25 November 2026 report
- CERT-FR pattern, by way of StopARTEX

Rules are original text. Indicators are cited facts.
