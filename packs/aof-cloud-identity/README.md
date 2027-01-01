# AI agents in cloud and sign-in logs

**Pack id:** `aof-cloud-identity` | **Status:** draft, not deployed | **Action:** alert only, never an automatic fence

The same habits in AWS, Entra ID and Kubernetes: names with a step number, a made-up user tried just before an administrator, many secrets read at once, and waves of lockouts.

## Needs

CloudTrail management events, Entra sign-in logs including service principals, Kubernetes audit logs. Secret reads are in CloudTrail management events.

## Sigma rules

| File | Finds | Level | ATT&CK | Samples: match / no match |
|---|---|---|---|---|
| `sigma/aws_artex_named_resource.yml` | ARTEX-Named Resource Or Session In AWS | high | T1078.004, T1136.003 | 2 / 1 |
| `sigma/aws_artex_user_agent.yml` | ARTEX Named In CloudTrail User Agent | critical | T1078.004 | 1 / 1 |
| `sigma/aws_secret_read_burst.yml` | One AWS Identity Read Many Secrets Quickly | medium | T1555.006 | 1 / 1 |
| `sigma/entra_control_account.yml` | Sign-In With A Made-Up Control Account | high | T1589 | 4 / 3 |
| `sigma/entra_control_then_admin.yml` | Made-Up Account Then Privileged Account From One Address | high | T1110.001 | 1 / 3 |
| `sigma/entra_lockout_wave.yml` | Wave Of Locked Accounts | high | T1110.003, T1531 | 1 / 1 |
| `sigma/entra_password_guess_tool.yml` | Password Guessing Tool Named In Sign-In User Agent | high | T1110.003 | 1 / 1 |
| `sigma/k8s_artex_named_workload.yml` | ARTEX-Named Workload Or Service Account In Kubernetes | high | T1610 | 1 / 2 |

## Edge cases and false positives

- `entra_control_then_admin` needs a backend that supports ordered correlation. pySigma's Loki and Lucene backends do not.
- `aws_secret_read_burst` will fire on deployments. Baseline each role before raising its level.
- `entra_lockout_wave` groups the whole tenant. Split it by region or application in a large one.
- Field names follow common Sigma usage for each log source. Map them to your pipeline before first use.

## Sources (retrieved 2027-01-01)

- https://stopartex.com/iocs and https://stopartex.com/ttps
- AWS security blog on agentic offensive frameworks
- Datadog and Wiz research
- Unit 42, 30 October 2026 notes
- Microsoft, 25 November 2026 report

Rules are original text. Indicators are cited facts.
