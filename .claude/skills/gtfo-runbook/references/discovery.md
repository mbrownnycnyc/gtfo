# Discovery (read-only)

| What | How | Use |
|---|---|---|
| GTFO health | `GET <gtfo>/healthz` | Phase 1 expected result |
| Setup state | `GET <gtfo>/api/auth/status` (`wizard`, `features.mock`) | `mock` must be false in production |
| Deployed revision | the deployment repository's pin or image tag against `git log` | every feature the runbook uses exists there |
| ANTEX hook | `ANTEX_GTFO_URL` in the ANTEX service definition | Phase 3 |
| Firewall | its IaC repository: provider, alias style, interface names | `GTFO_PFSENSE_PROVIDER`, `GTFO_PFSENSE_INTERFACES` |
| Ranges | IaC repositories, IPAM: management, DNS, NTP, Vault, hypervisors | safety rails |
| GitLab | project id, default branch, "Pipelines must succeed", runner tags | Phase 5 |

Do not read secret values, not even into a variable: a check that needs one becomes a gate the
operator runs. If the deployed revision lacks something the runbook needs, stop and offer to ship it
first (branch and MR, the owner merges).
