# First rules to turn on

**Pack id:** `baseline-first-rules` | **Status:** draft, not deployed | **Action:** alert only, never an automatic fence

15 rules for common attacks that almost every network should notice, whoever the attacker is. They are not about AI agents: the `aof-*`
packs cover those, and no rule is in two packs.

## Needs

Any one of these is enough to start: web access logs, Entra sign-in and audit logs, AWS CloudTrail management events, the Windows security log, or process creation events from Windows (Sysmon 1 or event 4688 with the command line) and Linux. A rule without its logs stays a draft.

## Turn them on in this order

Connect one log source, deploy its rules, and only then connect the next one.

1. **Rules that should almost never fire**, so each alert is worth reading: `aws_logging_off`, `aws_root_used`, `win_security_log_cleared`,
   `win_backups_deleted`, `lin_logging_off`, `entra_mfa_removed`.
2. **Changes of rights**, to compare with your change records: `entra_admin_role_added`, `aws_admin_policy_attached`, `win_admin_group_member`.
3. **Guessing of passwords**: `entra_password_spray`, `win_many_accounts_one_address`, `web_login_guessing`. Backtest 14 days or more and exclude shared addresses.
4. **Web**: `web_secret_file_served` first, then `web_attack_strings` and `web_server_error_burst`. On an address that is open to the internet,
   `web_attack_strings` will find real scanners in the backtest. Judge them as attacks.

Each rule still goes through a backtest and a second person, like every rule in GTFO.

## Sigma rules

| File | Finds | Level | ATT&CK | Samples: match / no match |
|---|---|---|---|---|
| `sigma/web_attack_strings.yml` | One Client Sends Several Attack Strings In URLs | medium | T1190 | 1 / 3 |
| `sigma/web_secret_file_served.yml` | Secret Or Backup File Served | high | T1552.001 | 2 / 2 |
| `sigma/web_login_guessing.yml` | Many Refused Logins From One Address | medium | T1110 | 1 / 3 |
| `sigma/web_server_error_burst.yml` | One Client Causes Many Server Errors | low | T1190 | 1 / 2 |
| `sigma/entra_password_spray.yml` | One Address Fails Against Many Entra Accounts | high | T1110.003 | 1 / 3 |
| `sigma/entra_admin_role_added.yml` | Directory Role Given To An Account | medium | T1098.003 | 2 / 2 |
| `sigma/entra_mfa_removed.yml` | Multi-Factor Authentication Removed By An Administrator | high | T1556.006 | 2 / 1 |
| `sigma/aws_root_used.yml` | AWS Root User Was Used | high | T1078.004 | 1 / 2 |
| `sigma/aws_logging_off.yml` | AWS Logging Or Threat Detection Switched Off | critical | T1685.002 | 2 / 1 |
| `sigma/aws_admin_policy_attached.yml` | AWS Administrator Policy Attached | high | T1098.003 | 1 / 2 |
| `sigma/win_security_log_cleared.yml` | Windows Security Log Cleared | high | T1685.005 | 1 / 1 |
| `sigma/win_many_accounts_one_address.yml` | One Address Fails Against Many Windows Accounts | high | T1110.003 | 1 / 3 |
| `sigma/win_admin_group_member.yml` | Member Added To A Windows Administrator Group | high | T1098 | 2 / 2 |
| `sigma/win_backups_deleted.yml` | Windows Backups Or Shadow Copies Deleted | critical | T1490 | 3 / 1 |
| `sigma/lin_logging_off.yml` | Linux Logging Switched Off Or Erased | high | T1685.004, T1685.006 | 3 / 2 |

## Edge cases

- No rule here was measured on real traffic. The thresholds are starting points: your own backtest decides.
- An address shared by many people (office, VPN, mobile network) can reach the counting rules. Exclude the address for a limited time rather than raising the threshold for everybody.
- Access logs hold no request bodies, so attack strings sent in a body are not seen.
- The Entra and AWS rules expect the field names of the vendor's own log format. Map them if your pipeline renames fields.
- The Windows process rules need the command line in the event, which Windows does not log by default.
- Somebody with administrator rights can stop the log shipper itself. GTFO reports a source that went silent for 24 hours.
