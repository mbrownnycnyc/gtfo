# Interview

Discover first (`discovery.md`) and skip every question that discovery or the conversation answers.
At most six `AskUserQuestion` rounds, then one message with the values you still need.

1. **Signals.** Which ANTEX signals GTFO? Fence on `confirmed` (default) or already on `suspect`
   (`gtfo.trigger_on` in the signed ANTEX policy)?
2. **Enforcement.** Which firewall applies the block: pfSense (URL table alias), nftables, Cloudflare,
   HAProxy? Feed only, feed plus durable MR (`two_speed`, default), or MR only (`pure_mr`)?
3. **Safety rails.** Addresses never to fence (allowlist), management ranges, DNS/NTP/Vault and other
   infrastructure, CDN ranges and ASNs, ranges inside management that may be fenced, limits per hour.
4. **Records.** Bundled Loki, external Loki, external Elastic? GitLab project for the MRs, and does its
   runner have the `NET_ADMIN` capability (needed only for the nftables check)?

5. **Detection engine.** GTFO manages detection rules and pushes them to the system that reads the logs (SPEC 8). Which one:
   bundled Loki, external Loki, Elastic Security (Kibana detection rules), OpenSearch (Security Analytics or Alerting), or another that pulls the signed feed?
6. **Log sources.** ANTEX sends only what suspected clients do. For each other kind, does it reach the engine today, and under what
   name: access log of the front proxy, Entra ID or other sign-in logs, AWS, Azure or Google Cloud audit logs, process logs of servers,
   outbound proxy? Without the front proxy's log, no web rule sees ordinary visitors.
7. **Alerts.** Who receives them, through what (Alertmanager, Elastic connector, OpenSearch notification channel), and who answers out of hours?
8. **Retention and privacy.** How long are logs kept, and may visitor addresses be stored? Part 500 entities: section 500.6 sets years, not days.
9. **Frameworks.** Which apply: ATT&CK, D3FEND, AWS, Azure or Google Cloud Well-Architected, Microsoft cloud security benchmark (Entra ID),
   CIS v8.1, NYDFS Part 500? Who confirms the mapping? GTFO shows support, never compliance.

Never ask for a secret value. Ask where it is kept (Vault path, env file), and write that place down.
