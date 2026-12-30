# Interview

Discover first (`discovery.md`) and skip every question that discovery or the conversation answers.
At most four `AskUserQuestion` rounds, then one message with the values you still need.

1. **Signals.** Which ANTEX signals GTFO? Fence on `confirmed` (default) or already on `suspect`
   (`gtfo.trigger_on` in the signed ANTEX policy)?
2. **Enforcement.** Which firewall applies the block: pfSense (URL table alias), nftables, Cloudflare,
   HAProxy? Feed only, feed plus durable MR (`two_speed`, default), or MR only (`pure_mr`)?
3. **Safety rails.** Addresses never to fence (allowlist), management ranges, DNS/NTP/Vault and other
   infrastructure, CDN ranges and ASNs, ranges inside management that may be fenced, limits per hour.
4. **Records.** Bundled Loki, external Loki, external Elastic? GitLab project for the MRs, and does its
   runner have the `NET_ADMIN` capability (needed only for the nftables check)?

Never ask for a secret value. Ask where it is kept (Vault path, env file), and write that place down.
