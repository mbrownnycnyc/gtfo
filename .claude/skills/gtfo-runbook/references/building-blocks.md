# Building blocks

**Always**

- Exact values. `<FILL: what>` marks an unknown and stops the build.
- Gates are `### G<n> <name>` with **Pass condition:**, **Fail condition:**, **Failure tolerance:**.
- ASCII only. No alignment padding in code. Code lines of at most 92 characters.
- A blank line before every numbered step.
- State the invariant: GTFO is never inline; ANTEX decides, GTFO acts on its signals.
- Every phase that creates something says how to undo it.
- Test fences use a documentation address (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), never
  a real client.

**Facts to get right**

- The ingest token reads and drafts. Releasing a fence, deciding a review and pushing a profile need a
  signed-in approver.
- A refused fence waits in Fences > Waiting for an approver. Allowlist, infrastructure and ranges wider
  than /24 cannot be approved there: change the rails or block by hand.
- The feed is polled: the block takes effect at the firewall's next poll. pfSense polls URL tables once
  a day unless a cron job runs `/etc/rc.update_urltables` more often.
- `pure_mr` publishes nothing in the feeds.
- A shared CDN address is never blocked at L3. The L7 rule needs a JA4 (header `x-ja4` from the
  proxy) and a User-Agent or path, and the haproxy or cloudflare backend.
- 0-FP replay needs benign history: sampled normal requests sent to `POST /api/ingest/leadup` with
  `antex_state: "normal"`. Without at least `GTFO_MIN_BENIGN_RECORDS` of them no profile can pass.
- GTFO turns auto-merge on after the pipeline exists. A fence an approver let through is merged by hand.
- The CI job verifies the content digest, so nobody can edit a GTFO branch: release the fence instead.
