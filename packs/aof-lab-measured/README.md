# What the agents sent in a measured lab

**Pack id:** `aof-lab-measured` | **Status:** draft, not deployed | **Action:** alert only, never an automatic fence

Seven rules built on facts from a public lab study of 213 recorded attacks by two agent tools, 105 by ARTEX and 108 by ASTEROID. They look at how the
requests are made, so they keep working when the tool has another name. `aof-web-edge` covers names and made-up pages.

## Source

- https://github.com/soufianetahiri/ai-pentest-agent-defense (commit `df3e2b0`, retrieved 2027-01-01). No licence is stated, so only facts are used; rules and text here are new.
- https://sanjeev41924.medium.com/artex-caught-my-prompt-injection-my-deception-layer-still-won-d89e2745b934 describes one run against a real application; it supports the recalled-path rule only in kind: the agents asked for `openapi.json` first.

## Needs

Web access logs with address, method, path and user agent, from the first hop. Four rules also need fields you have to add: cs-header-names (comma-separated, lower case), cs-header-count, tls-client-ciphers.

## Sigma rules

| File | Finds | Level | ATT&CK | Samples: match / no match |
|---|---|---|---|---|
| `sigma/web_recalled_paths.yml` | One Client Checks Well-Known Paths From Memory | medium | T1595.003 | 1 / 4 |
| `sigma/web_wordlist_first_entries.yml` | Directory Scan Starts With A Bundled Word List | high | T1595.003 | 2 / 3 |
| `sigma/web_path_encoding_ladder.yml` | One Client Tries Many Spellings Of A Path | high | T1190 | 1 / 2 |
| `sigma/web_trace_or_bare_options.yml` | TRACE Or OPTIONS Without A Browser Preflight | low | T1595 | 2 / 3 |
| `sigma/web_curl_with_connection_header.yml` | Command-Line Client With A Connection Header | medium | T1036 | 1 / 3 |
| `sigma/web_minimal_raw_request.yml` | Hand-Written Request Without A User Agent | low | T1595 | 1 / 3 |
| `sigma/web_tls_client_mismatch.yml` | User Agent And TLS Client Disagree | high | T1036 | 2 / 4 |

## Logging the extra fields

- nginx: `$ssl_ciphers` is the offered list (TLS only, new sessions). Header names need njs or a proxy in front.
- HAProxy 2.8 and later: `req.hdr_names` gives the names, `req.hdr_cnt` without a name counts header values, which is close; `ssl_fc_cipherlist_str` needs
  `tune.ssl.capture-buffer-size`. Check the spelling of the cipher names against the rule first: it expects OpenSSL names.

## Not made into a rule

- Credentials that are wrong on purpose (the strongest sign in the lab): the log would have to hold credentials. ANTEX can judge them inline.
- A combined score over all signs: that is a client state, and ANTEX owns it.
- Size-only and timing-only signs: weak, and not tested against real visitors.

## Edge cases

- False positives were never measured by the source: its lab had no real visitors. Every rule here has to earn its place in your own backtest.
- The numbers come from one lab (213 attacks on test applications). A new release of either tool can change any of them.
- Header names, header count and cipher list are not in a default access log. Without them four rules stay silent; GTFO lists the fields it does not see.
- Headers are only as good as the hop that logs them: a CDN or load balancer adds and removes some.
- The agents differ by transport. The curl rule is strong on plain HTTP and weak on HTTPS; the TLS rule is the reverse.
- Your own ARTREKHA runs set these off by design. That makes them the test that the rules work.
