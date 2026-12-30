# Contributing to GTFO

GTFO (Governed Threat Fence Orchestrator) is the out-of-band containment layer of the apparatus. On an
ANTEX *contain* verdict it opens a reversible network fence and publishes an Ed25519-signed blocklist
that the perimeter polls, and it turns confirmed-intrusion telemetry into reusable detections. It is
**never inline**. Read `README.md` and `docs/SPEC.md` first.

> **Where to contribute:** this project's public home is **GitHub**. Open an issue or a pull request
> here, against the `main` branch. This guide is written for the GitHub workflow; everything you need
> as a contributor is in this repository.

## Ground rules

1. **Out-of-band only.** GTFO never sits in the client data path. No change may make it inline or give
   it a way to interrupt legitimate traffic directly; it influences the perimeter only through the
   signed blocklist feed the perimeter chooses to poll.
2. **Reversible and signed.** Every fence is reversible, and the blocklist feed is Ed25519-signed. Do
   not add a path that blocks without a signature, or that cannot be rolled back. A management /
   allowlist "safe set" must always be exempt so containment can never lock out the operator.
3. **Fail closed.** TLS, clock-integrity and config errors must fail closed (non-zero exit), never
   silently degrade. Time is a trusted-computing-base input: scope/fence TTLs and signature windows
   assume a trustworthy clock (`clockHealth`).
4. **No secrets in git, ever.** Not in code, fixtures, docs or commit messages. `.gitignore` covers
   `.env*`, keys, `data/secrets*`, state and logs; do not weaken it or commit with `-f`. Any fixture
   that looks like a key must be obviously fake, and every example address must be a documentation
   placeholder (`example.lan`, RFC 5737 ranges such as `192.0.2.0/24`).
5. **ASCII only** in code, logs, scripts and docs (no emoji or typographic punctuation).

## Toolchain

The platform is TypeScript that Node runs directly. Node runs from a Python venv with Node installed by
`nodeenv`; never the global Node, and Python only inside a venv:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install nodeenv
.venv\Scripts\python -m nodeenv --python-virtualenv --node=26.4.0 --prebuilt
.venv\Scripts\Activate.ps1
npm ci
```

Linux/macOS: `source .venv/bin/activate` instead of `Activate.ps1`.

## Everyday commands

| Task | Command |
|------|---------|
| Typecheck | `npm run typecheck` |
| Tests | `npm test` |
| Build | `npm run build` |

Every behaviour change needs a test (the node test runner). Keep the suite green. Tests must not depend
on the network or on fixed ports other than loopback ones they bind themselves. GTFO's tests run
standalone without a sibling ANTEX checkout and skip the cross-repo cases gracefully when it is absent.

## Deployment, IaC and the firewall integration

- Deployment is by container (a Docker Compose stack under `deploy/`) driven by Terraform/OpenTofu
  (`deploy/iac/terraform`). Do not hand-edit rendered or generated output.
- The perimeter integration is a stub you adapt to your firewall (nftables, pfSense, Cloudflare). The
  stubs under `deploy/` use placeholder values only (`gtfo.example.lan`, `192.0.2.0/24`); keep real
  addressing out of the repository and in your own private configuration.
- **Every operator script ships in two forms**: PowerShell 7 (`.ps1`) and bash (`.sh`, LF endings,
  `set -euo pipefail`, `--help`), with the same options and safety checks.
- Anything that deletes data must back it up first and refuse while the service is running.

## Pull requests

- Fork the repository (or, if you have write access, work on a topic branch), then open a pull
  request against `main`. `main` is protected; changes land through PRs.
- Keep commits small, with a message that says *why*.
- Commit only what you changed (`git add <paths>`, not `-A` over a dirty tree) and never data, logs,
  keys or `.env` files.
- Add or update tests for every behaviour change and run the full suite green before opening the PR.
- Update docs with the code: `README.md` and `docs/SPEC.md`.
- Say in the PR description what you could not test.
