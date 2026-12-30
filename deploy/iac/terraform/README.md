# GTFO console IaC (Terraform / OpenTofu)

Declarative provisioning and teardown of the GTFO console on a **local Docker engine**.

| Module | Target | Providers |
| --- | --- | --- |
| `docker/` | GTFO console + bundled Loki on a **local Docker engine** (Linux host, NAS) | `hashicorp/local` + the `docker` CLI via `local-exec` |

`deploy/docker-compose.yml` stays the single description of the containers (the gtfo console on
`8960` and the bundled lightweight Loki). This module owns everything around it: a generated env
file (from tfvars, holds the feed password, mode `0600`), a small compose override that carries the
Terraform knobs into the gtfo service, and the lifecycle of the compose project (`up` on change,
`down` on destroy). `terraform`/`tofu` are command-compatible here; use whichever is installed.

## What it provisions

The GTFO compose project (`-p gtfo`), exactly as `deploy/docker-compose.yml` defines it:

- **gtfo** - the console/API on `127.0.0.1:<console_port>` (container listens on `8960`). HTTPS is
  on by default: the entrypoint (`docker/ensure-tls.sh`) generates a self-signed cert into
  `<data_dir>/tls` on first run. Runs with a **read-only root filesystem**, a writable `/data`
  **named volume** (`gtfo-data`), `tmpfs /tmp`, `cap_drop: ALL` and `no-new-privileges` - all
  inherited unchanged from the compose file.
- **loki** - the bundled lightweight telemetry sink on `127.0.0.1:3100`, mounting `loki-config.yml`
  and the `gtfo-loki` named volume. `gtfo` depends on it being healthy.

The override only replaces the gtfo `image` scalar and merges extra `environment` keys (TLS, cookie,
feed auth, data dir). It deliberately does **not** redefine `ports` or `volumes` (compose
concatenates those), so the committed compose keeps its single published port and its named volumes.

## Knobs (variables)

`gtfo_image`, `console_port`, `data_dir`, `tls_disable`, `tls_cn`, `tls_san`, `cookie_secure`,
`telemetry_backend`, `telemetry_url`, `features`, and the sensitive `feed_user` / `feed_password`.
See `docker/variables.tf` for the full descriptions and defaults. Everything defaults to the same
behaviour as a plain `docker compose up`: self-signed HTTPS on `127.0.0.1:8960`, bundled Loki, open
feeds.

## Provision (create)

```sh
cd docker
cp terraform.tfvars.example terraform.tfvars   # fill in; terraform.tfvars is gitignored
tofu init -backend-config=path=$PWD/terraform.tfstate
tofu apply
```

`apply` writes the env file + override, then brings up the project and `--wait`s on both container
health checks (Loki `/ready`, the gtfo `/healthz` probe), so a container that starts and then
crashes fails the apply instead of passing. `tofu output console` prints the console URL.

Change a knob (e.g. `console_port`, `tls_san`, `feed_password`) and re-apply: the fingerprint
changes and the project is recreated in place; its named volumes are kept.

## Teardown (destroy)

```sh
tofu destroy
```

Destroy runs `docker compose -p gtfo ... down`, which removes the containers and the project's own
network. This is clean - no orphaned containers, networks or generated files are left behind.

**Named volumes are kept on purpose.** `down` (without `-v`) **retains** the `gtfo-data` volume
(console data, the self-signed TLS keypair, safety rails) and the `gtfo-loki` volume (telemetry
history), so a destroy/apply cycle does not throw the engagement's data away. To wipe the data too,
after destroy run one of:

```sh
# via compose (reads the generated env file for interpolation):
docker compose -p gtfo --env-file <generated_dir>/gtfo.env \
  -f <compose_dir>/docker-compose.yml -f <generated_dir>/gtfo.override.yml down -v

# or remove the named volumes directly:
docker volume rm gtfo_gtfo-data gtfo_gtfo-loki
```

Verify nothing is left:

```sh
docker ps -a --filter "label=com.docker.compose.project=gtfo"   # expect empty
docker network ls | grep gtfo_                                   # expect empty
docker volume ls | grep -E 'gtfo_gtfo-(data|loki)'              # present after down; empty after -v / rm
```

## Notes

- **Local engine only.** The compose build context (`..`) and the `loki-config.yml` bind mount
  resolve on the machine that runs `local-exec`, so `compose_dir` must point at the real repo tree
  and `docker_context` must point at a local Linux engine.
- **State holds secrets.** `terraform.tfstate` and the generated `gtfo.env` carry the feed password.
  Keep them out of the repo: the `.gitignore` ignores `*.tfvars`, `*.tfstate` and
  `deploy/iac/terraform/**/generated/`, and `-backend-config=path=...` keeps state in the generated
  dir. `*.tfvars.example` is the only tfvars committed, and it carries documentation values only.
- **No real values here.** The example tfvars use `example.lan` and RFC 5737 ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); real target and identity values live only in
  the local, gitignored `terraform.tfvars`.
