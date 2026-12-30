#!/bin/sh
# GTFO container entrypoint: make HTTPS the default.
#
# Out of the box the console/API serves HTTPS with a self-signed certificate it
# generates itself into the data directory. The operator can supply their own
# certificate, or explicitly opt out and serve plain HTTP behind a reverse proxy.
#
# Resolution order (then exec: node platform/src/main.ts "$@"):
#   1. GTFO_TLS_DISABLE=1            -> do nothing; the app serves plain HTTP.
#   2. GTFO_TLS_CERT + GTFO_TLS_KEY  -> use them as-is (operator / CA provided).
#   3. otherwise                     -> ensure <GTFO_DATA_DIR>/tls/console.crt +
#      console.key exist (generate a self-signed pair with openssl if missing),
#      export GTFO_TLS_CERT/GTFO_TLS_KEY pointing at them, then exec.
#
# Knobs: GTFO_TLS_CN (default "gtfo"), GTFO_TLS_SAN (extra comma-separated SAN
# entries, e.g. "DNS:gtfo.example.lan,IP:192.0.2.10").
set -eu

log() { printf '%s ensure-tls: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >&2; }

# 1. Explicit opt-out: plain HTTP (behind a reverse proxy / on a trusted LAN).
if [ "${GTFO_TLS_DISABLE:-}" = "1" ]; then
  log "GTFO_TLS_DISABLE=1 -> serving plain HTTP"
  exec node platform/src/main.ts "$@"
fi

# 2. Operator / CA supplied both PEM paths: use them unchanged.
if [ -n "${GTFO_TLS_CERT:-}" ] && [ -n "${GTFO_TLS_KEY:-}" ]; then
  log "using operator-provided GTFO_TLS_CERT/GTFO_TLS_KEY"
  exec node platform/src/main.ts "$@"
fi

# If exactly one of the two is set, do not generate over it: let the app fail
# closed with its both-or-neither error rather than silently inventing a pair.
if [ -n "${GTFO_TLS_CERT:-}" ] || [ -n "${GTFO_TLS_KEY:-}" ]; then
  log "warning: exactly one of GTFO_TLS_CERT/GTFO_TLS_KEY is set; app will fail closed"
  exec node platform/src/main.ts "$@"
fi

# 3. Default: ensure a self-signed pair exists in the data directory.
DATA_DIR="${GTFO_DATA_DIR:-/data}"
TLS_DIR="${DATA_DIR}/tls"
CRT="${TLS_DIR}/console.crt"
KEY="${TLS_DIR}/console.key"

if [ ! -f "$CRT" ] || [ ! -f "$KEY" ]; then
  if ! command -v openssl >/dev/null 2>&1; then
    log "fatal: openssl not found and no certificate present; set GTFO_TLS_DISABLE=1 or provide GTFO_TLS_CERT/GTFO_TLS_KEY"
    exit 2
  fi
  mkdir -p "$TLS_DIR"
  cn="${GTFO_TLS_CN:-gtfo}"
  san="DNS:localhost,IP:127.0.0.1"
  if [ -n "${GTFO_TLS_SAN:-}" ]; then
    san="${san},${GTFO_TLS_SAN}"
  fi
  log "generating self-signed certificate (CN=${cn}, SAN=${san})"

  # Old umask is restored after; new files start private.
  old_umask="$(umask)"
  umask 077
  tmpkey="${KEY}.tmp.$$"
  tmpcrt="${CRT}.tmp.$$"
  # shellcheck disable=SC2064
  trap "rm -f '$tmpkey' '$tmpcrt'" EXIT INT TERM

  # EC P-256 preferred; fall back to RSA-2048 if EC is unavailable.
  if openssl ecparam -name prime256v1 -genkey -noout -out "$tmpkey" 2>/dev/null; then
    log "key: EC P-256"
  else
    log "key: EC unavailable, falling back to RSA-2048"
    openssl genrsa -out "$tmpkey" 2048 2>/dev/null
  fi

  openssl req -new -x509 \
    -key "$tmpkey" \
    -out "$tmpcrt" \
    -days 825 \
    -subj "/CN=${cn}" \
    -addext "subjectAltName=${san}" 2>/dev/null

  chmod 0600 "$tmpkey"
  chmod 0644 "$tmpcrt"
  mv "$tmpkey" "$KEY"
  mv "$tmpcrt" "$CRT"
  trap - EXIT INT TERM
  umask "$old_umask"
  log "wrote ${CRT} and ${KEY} (key mode 0600)"
else
  log "using existing ${CRT} and ${KEY}"
fi

export GTFO_TLS_CERT="$CRT"
export GTFO_TLS_KEY="$KEY"
exec node platform/src/main.ts "$@"
