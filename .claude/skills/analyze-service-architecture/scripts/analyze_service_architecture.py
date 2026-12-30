#!/usr/bin/env python3
"""Discover an environment read-only and say which ARTREKHA/ANTEX/GTFO controls apply to it.

  discover  -> manifest.json   (containers, consoles, components named in the IaC, targets)
  analyze   -> report          (JSON for GTFO's Capabilities view, or Markdown)

Standard library only. The same files live in ARTREKHA, ANTEX and GTFO; keep them identical.

Safe by construction: discover reads container names, images and states over SSH, never their
environment; it records the file and line of an IaC match, never the text; it calls only the
consoles' unauthenticated status endpoints; and it never connects to a target or a decoy,
because touching a deception edge marks the machine that does it as an attacker.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 1
COMPONENTS = {
    "pfsense": r"\bpfsense",
    "nftables": r"\bnftables\b|\bnft -f\b",
    "haproxy": r"\bhaproxy\b",
    "nginx": r"\bnginx\b",
    "cloudflare": r'provider "cloudflare"|\bcloudflare_(zone|record|ruleset|list|tunnel)|\bcloudflared\b',
    "loki": r"/loki/api/|\bgrafana/loki\b|\bloki:3100\b",
    "elastic": r"\belasticsearch\b",
    "suricata": r"\bsuricata\b|\beve\.json\b",
    "vault": r"\bvault_(kv|approle)|\bhashicorp/vault\b|\bvault-agent\b",
    "keycloak": r"\bkeycloak\b",
    "ja4_header": r"x-ja4\b|\bssl_fc_ja4\b|haproxy-ja3\.cfg",
}
# Our own service definitions name every component; they say nothing about what the environment has.
OWN_FILE = re.compile(r"(^|[-_.])(artrekha|antex|artex|gtfo)([-_.]|$)", re.I)
IAC_SUFFIXES = {".tf", ".nix", ".yml", ".yaml", ".cfg", ".conf", ".hcl", ".tmpl"}
SKIP_DIRS = {".git", "node_modules", "dist", ".terraform", ".venv", "__pycache__", ".claude", "test", "tests"}
STATUS_PATHS = {
    "artrekha": ("/api/health", "/api/setup/status"),
    "antex": ("/api/health", "/api/auth/status"),
    "gtfo": ("/healthz", "/api/auth/status"),
}
# Only these keys of a status answer are kept.
STATUS_KEYS = {"ok", "status", "wizard", "mode", "signed_policy", "targetKind", "policyStatus", "authMode",
               "engagementId", "engagement", "features", "version", "revision", "backend"}
REMOTE = "docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}'"
# An ARTREKHA cell egress gateway writes its live policy state here. A gateway can be "healthy"
# (the fail-closed deny-all baseline is a valid healthy state) while it has NOT loaded the signed
# scope: a signed engagement is then unreachable. ENFORCING is the only state that means the
# approved ruleset is live.
GATEWAY_STATUS_FILE = "/var/run/artrekha/gateway-status.json"
CELL_GATEWAY = re.compile(r"cell-gateway|egress-gateway")


def fail(message: str) -> None:
    raise SystemExit("analyze-service-architecture: " + message)


def pair(value: str) -> tuple[str, str]:
    name, sep, rest = value.partition("=")
    if not sep or not name or not rest:
        fail(f"expected name=value, got {value!r}")
    return name, rest


# ---- discover ---------------------------------------------------------------------------------
def read_containers(host: str) -> list[dict]:
    if host.startswith("-"):
        fail("the host name must not start with '-'")
    argv = shlex.split(REMOTE) if host == "local" else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, REMOTE]
    run = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if run.returncode:
        fail(f"cannot list containers on {host}: {run.stderr.strip()[:200]}")
    rows = []
    for line in run.stdout.splitlines():
        name, image, state, status = (line.split("\t") + [""] * 4)[:4]
        health = re.search(r"\((healthy|unhealthy|health: starting)\)", status)
        rows.append({"name": name, "image": image, "state": state, "health": health.group(1) if health else ""})
    return rows


def read_cell_gateways(host: str, rows: list[dict]) -> list[dict]:
    """For each running cell egress gateway, read its live policy state from GATEWAY_STATUS_FILE.
    A gateway that is up but not ENFORCING has not loaded the signed scope (e.g. a ruleset that nft
    refused), so the cell cannot reach its approved targets even though the container looks healthy."""
    out = []
    for r in rows:
        if r["state"] != "running" or not CELL_GATEWAY.search(r["name"]):
            continue
        cmd = f"docker exec {shlex.quote(r['name'])} cat {shlex.quote(GATEWAY_STATUS_FILE)}"
        argv = shlex.split(cmd) if host == "local" else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, cmd]
        try:
            run = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as err:
            out.append({"name": r["name"], "error": str(err)[:160]})
            continue
        if run.returncode:
            out.append({"name": r["name"], "error": run.stderr.strip()[:160] or "no gateway-status.json"})
            continue
        try:
            st = json.loads(run.stdout)
        except ValueError:
            out.append({"name": r["name"], "error": "gateway-status.json is not JSON"})
            continue
        out.append({"name": r["name"], "state": st.get("state"),
                    "detail": str(st.get("detail", ""))[:200], "sha256": st.get("sha256")})
    return out


def read_console(kind: str, url: str, context: ssl.SSLContext) -> dict:
    out: dict = {"url": url, "reachable": False}
    for path in STATUS_PATHS[kind]:
        try:
            with urllib.request.urlopen(url.rstrip("/") + path, timeout=8, context=context) as resp:
                body, code = resp.read(200_000), resp.status
        except urllib.error.HTTPError as err:
            body, code = err.read(200_000), err.code
        except (OSError, ValueError) as err:
            out[path] = {"error": str(getattr(err, "reason", err))[:160]}
            continue
        out["reachable"] = True
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        kept = {k: v for k, v in data.items() if k in STATUS_KEYS} if isinstance(data, dict) else {}
        out[path] = {"http": code, **kept}
    return out


def scan_iac(roots: list[Path]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    patterns = {name: re.compile(rx, re.I) for name, rx in COMPONENTS.items()}
    for root in roots:
        if not root.is_dir():
            fail(f"no such folder: {root}")
        for folder, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for file in sorted(files):
                path = Path(folder) / file
                if path.suffix not in IAC_SUFFIXES or OWN_FILE.search(file) or path.is_symlink() \
                        or path.stat().st_size > 2_000_000:
                    continue
                for number, line in enumerate(path.read_text("utf-8", "replace").splitlines(), 1):
                    # A comment is not evidence that a component is deployed.
                    if line.lstrip().startswith(("#", "//")):
                        continue
                    for name, rx in patterns.items():
                        hits = found.setdefault(name, [])
                        if len(hits) < 3 and rx.search(line):
                            hits.append(f"{root.name}/{path.relative_to(root)}:{number}")
    return {k: v for k, v in found.items() if v}


def discover(args: argparse.Namespace) -> dict:
    context = ssl.create_default_context(cafile=args.cafile)
    if args.insecure:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    consoles = {}
    for item in args.console:
        kind, url = pair(item)
        if kind not in STATUS_PATHS or not url.startswith(("http://", "https://")):
            fail("--console needs artrekha=, antex= or gtfo= and an http(s) URL")
        consoles[kind] = read_console(kind, url, context)
    targets = []
    for item in args.target:
        name, address = pair(item)
        targets.append({"name": name, "address": address})
    hosts = {host: read_containers(host) for host in args.host}
    cell_gateways = {host: g for host, rows in hosts.items() if (g := read_cell_gateways(host, rows))}
    return {
        "schema": SCHEMA, "name": args.name, "scope": args.scope,
        "discovered_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hosts": hosts, "cellGateways": cell_gateways,
        "consoles": consoles, "components": scan_iac([Path(p).resolve() for p in args.iac]), "targets": targets,
    }


# ---- analyze ----------------------------------------------------------------------------------
def is_private(address: str) -> bool:
    host = re.sub(r"^[a-z]+://", "", address).split("/")[0]
    if host.count(":") == 1:
        host = host.split(":")[0]
    host = host.strip("[]")
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return host.endswith((".lan", ".internal", ".local", ".home.arpa")) or "." not in host


def analyze(m: dict) -> dict:
    if m.get("schema") != SCHEMA:
        fail(f"manifest schema {m.get('schema')!r} is not {SCHEMA}; run discover again")
    have, consoles = m.get("components", {}), m.get("consoles", {})
    targets = m.get("targets", [])
    scope = m.get("scope") or "auto"
    if scope == "auto":
        private = [is_private(t["address"]) for t in targets]
        scope = "internal" if all(private) else "external" if not any(private) else "hybrid"
    applicable, excluded, gaps, blockers = [], [], [], []

    def use(component: str, owner: str, role: str) -> None:
        applicable.append({"component": component, "owner": owner, "role": role, "evidence": have.get(component, [])})

    def drop(component: str, reason: str) -> None:
        excluded.append({"component": component, "reason": reason})

    def gap(ident: str, severity: str, target: str, recommendation: str) -> None:
        gaps.append({"id": ident, "severity": severity, "target": target, "recommendation": recommendation})

    use("antex_l7_inspection", "ANTEX", "Primary HTTP L7 inspection, classification and deception")
    use("artex_cell", "ARTREKHA", "Contained attacker with a signed scope, for the exercise")
    telemetry = "loki" if "loki" in have else "elastic" if "elastic" in have else "bundled-loki"
    if telemetry == "bundled-loki":
        gap("gap-telemetry", "medium", "GTFO", "No Loki or Elastic found: use GTFO's bundled Loki.")
    else:
        use(telemetry, "ANTEX + GTFO", "Existing telemetry store; do not add a second one")
    fences = [n for n in ("pfsense", "nftables") if n in have]
    for name in fences:
        use(name, "GTFO", "Signed TTL feed plus Terraform MR with expiry" if name == "pfsense" else "Signed TTL set")
    if scope == "internal":
        drop("cloudflare", "Internal scope: the traffic does not pass Cloudflare.")
        drop("artrekha_dns_corroboration", "Internal names and RFC1918 addresses do not resolve publicly; "
             "set l3.private_target_cidrs in the scope.")
    elif "cloudflare" in have:
        use("cloudflare", "GTFO", "Short-TTL list plus Terraform MR")
        fences.append("cloudflare")
    if "vault" in have:
        use("vault", "all", "Secrets come from Vault files, not from the wizards")
    proxy = next((n for n in ("haproxy", "nginx") if n in have), None)
    if proxy:
        use(proxy, "ANTEX", "Existing proxy; must replace X-Forwarded-For, not append to it")
    if "ja4_header" not in have:
        gap("gap-ja4", "high" if proxy else "medium", "ANTEX + GTFO",
            "No JA3/JA4 header at the proxy (deploy/edge/haproxy-ja3.cfg): clients behind one address "
            "cannot be told apart, and GTFO can write no L7 rule for a shared address.")
    if "suricata" not in have:
        gap("gap-suricata", "medium", "GTFO ingest",
            "No network sensor: scans that never speak HTTP are seen only by the decoys "
            "(deploy/edge/suricata-feed).")
    if not fences:
        gap("gap-fence", "high", "GTFO", "No firewall found that can read GTFO's feed: a fence would block nothing.")

    for kind in STATUS_PATHS:
        info = consoles.get(kind)
        if info is None:
            gap(f"gap-{kind}", "medium", kind.upper(), "Console not given to discover; its state is unknown.")
            continue
        if not info.get("reachable"):
            blockers.append(f"{kind}: console does not answer at {info.get('url')}")
        for path in STATUS_PATHS[kind]:
            state = info.get(path, {})
            if state.get("wizard") is True or state.get("status") in ("UNCONFIGURED", "IN_PROGRESS"):
                blockers.append(f"{kind}: first-run wizard is not finished")
            if state.get("signed_policy") is False:
                blockers.append(f"{kind}: no signed policy")
            features = state.get("features") or {}
            if features.get("mock") if isinstance(features, dict) else "mock" in features:
                blockers.append(f"{kind}: MOCK data is switched on")
    ours = re.compile(r"^(artrekha|antex|artex|gtfo)")
    for host, rows in m.get("hosts", {}).items():
        names = {r["name"] for r in rows if r["state"] == "running"}
        for r in rows:
            if ours.match(r["name"]) and (r["state"] != "running" or r["health"] == "unhealthy"):
                blockers.append(f"{host}: {r['name']} is {r['health'] or r['state']}")
        if any(n.startswith("antex") for n in names):
            for role in ("control", "engine", "edge", "decoys"):
                if not any(n.startswith(f"antex-{role}") for n in names):
                    blockers.append(f"{host}: ANTEX role {role} is not running")
        if any(n.startswith("artrekha") for n in names) and not any(n.startswith("artex-") for n in names):
            blockers.append(f"{host}: ARTREKHA has no running cell")

    for host, gateways in m.get("cellGateways", {}).items():
        for g in gateways:
            if g.get("error"):
                blockers.append(f"{host}: cannot read cell gateway {g['name']} state ({g['error']})")
            elif g.get("state") != "ENFORCING":
                why = f": {g['detail']}" if g.get("detail") else ""
                blockers.append(f"{host}: cell gateway {g['name']} is not enforcing the signed scope "
                                f"(state {g.get('state')!r}{why})")

    # M4 (one-door base rate): ANTEX only classifies clients that reach the door it fronts. State the
    # covered doors and the doors it does NOT see, so coverage is not mistaken for completeness, and a
    # low confirmed-attacker count is not mistaken for safety.
    uncovered = [
        "Direct-to-origin: a client that reaches an upstream address without passing the ANTEX edge "
        "is unseen. Confirm the origin accepts traffic only from the edge/proxy.",
        "Non-fronted services: ports and services not listed as protected_apps or decoy_nodes are "
        "outside ANTEX's view.",
        "East-west: traffic between internal hosts that never crosses the edge is not classified.",
    ]
    if "suricata" not in have:
        uncovered.append("Non-HTTP: without a network sensor, scans that never speak HTTP are seen "
                         "only by the decoys.")
    one_door_coverage = {
        "coveredDoors": [t["name"] for t in targets],
        "uncoveredDoors": uncovered,
        "baseRateCaveat": "ANTEX classifies clients that reach the fronted door; it does not estimate "
                          "the share of real attackers among them. A low confirmed count can mean few "
                          "attackers OR an uncovered door, not proven safety.",
    }

    mode = "two_speed" if fences else "observe only"
    store = "bundled Loki" if telemetry == "bundled-loki" else f"existing {telemetry}"
    suggestion = (f"Fence in {mode} mode through {', '.join(fences)}, only on ANTEX signals, with records in {store}."
                  if fences else "Run ANTEX in observe and connect a firewall before GTFO is relied on.")
    if blockers:
        suggestion = f"First clear {len(blockers)} blocker(s). Then: " + suggestion
    return {
        "name": m.get("name"), "scope": scope, "generated_from": m.get("discovered_at"),
        "strongestSuggestion": suggestion, "blockers": list(dict.fromkeys(blockers)),
        "applicable": applicable, "excluded": excluded, "sensorGaps": gaps,
        "gtfoWiring": {"mode": "two_speed" if fences else "pure_mr",
                       "telemetryBackend": telemetry.removeprefix("bundled-"), "signalSource": "antex"},
        "oneDoorCoverage": one_door_coverage,
        "targets": targets,
    }


def markdown(r: dict) -> str:
    def table(head: list[str], rows: list[list[str]]) -> list[str]:
        clean = [[str(c).replace("|", "\\|") for c in row] for row in rows]
        return ["| " + " | ".join(h) + " |" for h in [head, ["---"] * len(head)] + clean] if rows else ["None."]
    out = [f"# Environment assessment - {r['name']}", "", f"Scope: **{r['scope']}**. Discovered: {r['generated_from']}.",
           "", f"**Strongest suggestion:** {r['strongestSuggestion']}", "", "## Blockers", ""]
    out += [f"- {b}" for b in r["blockers"]] or ["None."]
    out += ["", "## Controls that apply", ""] + table(
        ["Component", "Owner", "Role", "Found in"],
        [[a["component"], a["owner"], a["role"], ", ".join(a["evidence"]) or "-"] for a in r["applicable"]])
    out += ["", "## Excluded", ""] + table(["Component", "Reason"], [[e["component"], e["reason"]] for e in r["excluded"]])
    out += ["", "## Sensor gaps", ""] + table(
        ["Gap", "Severity", "Where", "Recommendation"],
        [[g["id"], g["severity"], g["target"], g["recommendation"]] for g in r["sensorGaps"]])
    cov = r.get("oneDoorCoverage") or {}
    out += ["", "## One-door coverage", "",
            "Doors ANTEX fronts (classified):"]
    out += [f"- {d}" for d in cov.get("coveredDoors", [])] or ["- None configured."]
    out += ["", "Doors ANTEX does not see:"]
    out += [f"- {d}" for d in cov.get("uncoveredDoors", [])] or ["- None."]
    if cov.get("baseRateCaveat"):
        out += ["", f"_{cov['baseRateCaveat']}_"]
    out += ["", "## Targets (from configuration, not contacted)", ""] + table(
        ["Name", "Address"], [[t["name"], t["address"]] for t in r["targets"]])
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="analyze_service_architecture.py", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    d = sub.add_parser("discover", help="read the environment, write a manifest")
    d.add_argument("--name", required=True, help="engagement or environment name")
    d.add_argument("--scope", choices=["auto", "internal", "external", "hybrid"], default="auto")
    d.add_argument("--host", action="append", default=[], help="SSH destination of a Docker host, or 'local'")
    d.add_argument("--console", action="append", default=[], help="artrekha=URL, antex=URL or gtfo=URL")
    d.add_argument("--iac", action="append", default=[], help="folder with infrastructure code")
    d.add_argument("--target", action="append", default=[], help="name=address; recorded, never contacted")
    d.add_argument("--cafile", help="CA bundle for the consoles")
    d.add_argument("--insecure", action="store_true", help="accept self-signed consoles (status pages only)")
    d.add_argument("--out", help="output file (default: standard output)")
    a = sub.add_parser("analyze", help="turn a manifest into a report")
    a.add_argument("--input", required=True)
    a.add_argument("--format", choices=["json", "markdown"], default="json")
    a.add_argument("--out", help="output file (default: standard output)")
    args = ap.parse_args(argv)
    if args.command == "discover":
        text = json.dumps(discover(args), indent=2) + "\n"
    else:
        report = analyze(json.loads(Path(args.input).read_text("utf-8")))
        text = markdown(report) if args.format == "markdown" else json.dumps(report, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, "utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
