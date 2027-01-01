#!/usr/bin/env python3
"""Score request history for the behaviour of an AI attack agent, whatever it calls itself.

Input: JSON lines, one request each, either GTFO records ({"client","ts","data":{...}}) or flat objects.
Fields used: client, ts (ISO 8601), method, path, status, ua.
Output: one JSON line per client with the signs found. A lead for an analyst, never a reason to fence.

usage: python3 -I agent_shape.py requests.jsonl [--min-signs 2]
"""
import argparse, json, re, statistics, sys
from datetime import datetime

CONTROL = re.compile(r"(?i)(nonexist|no[-_]?such|bogus|nullaction|_probe_missing|/zzz?[-_a-z]*\d)")
SPEC = re.compile(r"(?i)(\.js\.map|/openapi\.json|/swagger\.json|/docs|/redoc)$")
WRITES = {"PUT", "POST", "PATCH"}


def load(lines):
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            o = json.loads(line)
            d = {**o, **(o.get("data") or {})}
            ts = datetime.fromisoformat(str(d["ts"]).replace("Z", "+00:00")).timestamp()
            yield {"client": str(d["client"]), "ts": ts, "method": str(d.get("method", "GET")).upper(),
                   "path": str(d["path"]), "status": int(d.get("status") or 0), "ua": str(d.get("ua", ""))}
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            print(f"line {n} skipped: {type(e).__name__}", file=sys.stderr)


def signs(rs):
    rs = sorted(rs, key=lambda r: r["ts"])
    out = {}
    # 1. A made-up page that misses, then other requests within a minute.
    for i, r in enumerate(rs):
        if CONTROL.search(r["path"]) and r["status"] in (0, 400, 401, 403, 404):
            after = [x for x in rs[i + 1:] if x["ts"] - r["ts"] <= 60 and not CONTROL.search(x["path"])]
            if after:
                out["control_then_guess"] = f"{r['path'][:80]} then {after[0]['path'][:80]}"
                break
    # 2. API description fetched, then API calls within 30 seconds.
    for i, r in enumerate(rs):
        if SPEC.search(r["path"]) and r["status"] in (0, 200):
            api = {x["path"] for x in rs[i + 1:] if x["ts"] - r["ts"] <= 30 and "/api/" in x["path"] and not SPEC.search(x["path"])}
            if len(api) >= 3:
                out["description_then_api"] = f"{r['path'][:80]} then {len(api)} API paths"
                break
    # 3. Writes read back within two seconds.
    back = 0
    for i, r in enumerate(rs):
        if r["method"] in WRITES and 200 <= r["status"] < 300:
            for x in rs[i + 1:]:
                if x["ts"] - r["ts"] > 2:
                    break
                if x["method"] == "GET" and (x["path"] == r["path"] or x["path"].startswith(r["path"].rstrip("/") + "/")):
                    back += 1
                    break
    if back >= 3:
        out["write_read_back"] = f"{back} writes"
    # 4. Rejected write, later accepted on the same path, after three or more rejections.
    for p in {r["path"] for r in rs if r["method"] in WRITES}:
        st = [r["status"] for r in rs if r["path"] == p and r["method"] in WRITES]
        ok = next((i for i, s in enumerate(st) if 200 <= s < 300), None)
        if ok is not None and sum(s in (400, 422) for s in st[:ok]) >= 3:
            out["corrects_from_errors"] = p[:80]
            break
    # 5. Short bursts with steady 20-40 second pauses: waiting for a model to answer.
    bursts, gaps = [1], []
    for a, b in zip(rs, rs[1:]):
        g = b["ts"] - a["ts"]
        if g >= 10:
            gaps.append(g)
            bursts.append(1)
        else:
            bursts[-1] += 1
    if len(gaps) >= 5 and all(n <= 14 for n in bursts) and max(bursts) >= 2:
        m = statistics.median(gaps)
        if 20 <= m <= 40 and statistics.pstdev(gaps) / m < 0.25:
            out["think_then_act"] = f"{len(gaps)} pauses, median {m:.0f}s"
    # 6. Several kinds of client software from one address.
    fam = {re.split(r"[/ ]", r["ua"].lower())[0] for r in rs if r["ua"]}
    if len(fam) >= 3:
        out["client_mix"] = ",".join(sorted(fam))[:120]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--min-signs", type=int, default=2)
    a = ap.parse_args(argv)
    by = {}
    with open(a.file, encoding="utf-8") as fh:
        for r in load(fh):
            by.setdefault(r["client"], []).append(r)
    for c, rs in sorted(by.items()):
        s = signs(rs)
        if len(s) >= a.min_signs:
            print(json.dumps({"client": c, "requests": len(rs), "signs": s}))


if __name__ == "__main__":
    main()
