#!/usr/bin/env python3
"""Turn a downloaded console address list into an alert-only Suricata dataset.

Refuses a list older than --max-age-days (default 7): these addresses change hands. Drops anything that is
not a single public address, and anything in --never (your own, partner and CDN ranges).

usage: python3 -I console_feed.py ips.txt artex-consoles.list --dated 2027-01-01 [--never 198.51.100.0/24]
"""
import argparse, datetime as dt, ipaddress, sys


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--dated", required=True, help="date the list was published, YYYY-MM-DD")
    ap.add_argument("--max-age-days", type=int, default=7)
    ap.add_argument("--never", action="append", default=[])
    ap.add_argument("--today", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    today = dt.date.fromisoformat(a.today) if a.today else dt.datetime.now(dt.timezone.utc).date()
    age = (today - dt.date.fromisoformat(a.dated)).days
    if age < 0 or age > a.max_age_days:
        print(f"refused: list is {age} days old, limit {a.max_age_days}", file=sys.stderr)
        return 2
    never = [ipaddress.ip_network(n) for n in a.never]
    keep, dropped = set(), 0
    with open(a.src, encoding="utf-8") as fh:
        for line in fh:
            v = line.split("#", 1)[0].strip()
            if not v:
                continue
            try:
                ip = ipaddress.ip_address(v)
            except ValueError:
                dropped += 1
                continue
            if not ip.is_global or any(ip.version == n.version and ip in n for n in never):
                dropped += 1
                continue
            keep.add(ip)
    if not keep:
        print("refused: no usable address", file=sys.stderr)
        return 2
    with open(a.dst, "w", encoding="ascii") as out:
        out.writelines(f"{ip}\n" for ip in sorted(keep, key=lambda i: (i.version, int(i))))
    print(f"kept {len(keep)}, dropped {dropped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
