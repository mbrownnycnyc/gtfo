#!/usr/bin/env python3
"""Parse every Sigma rule with pySigma and test it against the pack's samples.

Needs pysigma. usage: python3 tools/check_sigma.py   (from the repository root)
Samples: packs/<id>/tests/sigma.jsonl, one case a line:
  {"rule":"<file stem>","expect":true,"why":"...","event":{...}}            single-event rules
  {"rule":"<file stem>","expect":true,"why":"...","events":[{"t":0,...}]}   correlations, t in seconds
A rule passes only with at least one matching and one non-matching case. This proves the logic, not
the field names of your log pipeline and not the false-positive rate on real traffic.
"""
import json, pathlib, re, sys
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.conditions import ConditionAND, ConditionOR, ConditionNOT, ConditionFieldEqualsValueExpression
from sigma.types import SigmaString, SigmaRegularExpression, SigmaNumber, SigmaCompareExpression

ROOT = pathlib.Path(__file__).resolve().parent.parent


def value_match(v, got):
    if got is None:
        return False
    if isinstance(v, SigmaRegularExpression):
        fl = re.I if any(f.name == "IGNORECASE" for f in v.flags) else 0
        return re.search(str(v.regexp), str(got), fl) is not None
    if isinstance(v, SigmaNumber):
        return str(got) == str(v.number)
    if isinstance(v, SigmaCompareExpression):
        n, x = float(v.number.number), float(got)
        return {"lt": x < n, "lte": x <= n, "gt": x > n, "gte": x >= n}[v.op.name.lower()]
    if isinstance(v, SigmaString):
        pat = "".join(re.escape(p) if isinstance(p, str) else {"WILDCARD_MULTI": ".*", "WILDCARD_SINGLE": "."}[p.name] for p in v.s)
        return re.fullmatch(pat, str(got), re.I | re.S) is not None
    raise NotImplementedError(type(v).__name__)


def ev(node, e):
    if isinstance(node, ConditionAND):
        return all(ev(a, e) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(ev(a, e) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not ev(node.args[0], e)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return value_match(node.value, e.get(node.field))
    raise NotImplementedError(type(node).__name__)


def hit(rule, e):
    return any(ev(c.parse(), e) for c in rule.detection.parsed_condition)


def correlate(c, base, events):
    span, kind = c.timespan.seconds, c.type.name.lower()
    groups = {}
    for e in sorted(events, key=lambda x: x["t"]):
        for n in base:
            if hit(base[n], e):
                groups.setdefault(tuple(e.get(g) for g in c.group_by), []).append((e["t"], n, e))
    for hs in groups.values():
        for i, (t0, _, _) in enumerate(hs):
            win = [h for h in hs[i:] if h[0] - t0 <= span]
            if kind == "temporal_ordered":
                want = [r.reference for r in c.rules]
                for h in win:
                    if want and h[1] == want[0]:
                        want.pop(0)
                if not want:
                    return True
                continue
            field = c.condition.fieldref
            field = field[0] if isinstance(field, list) else field
            n = len({h[2].get(field) for h in win}) if kind == "value_count" else len(win)
            if {"GTE": n >= c.condition.count, "GT": n > c.condition.count}[c.condition.op.name]:
                return True
    return False


def main():
    bad = total = rules = 0
    ids = set()
    for pack in sorted(p for p in (ROOT / "packs").iterdir() if p.is_dir()):
        cases = [json.loads(x) for x in (pack / "tests/sigma.jsonl").read_text().splitlines() if x.strip()]
        for f in sorted((pack / "sigma").glob("*.yml")):
            col = SigmaCollection.from_yaml(f.read_text())
            if col.errors:
                print("PARSE", f.name, col.errors); bad += 1; continue
            rules += 1
            for r in col.rules:
                if r.id in ids:
                    print("DUPLICATE ID", f.name, r.id); bad += 1
                ids.add(r.id)
            corr = [r for r in col.rules if isinstance(r, SigmaCorrelationRule)]
            base = {r.name: r for r in col.rules if not isinstance(r, SigmaCorrelationRule)}
            mine = [c for c in cases if c["rule"] == f.stem]
            if {c["expect"] for c in mine} != {True, False}:
                print("NEEDS BOTH KINDS OF CASE", f.name); bad += 1
            for c in mine:
                total += 1
                got = correlate(corr[0], base, c["events"]) if corr else hit(col.rules[0], c["event"])
                if got != c["expect"]:
                    bad += 1
                    print(f"WRONG {f.name}: expected {c['expect']}: {c['why']}")
        stray = {c["rule"] for c in cases} - {f.stem for f in (pack / "sigma").glob("*.yml")}
        if stray:
            print("CASES WITHOUT A RULE", pack.name, stray); bad += 1
    print(f"{rules} rule files, {total} cases, {bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
