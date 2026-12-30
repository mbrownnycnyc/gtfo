import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "analyze_service_architecture.py"
spec = importlib.util.spec_from_file_location("analyzer", SCRIPT)
az = importlib.util.module_from_spec(spec)
spec.loader.exec_module(az)


def manifest(**over):
    base = {"schema": 1, "name": "lab", "scope": "auto", "discovered_at": "t", "hosts": {}, "consoles": {},
            "components": {}, "targets": [{"name": "app", "address": "10.0.62.20:8080"}]}
    return {**base, **over}


class Analyzer(unittest.TestCase):
    def test_internal_lab_follows_the_spec(self):
        r = az.analyze(manifest(components={"pfsense": ["x:1"], "haproxy": ["x:2"], "loki": ["x:3"], "cloudflare": ["x:4"]}))
        self.assertEqual(r["scope"], "internal")
        self.assertIn("cloudflare", [e["component"] for e in r["excluded"]])
        self.assertNotIn("cloudflare", [a["component"] for a in r["applicable"]])
        self.assertEqual(r["gtfoWiring"], {"mode": "two_speed", "telemetryBackend": "loki", "signalSource": "antex"})
        self.assertEqual({g["id"] for g in r["sensorGaps"]} & {"gap-ja4", "gap-suricata"}, {"gap-ja4", "gap-suricata"})

    def test_one_door_coverage_names_covered_and_uncovered_doors(self):
        r = az.analyze(manifest())
        cov = r["oneDoorCoverage"]
        self.assertEqual(cov["coveredDoors"], ["app"])
        joined = " ".join(cov["uncoveredDoors"])
        self.assertIn("Direct-to-origin", joined)
        self.assertIn("Non-HTTP", joined)  # no suricata in the base manifest
        self.assertIn("not proven safety", cov["baseRateCaveat"])
        md = az.markdown(r)
        self.assertIn("## One-door coverage", md)

    def test_external_scope_uses_cloudflare(self):
        r = az.analyze(manifest(components={"cloudflare": ["x:1"]}, targets=[{"name": "a", "address": "https://app.example.com/x"}]))
        self.assertEqual(r["scope"], "external")
        self.assertIn("cloudflare", [a["component"] for a in r["applicable"]])

    def test_without_a_firewall_no_fence_is_promised(self):
        r = az.analyze(manifest())
        self.assertIn("gap-fence", [g["id"] for g in r["sensorGaps"]])
        self.assertNotIn("two_speed", r["strongestSuggestion"])

    def test_blockers(self):
        hosts = {"h": [{"name": "antex-control", "image": "", "state": "running", "health": "unhealthy"},
                       {"name": "artrekha", "image": "", "state": "running", "health": "healthy"},
                       {"name": "plex", "image": "", "state": "exited", "health": ""}]}
        consoles = {"gtfo": {"url": "u", "reachable": True, "/api/auth/status": {"wizard": True, "features": ["mock"]}}}
        text = "\n".join(az.analyze(manifest(hosts=hosts, consoles=consoles))["blockers"])
        for want in ("antex-control is unhealthy", "role edge is not running", "no running cell", "wizard is not finished", "MOCK"):
            self.assertIn(want, text)
        self.assertNotIn("plex", text)

    def test_cell_gateway_fail_closed_is_a_blocker(self):
        # A running, healthy gateway that is NOT enforcing the signed scope must be flagged.
        hosts = {"h": [{"name": "artrekha", "image": "", "state": "running", "health": "healthy"},
                       {"name": "artex-cell-01-artex-1", "image": "", "state": "running", "health": ""}]}
        gw = {"h": [{"name": "artex-cell-01-cell-gateway-1", "state": "LOCKDOWN_BASELINE",
                     "detail": "syntax_check_failed: conflicting intervals", "sha256": "d4"}]}
        text = "\n".join(az.analyze(manifest(hosts=hosts, cellGateways=gw))["blockers"])
        self.assertIn("not enforcing the signed scope", text)
        self.assertIn("conflicting intervals", text)
        self.assertNotIn("no running cell", text)

    def test_cell_gateway_enforcing_is_clean(self):
        hosts = {"h": [{"name": "artrekha", "image": "", "state": "running", "health": "healthy"},
                       {"name": "artex-cell-01-artex-1", "image": "", "state": "running", "health": ""}]}
        gw = {"h": [{"name": "artex-cell-01-cell-gateway-1", "state": "ENFORCING", "detail": "", "sha256": "cd"}]}
        blockers = az.analyze(manifest(hosts=hosts, cellGateways=gw))["blockers"]
        self.assertFalse([b for b in blockers if "gateway" in b], blockers)

    def test_cell_gateway_unreadable_is_a_blocker(self):
        gw = {"h": [{"name": "artex-cell-01-cell-gateway-1", "error": "no gateway-status.json"}]}
        text = "\n".join(az.analyze(manifest(cellGateways=gw))["blockers"])
        self.assertIn("cannot read cell gateway", text)

    def test_mock_switch_in_both_shapes(self):
        for features, want in (({"mock": False}, False), ({"mock": True}, True), ([], False), (["mock"], True)):
            info = {"url": "u", "reachable": True, "/api/auth/status": {"wizard": False, "features": features}}
            text = " ".join(az.analyze(manifest(consoles={"antex": info}))["blockers"])
            self.assertEqual("MOCK" in text, want, features)

    def test_our_own_service_files_are_no_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "gtfo.nix").write_text('url = "http://loki:3100";\n')
            self.assertEqual(az.scan_iac([Path(tmp)]), {})

    def test_iac_scan_keeps_the_place_and_not_the_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.tf").write_text('# suricata later\nx = "haproxy password hunter2"\n')
            found = az.scan_iac([Path(tmp)])
        self.assertEqual(list(found), ["haproxy"])
        self.assertTrue(found["haproxy"][0].endswith("a.tf:2"))
        self.assertNotIn("hunter2", json.dumps(found))

    def test_targets_are_never_contacted(self):
        with mock.patch.object(az.urllib.request, "urlopen") as web, mock.patch.object(az.subprocess, "run") as run, \
                tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp, "m.json")
            az.main(["discover", "--name", "lab", "--target", "decoy=10.0.62.21:2222", "--out", str(out)])
            self.assertEqual(json.loads(out.read_text())["targets"][0]["name"], "decoy")
        web.assert_not_called()
        run.assert_not_called()

    def test_console_answers_are_filtered(self):
        resp = mock.MagicMock(status=200)
        resp.__enter__.return_value = resp
        resp.read.return_value = b'{"ok": true, "token": "hunter2"}'
        with mock.patch.object(az.urllib.request, "urlopen", return_value=resp):
            out = az.read_console("gtfo", "http://x", None)
        self.assertNotIn("hunter2", json.dumps(out))
        self.assertTrue(out["/healthz"]["ok"])

    def test_a_host_cannot_be_an_ssh_option(self):
        with self.assertRaises(SystemExit):
            az.read_containers("-oProxyCommand=x")


if __name__ == "__main__":
    unittest.main()
