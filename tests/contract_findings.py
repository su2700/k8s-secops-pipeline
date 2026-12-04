"""Exercise the Python and Go findings CLIs against the same report contract."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TRIVY = ROOT / "examples/sample-trivy-report.json"
CONFTEST = ROOT / "examples/sample-conftest-report.json"


class FindingsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.workdir = Path(temp.name)
        cls.binary = cls.workdir / "secgate"
        subprocess.run(["go", "build", "-o", str(cls.binary), "./cmd/secgate"], cwd=ROOT, check=True)

    def setUp(self):
        self.context = self.write_json("context.json", {
            "assets": {"registry.example.invalid/acorn/demo-web": {"exposed": True}},
            "known_exploited": ["demo-vuln-001"],
        })

    def write_json(self, filename, data):
        path = self.workdir / filename
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def run_cli(self, implementation, label, reports, baseline=None):
        output = self.workdir / f"{label}-{implementation}.json"
        markdown = output.with_suffix(".md")
        if implementation == "go":
            command = [str(self.binary), "--out-json", str(output), "--out-md", str(markdown)]
        else:
            command = [sys.executable, str(ROOT / "scripts/process_findings.py"),
                       "--json-out", str(output), "--markdown-out", str(markdown)]
        command += ["--context", str(self.context), *map(str, reports)]
        if baseline is not None:
            command += ["--baseline", str(baseline)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, f"{implementation}: {result.stderr}\n{result.stdout}")
        return output

    def assert_contract(self, python_output, go_output, expected_order, *, comparison):
        python = json.loads(python_output.read_text(encoding="utf-8"))
        go = json.loads(go_output.read_text(encoding="utf-8"))
        # Ignore object field order but preserve array order and JSON types.
        self.assertEqual(json.dumps(python, sort_keys=True), json.dumps(go, sort_keys=True))
        self.assertEqual(python_output.with_suffix(".md").read_bytes(),
                         go_output.with_suffix(".md").read_bytes())
        self.assertEqual(set(go), {"format", "comparison", "counts", "findings"})
        self.assertEqual(go["format"], "k8s-secops-findings/v1")
        self.assertIs(go["comparison"], comparison)
        self.assertEqual([(row["rule_id"], row["priority"], row["status"]) for row in go["findings"]],
                         expected_order)

        counts = {status: dict.fromkeys(("P0", "P1", "P2", "Low"), 0)
                  for status in ("New", "Open", "Resolved")}
        for row in go["findings"]:
            self.assertEqual(set(row), {
                "asset", "rule_id", "location", "component", "kind", "severity", "title",
                "fixed_versions", "installed_versions", "lines", "exploit_signal", "occurrences",
                "fingerprint", "priority", "signals", "status",
            })
            self.assertEqual(set(row["signals"]), {"exposed", "critical", "known_exploit", "fix_available"})
            identity = [row[field] for field in ("asset", "rule_id", "location", "component")]
            self.assertEqual(row["fingerprint"], hashlib.sha256(json.dumps(identity).encode()).hexdigest())
            counts[row["status"]][row["priority"]] += 1
        self.assertEqual(go["counts"], counts)
        return {row["rule_id"]: row for row in go["findings"]}

    def test_mixed_reports_and_reciprocal_baselines(self):
        python_before = self.run_cli("python", "before", [TRIVY, CONFTEST])
        go_before = self.run_cli("go", "before", [TRIVY, CONFTEST])
        before = self.assert_contract(python_before, go_before, [
            ("DEMO-VULN-001", "P0", "Open"),
            ("DEMO-K8S-001", "P1", "Open"),
            ("K8S003", "P2", "Open"),
            ("DEMO-WARN-001", "Low", "Open"),
            ("DEMO-K8S-002", "Low", "Open"),
        ], comparison=False)
        self.assertEqual(before["DEMO-VULN-001"]["occurrences"], 2)
        self.assertEqual(before["K8S003"]["occurrences"], 2)

        trivy = json.loads(TRIVY.read_text(encoding="utf-8"))
        trivy["ArtifactName"] = "registry.example.invalid/acorn/demo-web:after"
        os_packages, manifest = trivy["Results"]
        os_packages["Target"] = f'{trivy["ArtifactName"]} (alpine 3.24.1)'
        remaining = os_packages["Vulnerabilities"][1]
        remaining["InstalledVersion"] = "1.0.1"
        os_packages["Vulnerabilities"] = [remaining]
        manifest["Misconfigurations"].pop(0)
        manifest["Misconfigurations"][0]["CauseMetadata"]["StartLine"] = 42

        conftest = json.loads(CONFTEST.read_text(encoding="utf-8"))
        conftest[0]["warnings"][0]["loc"]["line"] = 24
        conftest[0]["failures"].append({
            "msg": "[K8S004] Deployment/demo-web containers/sidecar: synthetic policy failure",
            "metadata": {"query": "data.main.deny"},
        })
        after = [self.write_json("after-trivy.json", trivy),
                 self.write_json("after-conftest.json", conftest)]
        # Each implementation reads the other one's normalized baseline.
        python_after = self.run_cli("python", "after", after, baseline=go_before)
        go_after = self.run_cli("go", "after", after, baseline=python_before)
        rows = self.assert_contract(python_after, go_after, [
            ("DEMO-VULN-001", "P0", "Open"),
            ("DEMO-K8S-001", "P1", "Resolved"),
            ("K8S003", "P2", "Open"),
            ("K8S004", "P2", "New"),
            ("DEMO-WARN-001", "Low", "Open"),
            ("DEMO-K8S-002", "Low", "Open"),
        ], comparison=True)
        self.assertEqual(rows["DEMO-VULN-001"]["fingerprint"], before["DEMO-VULN-001"]["fingerprint"])
        self.assertEqual(rows["DEMO-VULN-001"]["installed_versions"], ["1.0.1"])
        self.assertEqual(rows["DEMO-WARN-001"]["fingerprint"], before["DEMO-WARN-001"]["fingerprint"])
        self.assertEqual(rows["DEMO-WARN-001"]["lines"], [24])
        self.assertEqual(rows["DEMO-K8S-002"]["lines"], [42])


if __name__ == "__main__":
    unittest.main()
