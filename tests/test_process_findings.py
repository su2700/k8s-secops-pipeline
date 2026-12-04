from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts import process_findings as findings


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/process_findings.py"
SAMPLE = ROOT / "examples/sample-trivy-report.json"
ASSET = "registry.example.invalid/acorn/demo-web"


class FindingsTests(unittest.TestCase):
    def setUp(self):
        self.before = findings.read_object(SAMPLE)

    def test_duplicates_merge_without_collapsing_distinct_packages(self):
        result = self.before["Results"][0]
        result["Vulnerabilities"].append(dict(result["Vulnerabilities"][0], PkgName="acorn-other"))
        rows = findings.deduplicate(findings.normalize_trivy(self.before))
        self.assertEqual(len(rows), 4)
        merged = next(row for row in rows.values() if row.component == "acorn-lib")
        self.assertEqual(merged.severity, "CRITICAL")
        self.assertEqual(merged.occurrences, 2)
        self.assertEqual(merged.fixed_versions, ("1.0.2", "1.0.3"))
        self.assertEqual(merged.installed_versions, ("1.0.0",))

    def test_priority_uses_context_and_fixes(self):
        self.assertEqual(findings.priority("HIGH", False, False, False), "P2")
        self.assertEqual(findings.priority("HIGH", False, True, False), "P1")
        self.assertEqual(findings.priority("MEDIUM", False, False, True), "P2")
        self.assertEqual(findings.priority("LOW", True, True, True), "Low")
        current = findings.deduplicate(findings.normalize_trivy(self.before))
        report = findings.build_report(current, None, ({ASSET: {"exposed": True}}, {"DEMO-VULN-001"}))
        self.assertEqual(report["findings"][0]["priority"], "P0")
        self.assertTrue(report["findings"][0]["signals"]["known_exploit"])

    def test_trivy_clean_and_nonfailed_results(self):
        self.assertEqual(list(findings.normalize_trivy({"SchemaVersion": 2, "ArtifactName": "."})), [])
        self.before["Results"][1]["Misconfigurations"][0]["Status"] = "PASS"
        self.assertNotIn("DEMO-K8S-001", {row.rule_id for row in findings.normalize_trivy(self.before)})
        with self.assertRaises(ValueError):
            list(findings.normalize_trivy({"Results": {}}))

    def test_image_port_and_file_location_identity(self):
        self.assertEqual(findings.image_repository("example.invalid:5000/acorn/web:before@sha256:abc"),
                         "example.invalid:5000/acorn/web")
        self.assertEqual(findings.image_repository("sha256:abcd"), "sha256:abcd")
        result = self.before["Results"][1]
        result["Misconfigurations"].append(dict(
            deepcopy(result["Misconfigurations"][0]),
            CauseMetadata={"Resource": "Deployment/another", "StartLine": 18},
        ))
        rows = findings.deduplicate(findings.normalize_trivy(self.before))
        self.assertEqual(sum(row.rule_id == "DEMO-K8S-001" for row in rows.values()), 2)

    def test_dry_run_adapter_does_not_accept_live_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "preview.json"
            with self.assertRaises(NotImplementedError):
                findings.push_to_defectdojo({}, output, dry_run=False)
            self.assertFalse(output.exists())

    def test_cli_compares_raw_reports_and_previous_state(self):
        after = deepcopy(self.before)
        after["ArtifactName"] = f"{ASSET}:after"
        after["Results"][0]["Target"] = f"{ASSET}:after (alpine 3.24.1)"
        after["Results"][0]["Vulnerabilities"] = [
            dict(after["Results"][0]["Vulnerabilities"][0], InstalledVersion="1.0.1")
        ]
        configs = after["Results"][1]["Misconfigurations"]
        configs.pop(0)
        configs[0]["CauseMetadata"]["StartLine"] = 42
        configs.append({"ID": "DEMO-K8S-003", "Severity": "MEDIUM", "Status": "FAIL"})

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            current_path = directory / "current.json"
            current_path.write_text(json.dumps(after), encoding="utf-8")
            output = directory / "comparison.json"
            markdown = directory / "summary.md"
            command = [sys.executable, str(SCRIPT), str(current_path), "--json-out", str(output)]
            subprocess.run(command + ["--baseline", str(SAMPLE), "--markdown-out", str(markdown)], check=True)
            rows = {row["rule_id"]: row for row in findings.read_object(output)["findings"]}
            self.assertEqual({key: row["status"] for key, row in rows.items()}, {
                "DEMO-VULN-001": "Open",
                "DEMO-K8S-001": "Resolved",
                "DEMO-K8S-002": "Open",
                "DEMO-K8S-003": "New",
            })
            self.assertEqual(rows["DEMO-VULN-001"]["installed_versions"], ["1.0.1"])
            self.assertEqual(rows["DEMO-K8S-002"]["lines"], [42])
            self.assertIn("| New |", markdown.read_text(encoding="utf-8"))

            next_state = directory / "next.json"
            next_command = [sys.executable, str(SCRIPT), str(current_path), "--baseline", str(output),
                            "--json-out", str(next_state)]
            subprocess.run(next_command, check=True, capture_output=True)
            next_rows = findings.read_object(next_state)["findings"]
            self.assertEqual(len(next_rows), 3)
            self.assertTrue(all(row["status"] == "Open" for row in next_rows))

    def test_mixed_conftest_trivy_baseline(self):
        conftest = ROOT / "examples/sample-conftest-report.json"
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            state = directory / "state.json"
            context = directory / "context.json"
            context.write_text('{"assets":{"deploy/demo-web.yaml":{"exposed":true}}}', encoding="utf-8")
            command = [sys.executable, str(SCRIPT), str(SAMPLE), "--context", str(context)]
            subprocess.run(command + [str(conftest), "--json-out", str(state)],
                           check=True, capture_output=True)
            rows = {row["rule_id"]: row for row in findings.read_object(state)["findings"]}
            self.assertEqual(len(rows), 5)
            failure, warning = rows["K8S003"], rows["DEMO-WARN-001"]
            self.assertEqual(failure["fingerprint"], "0e16e08e51ea5186be692ebf81db4b2fb21cc6a342d06efd5a1fe995d5c6a717")
            self.assertEqual((failure["occurrences"], failure["priority"]), (2, "P1"))
            self.assertEqual(failure["component"], "Deployment/demo-web containers/web")
            self.assertEqual(warning["fingerprint"], "5957e5a718e7f6ba6ce2ecce6d8485c30b3585818549aab31936d0c6b6ce9a08")
            self.assertEqual((warning["severity"], warning["priority"]), ("MEDIUM", "P2"))
            self.assertEqual((warning["location"], warning["lines"]), ("deploy/templates/web.yaml", [12]))
            self.assertEqual(len(findings.load_baseline(findings.read_json(conftest), None)), 2)

            after = directory / "after.json"
            after.write_text(json.dumps([{
                "filename": "deploy/demo-web.yaml", "namespace": "main",
                "warnings": [{"msg": "New warning", "metadata": {"query": "data.main.warn_limits"}}],
            }]), encoding="utf-8")
            output = directory / "comparison.json"
            subprocess.run(command + [str(after), "--baseline", str(state), "--json-out", str(output)],
                           check=True, capture_output=True)
            rows = {row["rule_id"]: row["status"] for row in findings.read_object(output)["findings"]}
            self.assertEqual(rows["K8S003"], "Resolved")
            self.assertEqual(rows["DEMO-WARN-001"], "Resolved")
            self.assertEqual(rows["DEMO-VULN-001"], "Open")
            self.assertEqual(rows["data.main.warn_limits"], "New")

    def test_cli_rejects_output_overwriting_source(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(SAMPLE), "--json-out", str(SAMPLE)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("distinct paths", result.stderr)


if __name__ == "__main__":
    unittest.main()
