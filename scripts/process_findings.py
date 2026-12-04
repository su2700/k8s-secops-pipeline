#!/usr/bin/env python3
"""Normalize scanner findings and compare them with a previous scan."""

import argparse
from dataclasses import asdict, dataclass, fields
import hashlib
from html import escape
import json
import re
from pathlib import Path
import sys


SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
PRIORITIES = ("P0", "P1", "P2", "Low")
STATUSES = ("New", "Open", "Resolved")
STATE_FORMAT = "k8s-secops-findings/v1"


def clean(value):
    return value.strip() if isinstance(value, str) else ""


def object_list(value, label):
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{label} must be an array of objects")
    return value


@dataclass
class Finding:
    asset: str
    rule_id: str
    location: str
    component: str
    kind: str
    severity: str
    title: str
    fixed_versions: tuple = ()
    installed_versions: tuple = ()
    lines: tuple = ()
    exploit_signal: bool = False
    occurrences: int = 1

    @property
    def fingerprint(self):
        identity = (self.asset, self.rule_id, self.location, self.component)
        return hashlib.sha256(json.dumps(identity).encode("utf-8")).hexdigest()


def image_repository(reference):
    # A bare image ID has no repository name to use as an identity.
    if reference.startswith("sha256:") and "/" not in reference:
        return reference
    name = reference.split("@", 1)[0]
    repository, _, leaf = name.rpartition("/")
    return (repository + "/" if repository else "") + leaf.split(":", 1)[0]


def versions(value):
    return tuple(sorted({part.strip() for part in clean(value).split(",") if part.strip()}))


def normalize_trivy(report, asset_override=None):
    """Yield the shared finding model from a Trivy JSON report."""
    if "Results" not in report and not (
        isinstance(report.get("SchemaVersion"), int) and clean(report.get("ArtifactName"))
    ):
        raise ValueError("expected a Trivy JSON report")
    artifact = clean(report.get("ArtifactName"))
    is_image = report.get("ArtifactType") == "container_image"
    for result in object_list(report.get("Results"), "Results"):
        target = clean(result.get("Target")).removeprefix("./")
        asset = asset_override or (image_repository(artifact) if is_image else target) or artifact
        location = target
        if is_image and result.get("Class") == "os-pkgs":
            # The Trivy target contains the image tag and OS version.
            location = "os-packages"
        if not location:
            location = asset

        for key, kind in (("Vulnerabilities", "vulnerability"), ("Misconfigurations", "misconfiguration")):
            for entry in object_list(result.get(key), key):
                if kind == "misconfiguration" and clean(entry.get("Status")).upper() in {
                    "PASS", "PASSED", "EXCEPTION", "SKIP", "SKIPPED", "NOT_APPLICABLE",
                }:
                    continue
                rule_id = clean(entry.get("VulnerabilityID") if kind == "vulnerability" else entry.get("ID"))
                rule_id = rule_id or clean(entry.get("AVDID"))
                if not asset or not rule_id:
                    raise ValueError(f"{key} entry is missing its asset or rule ID")
                cause = entry.get("CauseMetadata") or {}
                if not isinstance(cause, dict):
                    raise ValueError("CauseMetadata must be an object")
                severity = clean(entry.get("Severity")).upper()
                package = clean(entry.get("PkgName"))
                package_path = clean(entry.get("PkgPath") or entry.get("FilePath")).removeprefix("./")
                start_line = cause.get("StartLine")
                yield Finding(
                    asset=asset, rule_id=rule_id, location=package_path or location,
                    component=package or clean(cause.get("Resource")), kind=kind,
                    severity=severity if severity in SEVERITIES else "UNKNOWN",
                    title=clean(entry.get("Title")),
                    fixed_versions=versions(entry.get("FixedVersion")),
                    installed_versions=versions(entry.get("InstalledVersion")),
                    lines=(start_line,) if type(start_line) is int and start_line > 0 else (),
                    exploit_signal=entry.get("KnownExploited") is True or entry.get("Exploitable") is True,
                )


CONFTEST_RULE = re.compile(r"^\[([A-Za-z0-9][A-Za-z0-9_.-]*)\]")


def normalize_conftest(report, asset_override=None):
    """Yield the shared finding model from a Conftest result array."""
    for index, result in enumerate(object_list(report, "Conftest report")):
        namespace = clean(result.get("namespace"))
        if not namespace:
            raise ValueError(f"Conftest result {index} must have a namespace")
        filename = clean(result.get("filename")).removeprefix("./")
        for key, default_severity, disposition in (
            ("failures", "HIGH", "failure"), ("warnings", "MEDIUM", "warning"),
        ):
            for entry in object_list(result.get(key), key):
                message = clean(entry.get("msg"))
                if not message:
                    raise ValueError(f"Conftest result {index} has a finding without a message")
                metadata = entry.get("metadata")
                loc = entry.get("loc")
                if metadata is None:
                    metadata = {}
                if loc is None:
                    loc = {}
                if not isinstance(metadata, dict) or not isinstance(loc, dict):
                    raise ValueError("Conftest metadata and loc must be objects")
                rule = clean(metadata.get("rule_id"))
                component = clean(metadata.get("resource"))
                match = CONFTEST_RULE.match(message)
                if match:
                    rule = rule or match[1]
                    prefix, separator, _ = message[match.end():].strip().partition(": ")
                    if separator:
                        component = component or prefix.strip()
                rule = rule or clean(metadata.get("query")) or f"{namespace}.{disposition}"

                location = clean(loc.get("file")).removeprefix("./")
                asset = asset_override or filename or location
                if not asset:
                    raise ValueError(f"Conftest result {index} has a finding without a file or asset")
                line = loc.get("line")
                severity = clean(metadata.get("severity")).upper()
                yield Finding(
                    asset=asset, rule_id=rule, location=location or filename or asset,
                    component=component, kind="misconfiguration",
                    severity=severity if severity in SEVERITIES else default_severity,
                    title=message, lines=(line,) if type(line) is int and line > 0 else (),
                )


def normalize_report(report, asset_override=None):
    if isinstance(report, list):
        return normalize_conftest(report, asset_override)
    if isinstance(report, dict):
        return normalize_trivy(report, asset_override)
    raise ValueError("expected a Trivy JSON object or a Conftest result array")


def deduplicate(findings):
    unique = {}
    for finding in findings:
        fingerprint = finding.fingerprint
        if fingerprint not in unique:
            unique[fingerprint] = finding
            continue
        merged = unique[fingerprint]
        merged.occurrences += finding.occurrences
        merged.exploit_signal |= finding.exploit_signal
        if SEVERITIES.index(finding.severity) > SEVERITIES.index(merged.severity):
            merged.severity = finding.severity
        if finding.title and (not merged.title or finding.title < merged.title):
            merged.title = finding.title
        merged.fixed_versions = tuple(sorted(set(merged.fixed_versions + finding.fixed_versions)))
        merged.installed_versions = tuple(sorted(set(merged.installed_versions + finding.installed_versions)))
        merged.lines = tuple(sorted(set(merged.lines + finding.lines)))
    return unique


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_object(path):
    value = read_json(path)
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return value


def load_baseline(report, asset_override):
    if not isinstance(report, dict) or "format" not in report:
        return deduplicate(normalize_report(report, asset_override))
    if report["format"] != STATE_FORMAT or not isinstance(report.get("findings"), list):
        raise ValueError("unsupported baseline state format")
    state = {}
    model_fields = [field.name for field in fields(Finding)]
    for row in object_list(report["findings"], "findings"):
        if row.get("status") not in STATUSES:
            raise ValueError("invalid finding status in baseline state")
        try:
            finding = Finding(**{name: row[name] for name in model_fields})
            valid = (
                all(isinstance(getattr(finding, name), str) for name in model_fields[:7])
                and finding.severity in SEVERITIES
                and type(finding.occurrences) is int and finding.occurrences > 0
                and type(finding.exploit_signal) is bool
                and all(isinstance(value, list) and all(isinstance(item, item_type) for item in value)
                        for value, item_type in ((finding.lines, int), (finding.fixed_versions, str),
                                                 (finding.installed_versions, str)))
                and row.get("fingerprint") == finding.fingerprint
            )
        except KeyError as error:
            raise ValueError(f"baseline finding is missing {error.args[0]}") from error
        if not valid or finding.fingerprint in state:
            raise ValueError("invalid or duplicate finding in baseline state")
        if row["status"] != "Resolved":
            state[finding.fingerprint] = finding
    return state


def read_context(path):
    context = read_object(path) if path else {}
    assets = context.get("assets", {})
    exploited = context.get("known_exploited", [])
    if not isinstance(assets, dict) or not all(
        isinstance(flags, dict) and all(
            type(flags.get(key, False)) is bool for key in ("exposed", "critical")
        ) for flags in assets.values()
    ):
        raise ValueError("context assets must map asset names to boolean exposed or critical flags")
    if not isinstance(exploited, list) or not all(clean(rule_id) for rule_id in exploited):
        raise ValueError("context known_exploited must be an array of nonempty rule IDs")
    return assets, {rule_id.strip().upper() for rule_id in exploited}


def priority(severity, exploited, fix_available, sensitive):
    if severity in ("CRITICAL", "HIGH") and exploited and sensitive:
        return "P0"
    if severity == "CRITICAL" or (severity == "HIGH" and (exploited or fix_available or sensitive)):
        return "P1"
    if severity == "HIGH" or (severity == "MEDIUM" and (exploited or fix_available or sensitive)):
        return "P2"
    return "Low"


def build_report(current, baseline, context):
    assets, exploited_ids = context
    rows = []
    previous = baseline if baseline is not None else {}
    for fingerprint, finding in (previous | current).items():
        if fingerprint not in current:
            status = "Resolved"
        elif baseline is not None and fingerprint not in previous:
            status = "New"
        else:
            status = "Open"
        flags = assets.get(finding.asset, {})
        exposed = flags.get("exposed", False)
        critical = flags.get("critical", False)
        exploited = finding.exploit_signal or finding.rule_id.upper() in exploited_ids
        rows.append(dict(
            asdict(finding), fingerprint=fingerprint, status=status,
            priority=priority(finding.severity, exploited, bool(finding.fixed_versions), exposed or critical),
            signals={"exposed": exposed, "critical": critical, "known_exploit": exploited,
                     "fix_available": bool(finding.fixed_versions)},
        ))
    rows.sort(key=lambda row: (
        PRIORITIES.index(row["priority"]), -SEVERITIES.index(row["severity"]),
        row["asset"], row["rule_id"], row["location"], row["component"],
    ))
    counts = {status: dict.fromkeys(PRIORITIES, 0) for status in STATUSES}
    for row in rows:
        counts[row["status"]][row["priority"]] += 1
    return {"format": STATE_FORMAT, "comparison": baseline is not None, "counts": counts, "findings": rows}


def markdown_text(value):
    return escape(" ".join(value.split()), quote=False).translate(str.maketrans({
        char: f"&#{ord(char)};" for char in "\\|`*_[]!~@"
    }))


def render_markdown(report):
    lines = ["# Security findings", "", "| Status | P0 | P1 | P2 | Low | Total |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for status, counts in report["counts"].items():
        values = [str(counts[p]) for p in PRIORITIES] + [str(sum(counts.values()))]
        lines.append(f"| {status} | {' | '.join(values)} |")
    for status in STATUSES:
        actionable = [row for row in report["findings"] if row["status"] == status and row["priority"] != "Low"]
        if not actionable:
            continue
        lines.extend(["", f"## {status}", ""])
        for row in actionable[:5]:
            label = " / ".join(filter(None, (row["asset"], row["location"], row["component"])))
            lines.append(f"- **{row['priority']}** {markdown_text(row['rule_id'])} "
                         f"on {markdown_text(label)} ({row['occurrences']} occurrences)")
        if len(actionable) > 5:
            lines.append(f"- {len(actionable) - 5} more in the JSON report.")
    return "\n".join(lines) + "\n"


def push_to_defectdojo(report, output_path, *, dry_run=True):
    """Publish a local preview using the normalized report as the adapter input."""
    if not dry_run:
        raise NotImplementedError("live publishing is not implemented")
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+", help="current Trivy or Conftest JSON reports")
    parser.add_argument("--baseline", type=Path, help="previous scanner report or generated JSON state")
    parser.add_argument("--asset", help="stable asset name for reports covering one logical asset")
    parser.add_argument("--context", type=Path, help="JSON file with asset flags and known exploit IDs")
    parser.add_argument("--json-out", type=Path, default=Path("findings.json"), help="dry-run JSON output path")
    parser.add_argument("--markdown-out", type=Path, help="Markdown path (defaults to stdout)")
    args = parser.parse_intermixed_args(argv)
    try:
        inputs = {path.resolve() for path in [*args.reports, args.baseline, args.context] if path}
        outputs = [path.resolve() for path in (args.json_out, args.markdown_out) if path]
        if inputs.intersection(outputs) or len(set(outputs)) != len(outputs):
            raise ValueError("use distinct paths for inputs and outputs")
        asset = clean(args.asset) or None
        current = deduplicate(
            finding for path in args.reports for finding in normalize_report(read_json(path), asset)
        )
        baseline = load_baseline(read_json(args.baseline), asset) if args.baseline else None
        report = build_report(current, baseline, read_context(args.context))
        summary = render_markdown(report)
        push_to_defectdojo(report, args.json_out)
        if args.markdown_out:
            args.markdown_out.write_text(summary, encoding="utf-8")
        else:
            sys.stdout.write(summary)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
