#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf 'Usage: %s [--config-only DIRECTORY]\n' "${0##*/}"
}

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
target="$repo_dir"
full_scan=true
case "$#" in
  0) ;;
  1)
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
      usage
      exit 0
    fi
    usage >&2
    exit 2
    ;;
  2)
    if [[ "$1" != "--config-only" || ! -d "$2" ]]; then
      usage >&2
      exit 2
    fi
    target="$(cd -- "$2" && pwd)"
    full_scan=false
    ;;
  *) usage >&2; exit 2 ;;
esac

required=(trivy conftest)
if "$full_scan"; then
  required+=(docker)
fi
for tool in "${required[@]}"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Error: install %s and add it to PATH.\n' "$tool" >&2
    exit 2
  fi
done

cd -- "$target"
fixture_skip=()
config_skip=(--skip-dirs .git)
if "$full_scan"; then
  fixture_skip=(-o -path './examples/vulnerable-app')
  config_skip+=(--skip-dirs examples/vulnerable-app)
fi

# CI supplies a fresh directory outside the scan target for raw Trivy reports.
if [[ -n "${TRIVY_REPORT_DIR:-}" ]] && ! mkdir -- "$TRIVY_REPORT_DIR"; then
  printf 'Warning: unable to create the Trivy report directory. Running scans without JSON export.\n' >&2
  unset TRIVY_REPORT_DIR
fi

run_trivy() {
  local mode="$1" scanner="$2"
  shift 2
  if [[ -z "${TRIVY_REPORT_DIR:-}" ]]; then
    trivy "$mode" "$@"
    return
  fi

  local report="$TRIVY_REPORT_DIR/$mode.json" scan_status=0
  trivy "$mode" --format json --output "$report" "$@" || scan_status=$?
  if [[ -s "$report" ]]; then
    trivy convert --config '' --ignorefile '' --format table --scanners "$scanner" "$report" ||
      printf 'Warning: unable to render the Trivy %s report in the log.\n' "$mode" >&2
  fi
  return "$scan_status"
}

# Restrict both Conftest output modes to the same set of manifests.
find_manifests() {
  find . \( -type d \( -name .git "${fixture_skip[@]}" \) -prune \) -o \
    \( -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) "$@" \)
}

export_conftest() (
  local batches
  batches="$(mktemp -d "$TRIVY_REPORT_DIR/conftest.XXXXXXXX")" || exit 1
  trap 'rm -r -- "$batches"' EXIT

  # find may split large manifest sets into several commands.
  find_manifests -exec bash -c '
    dir="$1"; policy="$2"; shift 2
    batch="$(mktemp "$dir/batch.XXXXXXXX")" || exit 1
    code=0
    conftest test --no-color --output json --policy "$policy" "$@" > "$batch" || code=$?
    [[ "$code" -le 1 && -s "$batch" ]]
  ' bash "$batches" "$repo_dir/policies/k8s" {} + || exit 1

  python3 - "$batches" <<'PYTHON'
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1])
rows = []
for batch in sorted(directory.glob("batch.*")):
    result = json.loads(batch.read_text(encoding="utf-8"))
    if not isinstance(result, list):
        raise ValueError(f"{batch.name}: expected a Conftest result array")
    rows.extend(result)
(directory / "report.json").write_text(json.dumps(rows) + "\n", encoding="utf-8")
PYTHON
  [[ -s "$batches/report.json" ]] || exit 1
  mv -- "$batches/report.json" "$TRIVY_REPORT_DIR/conftest.json"
)

status=0
printf '\n== Trivy configuration scan ==\n'
run_trivy config misconfig --config '' --ignorefile '' --severity HIGH,CRITICAL --exit-code 1 \
  "${config_skip[@]}" . || status=1

printf '\n== Kubernetes workload policies ==\n'
find_manifests -exec conftest test --no-color --policy "$repo_dir/policies/k8s" {} + || status=1
if [[ -n "${TRIVY_REPORT_DIR:-}" ]]; then
  export_conftest || printf 'Warning: unable to export the Conftest report.\n' >&2
fi

if "$full_scan"; then
  printf '\n== Build and scan the container image ==\n'
  build_id="$(mktemp -d)"
  image="k8s-secops-pipeline-check:${build_id##*.}"
  trap 'docker image rm "$image" >/dev/null 2>&1 || true; rmdir -- "$build_id"' EXIT
  if docker build --pull --no-cache --tag "$image" "$repo_dir"; then
    run_trivy image vuln --config '' --ignorefile '' --image-src docker --scanners vuln \
      --severity HIGH,CRITICAL --exit-code 1 "$image" || status=1
  else
    printf 'Error: image build failed. Check Docker and access to the base image registry.\n' >&2
    status=1
  fi
fi

if (( status != 0 )); then
  printf '\nSecurity gate failed. Review the findings or errors above.\n' >&2
else
  printf '\nSecurity gate passed.\n'
fi
exit "$status"
