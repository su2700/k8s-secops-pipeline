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

status=0
printf '\n== Trivy configuration scan ==\n'
run_trivy config misconfig --config '' --ignorefile '' --severity HIGH,CRITICAL --exit-code 1 \
  "${config_skip[@]}" . || status=1

printf '\n== Kubernetes workload policies ==\n'
# Pass only YAML and JSON files to the workload policy parser.
find . \( -type d \( -name .git "${fixture_skip[@]}" \) -prune \) -o \
  \( -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) \
  -exec conftest test --no-color --policy "$repo_dir/policies/k8s" {} + \) || status=1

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
