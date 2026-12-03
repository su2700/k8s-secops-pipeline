# k8s-secops-pipeline

## Problem

Kubernetes misconfigurations and vulnerable images can reach review through different tool outputs. Reviewers need a clear merge decision and a way to verify which findings a fix actually removed.

## Approach

- **Block in CI.** Trivy scans manifests, IaC, and the image built from the root Dockerfile. Conftest enforces Kubernetes workload rules.
- **Triage locally.** The findings processor deduplicates Trivy JSON, counts occurrences, and ranks distinct findings from P0 through Low.
- **Verify the fix.** Compare a new scan with a saved baseline to report Resolved, Open, and New findings in Markdown and JSON. Start the kind lab only when a rollout or service needs runtime verification.

See the [architecture and data flow](docs/architecture.md) and the [operational runbook](docs/runbook.md).

## Demo

Run from the repository root with Bash, Trivy v0.77.0, Conftest v0.71.1, and Python 3.9 or later. These steps require neither Docker nor a Kubernetes cluster.

### 1. See the gate block the unsafe fixture

```bash
./scripts/run-local-checks.sh --config-only examples/vulnerable-app
./scripts/run-local-checks.sh --config-only examples/hardened-app
```

The first command exits with status `1`. Conftest reports `K8S001` for the privileged container, `K8S002` for the `hostPath` volume, and `K8S003` for missing CPU and memory limits. The second command exits with status `0` for the hardened manifest.

### 2. Compare the before and after reports

Scan both fixture revisions under the same file and workload name so that finding identities stay comparable. The export uses the gate's severity filter and exit code `0` for findings, which lets both reports be generated. The comparison runs only after both scans succeed.

```bash
demo_dir="$(mktemp -d)"
repo_dir="$PWD"
(
  cd "$demo_dir" || exit 1
  sed 's/vulnerable-app/demo-app/g' "$repo_dir/examples/vulnerable-app/app.yaml" > app.yaml &&
  trivy config --config '' --ignorefile '' --severity HIGH,CRITICAL \
    --exit-code 0 --format json --output before.json app.yaml &&
  sed 's/hardened-app/demo-app/g' "$repo_dir/examples/hardened-app/app.yaml" > app.yaml &&
  trivy config --config '' --ignorefile '' --severity HIGH,CRITICAL \
    --exit-code 0 --format json --output after.json app.yaml &&
  python3 "$repo_dir/scripts/process_findings.py" after.json --baseline before.json \
    --json-out recheck.json
)
printf 'Reports: %s\n' "$demo_dir"
```

In the verified demo, Trivy reported **3 Resolved, 0 Open, and 0 New**. The report counts Trivy findings. Conftest denials are shown separately in the gate output. Scanner rule updates can change the exact counts.

For a processor-only demo, use the [synthetic JSON sample](examples/sample-trivy-report.json). Python is the only dependency for this command and the unit tests.

```bash
python3 scripts/process_findings.py examples/sample-trivy-report.json --json-out /tmp/findings.json
python3 -m unittest discover -s tests -v
```

## Build and run secgate

The Go CLI requires Go 1.22 or later to build and uses only the standard library. The resulting binary runs without Go or Python installed.

```bash
go test ./...
mkdir -p bin
CGO_ENABLED=0 go build -o bin/secgate ./cmd/secgate
./bin/secgate examples/sample-trivy-report.json --out-json /tmp/secgate-findings.json
```

In CI or locally, run the binary after exporting Trivy JSON. Pass the new report as input and a raw report or normalized JSON state as the baseline.

```bash
./bin/secgate after.json --baseline before.json \
  --out-json recheck.json --out-md recheck.md --out-diff diff.json
```

`--out-json` uses the Python processor's state schema, including the serialized priority label `Low` and the statuses `Resolved`, `Open`, and `New`. The optional `--out-diff` file groups the same rows under `resolved`, `still_open`, and `new`. Go and Python can each read the other's state as a baseline.

Pass comma-separated asset names to `--exposed` and `--critical`. These flags supplement the asset flags in the optional `--context` JSON file. Use `--asset NAME` when a single logical asset needs a stable identifier across both scans. Markdown defaults to stdout and JSON defaults to `findings.json`. The publishing adapter writes the JSON preview locally in dry-run mode.

## PR security gate

Start Docker and run `./scripts/run-local-checks.sh`. The repository-wide check skips the intentionally unsafe fixture and builds the root Dockerfile locally. Trivy blocks any HIGH or CRITICAL misconfiguration or image vulnerability, including findings without a published fix. The image is scanned locally without a registry push.

The [PR workflow](.github/workflows/pr-security-gate.yml) runs the same command with read-only repository access. Mark the `Security gate` job as a required check in branch protection and require maintainer review for changes to the workflow, check script, and policies. Download the `secgate-reports` artifact from the workflow run for `findings.json` and `findings.md`. Reporting runs after the gate even when findings block the PR. The artifact combines available Trivy reports, and Conftest denials remain in the job log. Baseline comparison is a separate command, as shown above.

## Run the local kind lab

Install Docker, `kind`, and a `kubectl` version compatible with your kind node image. Use the intentionally unsafe fixture only in this disposable lab.

```bash
./scripts/up-local.sh
kubectl --kubeconfig .kind-kubeconfig get deployments,services
kubectl --kubeconfig .kind-kubeconfig port-forward service/hardened-app 8080:80
```

Open `http://127.0.0.1:8080/`. Stop port forwarding with Ctrl-C, then run `./scripts/down-local.sh`. The teardown removes the reserved `k8s-secops-pipeline-lab` cluster and its private kubeconfig. See the [fixture notes](docs/local-lab.md) for runtime details.

## Repository layout

| Path | Contents |
| --- | --- |
| [docs/](docs/) | Architecture, runbook, and local lab notes |
| [.github/workflows/](.github/workflows/) | PR security gate |
| [ci/github-actions/](ci/github-actions/) | GitHub Actions usage notes |
| [policies/k8s/](policies/k8s/) | Conftest workload rules |
| [scripts/](scripts/) | Shared gate, Python findings processor, and lab lifecycle |
| [cmd/secgate/](cmd/secgate/) | Go findings CLI |
| [examples/](examples/) | Kubernetes fixtures and synthetic scan report |
| [tests/](tests/) | Findings processor unit tests |
