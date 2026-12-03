# Architecture

The PR gate gives contributors an immediate pass or fail from the manifests and container image under review. The findings processor gives maintainers a separate record to triage and compare after a fix.

```text
Code, Dockerfile, or Kubernetes/IaC change
                    |
                    v
       PR security gate (GitHub Actions)
       scripts/run-local-checks.sh
       +-- Trivy config: manifests and supported IaC
       +-- Conftest: Kubernetes workload policy
       +-- Docker build -> Trivy image: built image
                    |
                    +--> Pass/fail and findings in job logs
                    |
       Trivy JSON from the gate scans
                    |
                    v
       secgate
       Normalize -> fingerprint -> deduplicate -> rank
                    |
                    v
       Markdown + JSON in the workflow artifact
                    |
                    v
       Triage -> fix in PR -> rerun gate -> export new scan
                    |
                    v
       Compare new scan with saved JSON or raw baseline
           Resolved             Open             New
```

The current workflow runs the gate on pull requests, including new commits to an open PR. The gate exports Trivy vulnerability and misconfiguration results as JSON. After the gate runs, `secgate` normalizes available results and the workflow uploads `findings.json` and `findings.md` together as `secgate-reports`. Reporting steps run even when the gate fails, and reporting failures leave the gate result intact. Conftest denials appear in the gate logs. Baseline selection and comparison remain manual.

## Gate and triage decisions

| Stage | What it checks or produces |
| --- | --- |
| Trivy configuration scan | Blocks HIGH and CRITICAL findings in checked-in Kubernetes manifests and supported IaC. |
| Conftest | Blocks privileged containers, any `hostPath`, and missing CPU or memory limits on regular and init containers. |
| Docker build and Trivy image scan | Builds the root Dockerfile and scans the local image. Any HIGH or CRITICAL vulnerability fails the gate, including findings without a published fix. |
| Findings processor | Groups repeated Trivy findings by asset, ID, location, and package or resource. It records occurrence counts and ranks findings from P0 through Low using severity, fix availability, known exploit signals, and asset context. |
| Baseline comparison | Labels findings absent from the current scan as Resolved, retained findings as Open, and current-only findings as New. Use successful scans with the same scope and filters. |

The gate uses scanner severities and explicit policy denials. Processor priorities guide triage after a scan and have no effect on the workflow exit code. Enable the `Security gate` job as a required check in branch protection to enforce it on merges.

## Finding identity

Pass several current report paths to consolidate them. A finding's fingerprint uses its asset, rule ID, location, and package or resource. Image assets use the repository name without the tag or digest. Package versions and source line numbers are retained as evidence and excluded from identity. Use `--asset NAME` for one logical asset when its image repository changes or when it needs a separate identity. Use the same asset name when creating and reusing a baseline state.

The processor classifies findings present only in the baseline as **Resolved**, present in both scans as **Open**, and present only in the current scan as **New**. Compare successful scans with the same asset scope and scanner filters so absence is meaningful. A standalone scan labels its findings **Open**.

## Priority and asset context

Pass `--context context.json` to supply flags keyed by the asset names in the JSON output and exploit signals keyed by rule ID.

```json
{
  "assets": {
    "registry.example.invalid/acorn/demo-web": {"exposed": true, "critical": true}
  },
  "known_exploited": ["DEMO-VULN-001"]
}
```

Priority uses the first matching row. An exploit signal comes from a context ID or a true `KnownExploited` or `Exploitable` boolean provided by the input source. An actionable signal is exploit evidence, an available fix, external exposure, or a critical asset. Exposure and criticality default to false.

| Priority | Condition |
| --- | --- |
| P0 | Critical or high severity with an exploit signal on an exposed or critical asset |
| P1 | Other critical findings, or high severity with any actionable signal |
| P2 | Other high findings, or medium severity with any actionable signal |
| Low | All remaining findings |

## CI and on-demand cluster checks

CI runs without Kubernetes credentials or a registry push. It skips the intentionally unsafe fixture in the repository-wide pass. Run either fixture explicitly with `scripts/run-local-checks.sh --config-only DIRECTORY` to compare policy and configuration results.

Start the disposable kind cluster when you need runtime evidence. The startup script applies both fixtures and waits for their Deployments to become ready. Use the private kubeconfig to inspect Pod events, rollout status, and service reachability. When troubleshooting an admission or scheduling issue, use the target environment's approved diagnostics because the kind lab only reproduces its own cluster configuration. The fixtures use an upstream image directly, while CI scans the separate image built from the root Dockerfile.

## Why this stack

Trivy and Conftest run as CLI tools on a standard runner. The same shell entry point works locally, and a standard-library Python processor produces reviewable files. Small teams can maintain the rules and reproduce decisions without operating a central application, database, or scanner service.

A centralized commercial platform can provide shared dashboards, long-term history, and ownership workflows. This repository keeps those functions out of the first deployment, at the cost of manual report retention and baseline selection. The normalized JSON is the starting point for adding an artifact store or a publishing integration when a team needs one.

## Python and Go in this project

Python and Go serve complementary roles. In this repository, Python is the reference implementation for testing finding rules and refining the JSON format. Go packages the same behavior as `secgate`, a standalone CLI for developer machines and CI runners. Both tools share the report schema and can read each other's baselines.

| Area | Python | Go |
| --- | --- | --- |
| Execution and distribution | Usually shipped as scripts or packages and run with a Python interpreter. | Compiled into a native binary for each target OS and architecture. `secgate` runs without a language runtime installed. |
| Concurrency and services | `asyncio` and threads work well for I/O-heavy integration. CPU-heavy work often uses native libraries or separate processes. | Goroutines and channels support concurrent workers, network services, and controllers. |
| Iteration and typical use | A practical fit for rule prototyping, scanner adapters, data processing, and AI workflows that rely on Python libraries. | A practical fit for standalone DevOps and security CLIs, Kubernetes controllers, and services that need straightforward deployment and concurrent I/O. |

Start with Python when rules are changing quickly or existing libraries do most of the work. Choose Go when the tool needs to ship as a single binary, run across many CI environments, or operate as a long-running concurrent service. Keep the report schema and shared test cases stable so both implementations can evolve together.
