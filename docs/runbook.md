# Security gate runbook

## Triage a finding or suspected false positive

1. Open the failing `Security gate` job. Record the scanner and version, commit, file or image, finding ID, and package or workload name. For a configuration finding, record the field or rendered resource that triggered it.
2. Reproduce the failing stage from the repository root. Use the same tool versions as the workflow and scan the same commit.

   ```bash
   ./scripts/run-local-checks.sh
   ./scripts/run-local-checks.sh --config-only examples/hardened-app
   ```

   Replace the example directory with the manifest directory under review. For a Conftest denial, inspect the rule in [workloads.rego](../policies/k8s/workloads.rego) and run it against the affected file.

   ```bash
   conftest test --no-color --policy policies/k8s examples/hardened-app/app.yaml
   ```

3. Check what actually ships. For a package finding, compare the installed version and distribution with the vendor advisory and any documented backport. For a manifest finding, verify the workload, container, and field in the deployable manifest. A valid finding with low exposure still needs a risk decision.
4. Fix a confirmed finding and rerun the original check. If the evidence supports a false positive, record the evidence and scanner version on the PR, link any upstream issue, and request a narrowly scoped exception only if the finding still blocks delivery. Keep the original result for the recheck.

## Request a temporary policy exception

1. Open an issue or record the request on the PR. Include the scanner and exact finding ID, target and component, reason, compensating controls, owner, expiration date, and follow-up fix.
2. Ask a maintainer responsible for the gate to approve the scope and expiry in review. For a Conftest exception, make a reviewed, rule-specific Rego change matching the exact workload and affected container or volume. Verify that the exact approved case passes and a comparable unapproved case still fails.
3. For a Trivy finding, pursue a corrected scanner result, patched dependency, or configuration fix first. The shared gate disables Trivy ignore files. A temporary Trivy exception requires an explicitly reviewed change to the gate with equivalent scope and verification. Keep severity thresholds in place for other findings.
4. Assign the expiry follow-up to the named owner. Expiry is tracked manually in the issue. Remove the exception after remediation or when it expires, and rerun the gate. If suppression makes a finding disappear from a report, keep the exception record separate from evidence of a fix.

## Diagnose scanner failures or timeouts

1. Identify the first failing stage in the job log. A Trivy table with findings or a Conftest denial indicates a policy failure. A download, parse, build, daemon, or timeout error requires a successful re-run before the results can be used as a baseline.

   ```bash
   trivy --version
   conftest --version
   docker info
   ```

2. For scanner installation, check access to the release downloads. A checksum mismatch requires verifying the pinned version and expected checksum before retrying. For a Trivy database or checks download failure, inspect DNS, proxy settings, registry access, and available disk space. Retry after correcting the cause.
3. For configuration timeouts or invalid inputs, rerun against the smallest affected directory. Use debug output to identify slow files or downloads. For image failures, check the Docker build log first, including package mirror access during the base image upgrade.

   ```bash
   trivy config --debug --timeout 5m --config '' --ignorefile '' \
     --severity HIGH,CRITICAL examples/hardened-app
   docker build --pull --no-cache -t k8s-secops-debug .
   trivy image --debug --timeout 10m --config '' --ignorefile '' \
     --image-src docker --scanners vuln --severity HIGH,CRITICAL --exit-code 1 k8s-secops-debug
   ```

   Remove the diagnostic image with `docker image rm k8s-secops-debug` after inspecting it. The PR job has a 20-minute overall limit. If a timeout repeats after dependencies and scope have been verified, record the stage durations before proposing a change to the job budget.
4. Rerun the shared gate. Use `findings.json` from the earlier `secgate-reports` artifact as the baseline. Export fresh Trivy JSON for the current scan with the same scope and filters, then run `secgate --baseline findings.json` with that raw report. Check the earlier report step for missing-scan warnings before using the artifact as a baseline. If the artifact is missing, inspect the reporting and upload steps for errors.

## Inspect and remove the local lab

If a rollout fails and the lab kubeconfig exists, collect evidence before deleting the cluster.

```bash
kubectl --kubeconfig .kind-kubeconfig get pods,services
kubectl --kubeconfig .kind-kubeconfig get events --sort-by=.lastTimestamp
```

Stop any running port-forward with Ctrl-C. From the repository root, run the teardown and verify the lab cluster and private kubeconfig are gone.

```bash
./scripts/down-local.sh
KIND_EXPERIMENTAL_PROVIDER=docker kind get clusters
test ! -e .kind-kubeconfig
```

The cluster list should omit `k8s-secops-pipeline-lab`. The teardown is safe to repeat and preserves shared Docker caches and the kind network. If it fails, verify that Docker is running, install `kind` if needed, confirm the Docker context is the one used for startup, then rerun the teardown.
