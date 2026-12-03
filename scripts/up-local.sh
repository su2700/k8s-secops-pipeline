#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/local-common.sh"
check_dependencies docker kubectl kind

clusters="$(kind get clusters)" || fail "Unable to list kind clusters."
if grep -Fxq "$cluster_name" <<< "$clusters"; then
  printf 'Reusing kind cluster %s.\n' "$cluster_name"
  kind export kubeconfig --name "$cluster_name" --kubeconfig "$kubeconfig" ||
    fail "Unable to refresh the lab kubeconfig."
else
  kind create cluster --name "$cluster_name" --kubeconfig "$kubeconfig" --wait 120s ||
    fail "Unable to create the lab cluster. Run scripts/down-local.sh to clean up."
fi

lab_kubectl=(kubectl --kubeconfig "$kubeconfig" --context "$context_name")
for app in vulnerable-app hardened-app; do
  "${lab_kubectl[@]}" apply -f "${repo_dir}/examples/${app}/" ||
    fail "Unable to apply $app."
  "${lab_kubectl[@]}" -n default rollout status "deployment/$app" --timeout=120s ||
    fail "$app did not become ready. Inspect the lab pods or run scripts/down-local.sh to clean up."
done

printf 'Both sample apps are ready. Kubeconfig: %s\n' "$kubeconfig"
