#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/local-common.sh"
check_dependencies docker kind

kind delete cluster --name "$cluster_name" --kubeconfig "$kubeconfig" ||
  fail "Unable to delete the lab cluster. Check Docker and retry."
rm -f -- "$kubeconfig" || fail "Unable to remove the lab kubeconfig."
printf 'Local lab removed.\n'
