# Shared settings for the local kind lab.
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cluster_name="k8s-secops-pipeline-lab"
context_name="kind-${cluster_name}"
kubeconfig="${repo_dir}/.kind-kubeconfig"
export KIND_EXPERIMENTAL_PROVIDER=docker

fail() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

check_dependencies() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || fail "Install $tool and add it to PATH."
  done
  docker info >/dev/null || fail "Docker is unavailable. Start the local Docker daemon and check your access."
}
