# Policies

Conftest evaluates the Rego rules in `k8s/` against YAML and JSON manifests. They cover Pods, standard workload controllers, and direct items in a Kubernetes List.

| Rule | Blocking condition |
| --- | --- |
| K8S001 | A regular, init, or ephemeral container is privileged. |
| K8S002 | A workload declares a hostPath volume. |
| K8S003 | A regular or init container lacks a CPU or memory limit. |
