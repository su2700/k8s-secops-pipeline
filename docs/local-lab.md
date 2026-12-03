# Local lab fixtures

Both fixtures serve the default NGINX page over an internal ClusterIP Service. They use the same public unprivileged NGINX image so manifest checks can focus on the workload configuration.

| Check | Vulnerable fixture | Hardened fixture |
| --- | --- | --- |
| Privilege | Privileged container | Explicitly unprivileged, with escalation disabled and all capabilities dropped |
| User | Runs as root | Runs as UID and GID 101 |
| Volume | Read-only mount of a scratch path on the kind node | Size-limited temporary volume |
| Resources | No requests or limits | CPU and memory requests and limits |
| Filesystem | Writable container root | Read-only root with writable NGINX temporary storage |
| Seccomp | No explicit profile | RuntimeDefault |

To compare HTTP responses, stop any existing port-forward session and run `kubectl --kubeconfig .kind-kubeconfig port-forward service/vulnerable-app 8080:80`. Both examples disable automatic service account token mounting.
