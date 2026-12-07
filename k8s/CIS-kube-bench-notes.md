# CIS Kubernetes Benchmark & kube-bench Notes

`kube-bench` runs **on a live node/cluster** (it inspects kubelet flags, API
server config, file permissions), so it is not part of this repo's offline
`make test`. This doc records how I run it and how the manifests in this module
map to the workload-level CIS controls that *can* be enforced declaratively.

## Running kube-bench (live cluster)

```bash
# As a Job on the target cluster (reads the node's control-plane/kubelet config):
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl logs -f job/kube-bench

# On EKS, use the EKS-specific benchmark:
kube-bench run --targets node --benchmark eks-1.5.0
```

CIS has two halves: **control-plane / node config** (checked by kube-bench on the
host) and **workload / policy posture** (checked here by PSA + NetworkPolicy +
admission policies). This repo covers the second half declaratively.

## Manifest → CIS control mapping (CIS Kubernetes Benchmark v1.9, section 5)

| CIS control | Requirement | Where enforced in this repo |
|-------------|-------------|------------------------------|
| 5.1.5 | ServiceAccount token not auto-mounted when unused | `automountServiceAccountToken: false` (SA + pod) |
| 5.2.1 | Minimize admission of privileged containers | PSA `restricted`; `privileged: false`; Kyverno/OPA |
| 5.2.2 | Minimize host-namespace sharing | PSA `restricted` (hostPID/IPC/Network denied) |
| 5.2.5 | Minimize `allowPrivilegeEscalation` | `allowPrivilegeEscalation: false` |
| 5.2.6 | Minimize root containers | `runAsNonRoot: true`, UID 10001 |
| 5.2.7 | Minimize NET_RAW / added capabilities | `capabilities.drop: [ALL]` |
| 5.2.8–5.2.9 | Restrict capabilities / seccomp | `seccompProfile: RuntimeDefault` |
| 5.2.12 | readOnlyRootFilesystem | `readOnlyRootFilesystem: true` |
| 5.3.2 | NetworkPolicy applied to all namespaces | `default-deny-all` + explicit allows |
| 5.7.2 | Apply seccomp profile to pods | `RuntimeDefault` at pod + container |
| 5.7.3 | Apply SecurityContext to pods/containers | full `securityContext` block |
| 5.7.4 | Default namespace not used | dedicated `wallet` namespace |

## Control-plane controls kube-bench checks (not declarable here)

Section 1 (API server), 2 (etcd), 3 (control-plane config), 4 (worker/kubelet):
e.g. `--anonymous-auth=false`, `--authorization-mode=Node,RBAC`, etcd TLS + peer
auth, kubelet `--read-only-port=0`, file perms on `kubeconfig`/certs. On managed
EKS most of section 1–3 is AWS-owned; I focus kube-bench on `node` targets.

## How I'd gate this in CI vs cluster

- **Shift-left (this repo, offline):** kubeconform + kube-score + conftest/OPA +
  Kyverno test — catches workload posture before merge.
- **In-cluster (runtime):** PSA `enforce=restricted` rejects violators at
  admission; kube-bench on a schedule for node/control-plane drift; Kyverno
  policy-reports for continuous compliance.
