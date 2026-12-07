# Hardened Kubernetes Manifests

Production-shaped manifests for a `payments-api` workload, hardened to the
**Pod Security Standards "Restricted"** profile and validated offline with
**kubeconform** (schema) and **kube-score** (best-practice scoring).

```
k8s/
├── base/
│   ├── namespace.yaml      # PSA: enforce=restricted
│   └── deployment.yaml     # SA + Deployment + Service + PDB
└── policies/
    └── networkpolicy.yaml  # default-deny + explicit least-priv allows
```

## Controls applied

**Workload hardening (`base/deployment.yaml`)**
- `runAsNonRoot`, non-zero UID/GID, `fsGroup`, `seccompProfile: RuntimeDefault`.
- `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `privileged: false`, `capabilities.drop: [ALL]`.
- CPU/memory **and ephemeral-storage** requests + limits.
- Liveness + readiness probes, `imagePullPolicy: Always`, digest-pinned image.
- `automountServiceAccountToken: false` on SA and pod.
- Spread + anti-affinity + a **PodDisruptionBudget** (availability during drains).

**Namespace (`base/namespace.yaml`)**
- Pod Security Admission `enforce=restricted` (+ audit/warn) — rejects any pod
  that violates the Restricted profile at the API server.

**Network (`policies/networkpolicy.yaml`)**
- `default-deny-all` (ingress + egress) for the whole namespace.
- Explicit allows only: DNS egress to kube-system, ingress to payments-api from
  the `api-gateway` namespace on 8080, egress to the `ledger` namespace on 8443.

## Verify locally

```bash
kubeconform -strict -ignore-missing-schemas -summary k8s/base k8s/policies   # 9/9 valid
kube-score score k8s/base/*.yaml k8s/policies/*.yaml                          # 0 critical, 0 warning
```

Both are wired into `make test`. `-ignore-missing-schemas` only skips CRDs
(none here); all built-in kinds are schema-checked.

## Gap mapping

Demonstrates runtime Kubernetes hardening (PSA Restricted, NetworkPolicy
deny-by-default, seccomp/caps/non-root) with offline validation — complementing
production experience running ~15 EKS clusters with Kyverno admission control.
See `CIS-kube-bench-notes.md` for how these map to CIS Kubernetes Benchmark
controls and how I run kube-bench on a live cluster.
