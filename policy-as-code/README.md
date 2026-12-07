# Policy-as-Code: OPA/Rego vs Kyverno

This module enforces the **same Kubernetes workload security baseline twice** —
once in **OPA/Rego** (`opa/`) and once in **Kyverno** (`kyverno/`) — so the two
engines can be compared control-for-control.

> Context: in production I author **Kyverno** ClusterPolicies and Go mutating
> webhooks. I built the **OPA/Rego** half of this module to demonstrate the same
> controls in Rego and to be able to argue OPA-vs-Kyverno trade-offs concretely.

## The controls (identical intent on both engines)

| # | Control | OPA rule (`opa/policies/kubernetes_security.rego`) | Kyverno policy |
|---|---------|----------------------------------------------------|----------------|
| 1 | Deny root containers (`runAsNonRoot`, no UID 0) | `deny[...] runAsNonRoot` / `runAsUser==0` | `disallow-root-containers` |
| 2 | Require CPU+memory requests & limits | `deny[...] resources.limits/requests` | `require-resource-limits` |
| 3 | Require signed / digest-pinned images | `deny[...] @sha256` (static proxy) | `verify-signed-images` (live cosign) |
| 4 | Disallow `:latest` / untagged | `deny[...] :latest` | `disallow-latest-tag` |
| 5 | Require ownership labels | `deny[...] required_labels` | `require-labels` |
| 6 | Harden `securityContext` (no priv, no escalation, RO rootfs, drop ALL) | `deny[...]` hardening block | `restrict-security-context` |

## Run it locally

```bash
# OPA unit tests (12 cases, incl. should-fail assertions)
opa test policy-as-code/opa/policies policy-as-code/opa/tests -v

# conftest against fixtures
conftest test policy-as-code/opa/fixtures/pass/deployment.yaml -p policy-as-code/opa/policies   # 0 failures
conftest test policy-as-code/opa/fixtures/fail/deployment.yaml -p policy-as-code/opa/policies   # 15 failures (expected)

# Kyverno declarative test suite (expectations: good-pod pass, bad-pod fail)
cd policy-as-code/kyverno/tests && kyverno test .
```

All of the above are wired into `make test` at the repo root.

## OPA/Rego vs Kyverno — how I actually choose

| Dimension | OPA/Rego (Gatekeeper / conftest) | Kyverno |
|-----------|----------------------------------|---------|
| **Language** | Rego — a real (declarative logic) language. Steeper curve, but expresses cross-resource logic, set math, external data. | YAML pattern/overlay matching + CEL. Low barrier; most of a platform team can read/write it. |
| **Mutation** | Gatekeeper mutation is limited/assign-based. | First-class `mutate` (strategic merge / JSON patch) — why I pair it with Go webhooks. |
| **Generation** | Not really. | `generate` rules (e.g. auto-create NetworkPolicy/defaults per namespace). |
| **Image signing** | No native cosign; needs external data / sidecar. | Native `verifyImages` keyless cosign + Rekor at admission. |
| **CI reuse (shift-left)** | Excellent — `conftest`/`opa test` run the *exact same* policies in CI with zero cluster. | `kyverno test`/`kyverno apply` CLI, good but policy semantics tied to the controller version. |
| **Cross-domain** | Same engine for Terraform plans, Dockerfiles, JSON APIs, Envoy ext-authz. | Kubernetes-only. |
| **Testing** | `opa test` is a proper unit-test runner (mock `input`, coverage). | `kyverno test` is declarative expected-results. |

**Rule of thumb I use:** Kyverno for in-cluster admission (mutation, generation,
image verification, readable by the whole team); OPA/Rego when I need one policy
language across Kubernetes **and** Terraform/CI/app-layer authz, or logic that is
awkward in YAML. This repo ships both so the choice is evidence-based, not a
preference.

## What is reference vs production experience

- **Production:** Kyverno ClusterPolicies + Go mutating webhooks across ~15 EKS
  clusters (fintech/PCI).
- **This repo (reference):** the OPA/Rego implementation and the side-by-side
  comparison, written to close the "OPA/Rego" JD gap honestly.
- `verify-signed-images` requires a live registry + signed image, so it is
  documented and excluded from the offline test suite; the static `@sha256`
  OPA rule is its shift-left approximation.
