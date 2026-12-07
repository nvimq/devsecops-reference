# devsecops-reference

A **portfolio / reference** DevSecOps project: real, locally-verifiable security
artifacts mapped to a DevSecOps Engineer job description (fintech + iGaming).
Everything here passes **locally with free CLIs — no cloud account, no cluster,
no Docker required**.

> **What this is:** a reference implementation I built to demonstrate specific
> skills and to turn JD gaps into working, tested artifacts.
> **What it is not:** a running production system. Where something is prod
> experience vs. reference-grade, this README says so explicitly.

```
.
├── policy-as-code/   # OPA/Rego + Kyverno (same controls, both engines) + tests
├── iac/terraform/    # locked-down module (tfsec/checkov/trivy clean) + insecure twin
├── k8s/              # hardened manifests, PSA restricted, NetworkPolicy deny-by-default
├── istio/            # STRICT mTLS + JWT + deny-by-default authz + migration runbook
├── ci/               # secure-pipeline reference + OWASP ZAP (DAST) config
├── docs/             # SAMM v2 self-assessment + STRIDE threat model
├── Makefile          # make lint / make test / make verify
└── .github/workflows/ci.yml   # one efficient CI workflow
```

## Quick start

```bash
make install-tools   # brew install everything (one-time)
make lint            # fmt + gitleaks + semgrep
make test            # all policy + IaC + k8s + mesh checks (green)
make verify          # CI parity (lint + test)
```

`make test` is green when: OPA/conftest/Kyverno policy tests pass **and the
should-fail fixtures fail correctly**, tfsec/checkov/trivy are clean on the secure
modules **and flag the insecure example**, kubeconform/kube-score pass, and
istioctl validates the mesh config. Verified locally: **`make test` → all green**
(12/12 OPA, 10/10 Kyverno, conftest pass+fail, tfsec/checkov/trivy clean +
insecure flagged, kubeconform 9/9 valid, kube-score 0 critical, istio 3/3 valid).

---

## Skills matrix — JD requirement → artifact → how to verify

| JD requirement | Artifact in this repo | Verify | Prod vs reference |
|----------------|-----------------------|--------|-------------------|
| **OPA / Rego** policy-as-code | `policy-as-code/opa/policies/*.rego` + `tests/` (12 unit tests) | `make opa-test`; `make conftest` | **Reference** (closes gap) |
| Kyverno admission policies | `policy-as-code/kyverno/*.yaml` + `tests/` | `make kyverno-test` | **Prod** (daily driver) |
| OPA-vs-Kyverno judgement | `policy-as-code/README.md` comparison | read | Reference |
| IaC security scanning (tfsec/checkov/trivy) | `iac/terraform/secure` (clean) + `insecure-example` (flagged) | `make tf-scan`; `make iac-insecure` | **Prod** + reference |
| Least-privilege IAM + permissions boundary | `iac/terraform/secure/main.tf` | `tfsec`/`checkov` clean | Prod |
| Terraform (validate/fmt, modules) | `iac/terraform/modules/secure-s3` | `make tf-validate` | **Prod** |
| K8s hardening (non-root, caps, seccomp, RO fs) | `k8s/base/deployment.yaml` | `make k8s` | **Prod** |
| Pod Security Admission (restricted) | `k8s/base/namespace.yaml` | `make k8s` | Prod |
| NetworkPolicy deny-by-default | `k8s/policies/networkpolicy.yaml` | `make k8s` | Prod |
| CIS Benchmark / kube-bench | `k8s/CIS-kube-bench-notes.md` | read | Prod (notes) |
| **Istio / service mesh** (mTLS, authz, JWT) | `istio/*.yaml` + migration runbook | `make istio` | **Reference** (closes gap) |
| Secure CI/CD pipeline | `.github/workflows/ci.yml`, `ci/README.md` | CI run / read | **Prod** pattern |
| SAST | `ci/semgrep.yml` + SonarQube (prod) | `make sast` | Prod |
| Secrets scanning | `.gitleaks.toml`, pre-commit, CI | `make secrets` | **Prod** |
| SCA / vuln scanning | osv-scanner + trivy fs | `make sca` | Prod |
| SBOM | syft → CycloneDX | `make sbom` | Prod/reference |
| Image signing (cosign keyless) | `ci/README.md` + `kyverno/image-verification.yaml` | read / documented | Reference (documented) |
| **DAST** (OWASP ZAP) | `ci/zap-baseline.conf` + `ci/README.md` | documented (needs live target) | **Reference** (closes gap, honest) |
| **OWASP SAMM v2** | `docs/SAMM-v2-mapping.md` self-assessment | read | **Reference** (closes gap) |
| Threat modelling (STRIDE) | `docs/THREAT-MODEL.md` | read | Reference |
| Chef | — | — | **Not covered** (see below) |

### JD gaps — how each is closed honestly

| Gap (from JD) | Status | Evidence |
|---------------|--------|----------|
| **OPA/Rego** (used Kyverno, not OPA) | ✅ Closed | Real Rego policies + 12 passing unit tests + OPA-vs-Kyverno writeup |
| **DAST** (weak) | ✅ Addressed, honest | Ready ZAP baseline config + pipeline placement; non-blocking against a live Juice Shop lab (can't scan static YAML) |
| **Istio / service-mesh** (CV line only) | ✅ Closed | `istioctl validate`-clean STRICT mTLS + JWT + SPIFFE deny-by-default + PERMISSIVE→STRICT runbook |
| **OWASP SAMM v2** (knew structure, never applied) | ✅ Closed | A worked self-assessment of this repo across all 15 practices with maturity scores |
| **Chef** (none) | ⚠️ Not faked | I use Ansible, not Chef. Config-mgmt concepts transfer; I did **not** fabricate Chef cookbooks. Stated plainly rather than faked. |

## Verified strengths this repo also demonstrates

Terraform + least-priv IAM, EKS-style workload hardening, Kyverno admission
control, supply-chain controls (SBOM + signing + verification), and a secure CI
gate — consistent with production experience: AWS multi-account Landing Zone +
SCPs, ~15 EKS clusters, Kyverno + Go mutating webhooks, Vault dynamic secrets,
Trivy, SonarQube and Gitleaks in CI, fintech/PCI since 2023. (A separate repo,
`nvimq-admin`, holds other prod-adjacent work.)

## Honesty statement

Items marked **Reference** are built and tested here but not (yet) operated by me
at production scale; items marked **Prod** reflect day-job experience and are
re-demonstrated here in a portable form. Nothing claims live-cloud validation it
didn't get: cloud/cluster/Docker-dependent stages (image scan, cosign signing,
DAST) are **documented with runnable commands** and marked as such.
