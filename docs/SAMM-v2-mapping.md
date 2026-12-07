# OWASP SAMM v2 — Self-Assessment & Artifact Mapping

A mini self-assessment of this reference repo against **OWASP SAMM v2**'s five
business functions and fifteen security practices. Each practice lists the
concrete artifact(s) here that provide evidence and an **honest maturity score**
(0 = none, 1 = ad-hoc/foundational, 2 = defined/repeatable, 3 = optimized).

> Why this doc exists: I know the SAMM structure but had never *run* an
> assessment. Doing one against my own repo closes that gap with a worked example.
> Scores reflect **this repo**, not an enterprise SDLC.

## Scope note

SAMM assesses an *organisation's* SDLC. A single reference repo can only exercise
a subset — mostly Design, Implementation and Verification. Governance and
Operations are scored for what the repo *demonstrates* (policy, docs, pipeline),
with the enterprise-level gaps called out.

---

## Governance

### Strategy & Metrics — **0.5**
- Out of scope for a single repo (no org risk profile / roadmap).
- *Evidence:* this skills-matrix + SAMM self-assessment is a lightweight metric
  of coverage. *Gap:* no org-level KPIs.

### Policy & Compliance — **2**
- `policy-as-code/opa/` + `policy-as-code/kyverno/`: machine-enforced policy.
- `k8s/CIS-kube-bench-notes.md`: CIS Benchmark mapping. `docs/THREAT-MODEL.md`
  references PCI-DSS / KYC / geo-fencing obligations.
- *Evidence of compliance-as-code*; *Gap:* no external audit artifacts.

### Education & Guidance — **2**
- Every module has a README explaining the *why* and the secure pattern;
  `istio/README.md` migration runbook; `iac/.../README.md` before/after remediation.

---

## Design

### Threat Assessment — **2**
- `docs/THREAT-MODEL.md`: STRIDE threat model for a money-movement/iGaming service
  with PCI/KYC/geo-fencing threats and mitigations mapped to repo controls.

### Security Requirements — **2**
- Security requirements encoded *as executable policy*: non-root, resource limits,
  signed images, TLS-only, least-priv IAM, deny-by-default network/authz.
- *Gap:* no abuser-stories backlog tied to a tracker.

### Security Architecture — **2**
- Defence-in-depth shown across layers: admission (OPA/Kyverno), runtime (PSA,
  NetworkPolicy), mesh (mTLS STRICT + authz), infra (least-priv IAM, KMS, flow logs).
- `istio/` demonstrates zero-trust east-west architecture.

---

## Implementation

### Secure Build — **3**
- `.github/workflows/ci.yml`: SAST (semgrep), IaC scan, policy tests, SBOM (syft),
  all gated. `Makefile` gives local/CI parity. Deterministic, pinned.

### Secure Deployment — **2.5**
- Documented keyless **cosign** signing + **SBOM attestation** (`ci/README.md`),
  enforced at admission by `kyverno/image-verification.yaml`.
- *Gap:* no live deployment/secrets-injection here (Vault is prod experience,
  referenced, not re-demoed).

### Defect Management — **1.5**
- Scanners emit findings; `scripts/assert-insecure-flagged.sh` proves detection
  works (insecure-example regression guard). *Gap:* no defect SLA/triage workflow.

---

## Verification

### Architecture Assessment — **2**
- STRIDE model + the "how I'd gate this in CI vs cluster" sections verify the
  architecture against its own threats.

### Requirements-driven Testing — **3**
- `opa test` (12 unit tests incl. negative cases), `kyverno test` (declarative
  expected results), conftest pass/fail fixtures: each security *requirement* has
  a passing **and** a failing test proving the control fires.

### Security Testing — **2.5**
- SAST (semgrep), secrets (gitleaks), IaC (tfsec/checkov/trivy), SCA
  (osv-scanner/trivy fs), **DAST** (OWASP ZAP baseline, `ci/zap-baseline.conf`).
- *Gap:* DAST is non-blocking and needs a live target (honest — documented).

---

## Operations

### Incident Management — **0.5**
- Out of scope for a repo. *Partial:* mesh authz + NetworkPolicy shrink blast
  radius; flow logs provide forensic data. *Gap:* no runbooks/on-call.

### Environment Management — **2**
- Hardened baselines as code (PSA restricted, locked SGs, KMS rotation, log
  retention). CIS/kube-bench notes for drift detection.

### Operational Management — **1.5**
- SBOM generation + documented signature verification support supply-chain
  operations. *Gap:* no data-lifecycle / backup policy here.

---

## Maturity summary

| Business function | Avg (this repo) |
|-------------------|-----------------|
| Governance | ~1.5 |
| Design | 2.0 |
| Implementation | ~2.3 |
| Verification | ~2.5 |
| Operations | ~1.5 |

**Reading:** strongest in Verification and Implementation (where a code repo can
genuinely demonstrate maturity); weakest in Governance/Operations (which need an
organisation, not a repo). This matches what a portfolio project *should* show —
and the assessment itself is the SAMM-practice deliverable.
