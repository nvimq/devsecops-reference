# Threat Model — Money-Movement / iGaming Wallet Service

STRIDE threat model for a sample **wallet / money-movement** service in a
regulated iGaming + fintech context (PCI-DSS scoped, KYC/AML, geo-fencing).
The modelled system is the `payments-api` used throughout this repo, talking to a
`ledger` service, fronted by an `api-gateway`, inside the `wallet` namespace.

## 1. System & assets

```
 player ──TLS──> [api-gateway] ──mTLS+JWT──> [payments-api] ──mTLS──> [ledger]
                      │                            │                     │
                   (edge authz,               (business logic,      (double-entry
                    geo-fence,                  balance, limits)      ledger, DB)
                    rate-limit)                      │
                                                 [Vault] dynamic DB creds
```

**Assets (what an attacker wants):**
- A1 Player funds / balances (move money out).
- A2 PAN / cardholder data (PCI-DSS scope).
- A3 KYC/PII (identity, documents).
- A4 Session/JWT tokens & service identities (SPIFFE).
- A5 Integrity of the ledger (double-spend, phantom credits).
- A6 Geo/jurisdiction compliance state (bypass geo-fence → unlicensed play).

**Trust boundaries:**
- TB1 Internet → edge (api-gateway).
- TB2 Gateway → mesh workloads (east-west).
- TB3 Workload → datastore / Vault.
- TB4 CI/CD → cluster (supply chain).

## 2. STRIDE analysis

### Spoofing
| ID | Threat | Mitigation (where in repo) |
|----|--------|-----------------------------|
| S1 | Attacker impersonates a service to call `ledger` | mTLS **STRICT** (`istio/peer-authentication.yaml`); authz by SPIFFE principal (`istio/authorization-policy.yaml`) |
| S2 | Forged/replayed end-user JWT | `istio/request-authentication.yaml` validates issuer/JWKS/aud; authz requires `iss`+`aud` claims |
| S3 | Rogue pod joins namespace & calls APIs | `default-deny-all` NetworkPolicy + deny-all AuthorizationPolicy; PSA restricted blocks hostile pod specs |

### Tampering
| ID | Threat | Mitigation |
|----|--------|-----------|
| T1 | Tampered container image / supply-chain implant | cosign keyless signing + SBOM attestation (`ci/`), Kyverno `verify-signed-images`, OPA digest-pin rule |
| T2 | In-transit modification east-west | mTLS STRICT encrypts + authenticates all hops |
| T3 | Writable container fs used to patch the app | `readOnlyRootFilesystem: true`, drop ALL caps, non-root (`k8s/base/deployment.yaml`) |
| T4 | Ledger row tampering / double-spend | App-level double-entry + idempotency keys (design note); least-priv DB creds via Vault |

### Repudiation
| ID | Threat | Mitigation |
|----|--------|-----------|
| R1 | User denies initiating a transfer | Signed JWT bound to transaction; immutable audit log (append-only), VPC flow logs (`iac/.../secure`) |
| R2 | No trace of who/what accessed data | S3 access logging + CloudWatch flow logs with 365-day retention |

### Information Disclosure
| ID | Threat | Mitigation |
|----|--------|-----------|
| I1 | PAN/PII at rest exposed | SSE-KMS (CMK, rotation) on S3; TLS-only bucket policy; PCI scope minimisation |
| I2 | Secrets leaked in code/CI | gitleaks (pre-commit + CI), no secrets in git, Vault dynamic creds (prod) |
| I3 | Over-broad IAM reads data | Least-priv IAM + permissions boundary scoped to one bucket/CMK (`iac/.../secure`) |
| I4 | Lateral data exfiltration | NetworkPolicy egress default-deny (only DNS + ledger allowed) |

### Denial of Service
| ID | Threat | Mitigation |
|----|--------|-----------|
| D1 | Resource exhaustion / noisy neighbour | CPU/mem/ephemeral requests+limits; PodDisruptionBudget; topology spread |
| D2 | Credential-stuffing / payment abuse | Edge rate-limiting + geo-fence at gateway (design); WAF (out of repo scope) |

### Elevation of Privilege
| ID | Threat | Mitigation |
|----|--------|-----------|
| E1 | Container escape to node | non-root, no privileged, drop ALL caps, seccomp RuntimeDefault, PSA restricted |
| E2 | Privilege escalation via SA token | `automountServiceAccountToken: false`; scoped RBAC (prod) |
| E3 | Over-privileged workload in cloud | IAM permissions boundary caps the role's ceiling |

## 3. iGaming / fintech-specific threats

| ID | Threat | Mitigation / note |
|----|--------|-------------------|
| G1 | **Geo-fence bypass** (VPN/proxy to play from banned jurisdiction) | Geo + IP-reputation checks at gateway; jurisdiction claim in JWT re-checked server-side; decision logged (R1). *Edge/WAF, referenced not built here.* |
| G2 | **KYC/AML bypass** — transacting before verification | Authz `when` claims can gate on `kyc_tier`; payments-api enforces tier before money-movement |
| G3 | **Bonus/limit abuse** via concurrent requests (race) | Idempotency keys + atomic ledger ops; (race-condition hardening is app-layer) |
| G4 | **Responsible-gaming limit evasion** (multi-account) | Identity linking at KYC; out of mesh scope, policy noted |
| G5 | **PCI segmentation break** | mTLS + NetworkPolicy keep PAN-handling paths isolated; PSA + least-priv shrink CDE |

## 4. Residual risk & honest gaps

- **DAST** is non-blocking and needs a live target (OWASP ZAP against the Juice
  Shop lab) — documented, not a merge gate.
- **WAF, edge rate-limiting, geo-IP** are gateway/CDN concerns referenced here but
  not implemented in this repo.
- **Runtime threat detection** (Falco/GuardDuty) and **incident response** are
  Operations-function items, out of a static repo's scope.
- App-layer logic (idempotency, double-entry, responsible-gaming) is described as
  design intent; this repo demonstrates the **platform/mesh/infra** controls.

## 5. Control → threat traceability (quick index)

- mTLS STRICT → S1, S2, T2, G5
- AuthorizationPolicy deny-by-default → S1, S3, G2
- Kyverno/OPA + cosign → T1, E3
- PSA restricted + securityContext → S3, T3, E1, E2
- NetworkPolicy deny-by-default → S3, I4, G5
- Least-priv IAM + KMS + flow logs → I1, I3, R1, R2, E3
- gitleaks/semgrep/trivy in CI → I2, T1
