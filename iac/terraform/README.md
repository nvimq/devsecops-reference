# IaC Security: Terraform (secure module + before/after)

A small but realistic Terraform codebase that is **clean on tfsec, checkov and
trivy config with zero HIGH/CRITICAL findings**, plus a deliberately-insecure
twin so the before/after remediation is visible.

```
iac/terraform/
├── modules/secure-s3/     # reusable, locked-down S3 + KMS + access logs
├── secure/                # root module: VPC + flow logs + least-priv SG + least-priv IAM, consumes secure-s3
└── insecure-example/      # ⚠️ anti-patterns the scanners MUST flag
```

## What the secure module enforces

**`modules/secure-s3`**
- Customer-managed KMS key, **rotation enabled**, SSE-KMS on every bucket + bucket keys.
- `public_access_block` all-true, `BucketOwnerEnforced` ownership (ACLs disabled).
- Versioning on, lifecycle (noncurrent expiry + abort incomplete multipart).
- Dedicated **access-log bucket** (itself encrypted/versioned/locked).
- Bucket policies **deny non-TLS** (`aws:SecureTransport=false`).
- Optional cross-region replication wiring (satisfies CKV_AWS_144 when enabled).

**`secure/` root**
- VPC with **flow logs** → KMS-encrypted CloudWatch log group (365-day retention).
- Default security group locked to **zero rules**.
- App SG: ingress 443 from an **internal CIDR only** (never `0.0.0.0/0`), egress 443 only.
- **Least-privilege IAM**: role scoped to exactly this bucket's objects + its CMK,
  with a **permissions boundary**. No `Action:"*"`, no `Resource:"*"`.

## Verify locally (no cloud, no apply)

```bash
cd iac/terraform
terraform fmt -check -recursive
cd secure && terraform init -backend=false && terraform validate   # valid, no warnings

# Scanners — secure is clean:
tfsec  secure -m HIGH                 # 0 critical / 0 high
checkov -d secure --compact           # 0 failed (3 justified skips)
trivy config secure                   # 0 misconfigurations

# Scanners — insecure-example is FLAGGED (proves the controls do work):
tfsec  insecure-example               # 2 critical + 9 high
checkov -d insecure-example           # 19 failed
trivy config insecure-example         # HIGH/CRITICAL findings
```

## Honest suppressions (documented, not blanket)

| Suppression | Where | Why |
|-------------|-------|-----|
| `tfsec:ignore:aws-iam-no-policy-wildcards` | object-level S3 ARNs (`bucket/*`) and CloudWatch `log-group:*` | These suffixes are *required* for least-privilege object/stream scoping; the scope is still a single bucket/log-group, not `*`. |
| `checkov:skip=CKV_AWS_111/356/109` | `aws_iam_policy_document.logs_kms` | It is a KMS **key policy**, where `Resource:"*"` means "this key"; checkov evaluates it as a generic IAM doc and cannot see that scope. |

Everything else passes without suppression.

## Gap mapping

Closes JD IaC-security expectations with evidence: Terraform authored to pass
tfsec/checkov/trivy, a working permissions-boundary + least-priv IAM pattern, and
a documented remediation story (insecure → secure). Complements my production
Terraform + Ansible experience (multi-account Landing Zone + SCPs).
