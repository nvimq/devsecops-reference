# Secure CI/CD Reference Pipeline

The repo's **own** pipeline is `.github/workflows/ci.yml` — one efficient
workflow that runs every scanner used in `make test` on push/PR, with
`concurrency` cancellation to stay economical on Actions minutes.

This directory documents the **full secure-SDLC pipeline** (the target state I
build for product teams) and holds the DAST configuration.

## Stages (shift-left order)

| Stage | Tool | Gate | In repo CI? |
|-------|------|------|-------------|
| Secrets | **gitleaks** | fail on any finding | ✅ + pre-commit |
| SAST | **semgrep** | fail on ERROR (`ci/semgrep.yml` + managed `p/ci`,`p/secrets`) | ✅ |
| IaC scan | **tfsec**, **checkov**, **trivy config** | fail on HIGH/CRIT | ✅ |
| Policy-as-code | **conftest/opa**, **kyverno test** | fail on policy violation | ✅ |
| K8s manifests | **kubeconform**, **kube-score** | fail on invalid / CRITICAL | ✅ |
| Mesh config | **istioctl validate** | fail on invalid | ✅ |
| Dependency / SCA | **trivy fs**, **osv-scanner** | fail on HIGH/CRIT vulns | ✅ |
| SBOM | **syft** | produce CycloneDX/SPDX artifact | ✅ (artifact) |
| Container image | **trivy image** | fail on HIGH/CRIT | 📄 documented* |
| Image signing | **cosign** (keyless/OIDC) | sign + attest SBOM | 📄 documented* |
| DAST | **OWASP ZAP baseline** | non-blocking, report | 📄 documented* |

\* Stages marked 📄 need a built image or a running target, which this
no-cloud/no-Docker reference repo doesn't produce. They are documented with
ready-to-use commands/config so they drop into a real service repo unchanged.

## Container image + signing (documented)

```bash
# Build, scan, SBOM, keyless-sign, attest — the production image stage:
docker build -t "$IMAGE" .
trivy image --severity HIGH,CRITICAL --exit-code 1 "$IMAGE"
syft "$IMAGE" -o cyclonedx-json > sbom.cdx.json

# Keyless cosign (no long-lived keys): identity is the GitHub Actions OIDC token,
# signature logged to the Rekor transparency log.
COSIGN_EXPERIMENTAL=1 cosign sign --yes "$IMAGE"
COSIGN_EXPERIMENTAL=1 cosign attest --yes --type cyclonedx --predicate sbom.cdx.json "$IMAGE"

# Verify (what the Kyverno verify-signed-images policy enforces at admission):
cosign verify "$IMAGE" \
  --certificate-identity-regexp 'https://github.com/nvimq/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

This closes the loop with `policy-as-code/kyverno/image-verification.yaml`:
CI signs keyless → Kyverno verifies the same identity at admission.

## DAST — OWASP ZAP baseline (this closes the DAST gap, honestly)

DAST needs a **running** target, so it cannot be a blocking gate in this static
repo. The honest, useful pattern:

- **Config is ready** (`ci/zap-baseline.conf`): passive spider + baseline checks,
  high-signal rules set to FAIL, noise IGNOREd. Safe (no active attack).
- **Target:** my self-hosted **OWASP Juice Shop** lab running on a phone/mini-PC,
  reachable over Tailscale. The scan runs from a runner joined to the tailnet.

Run it locally against the lab:

```bash
# Juice Shop reachable at http://juice.lab.ts.net:3000 over the tailnet
docker run --rm -v "$(pwd)/ci:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://juice.lab.ts.net:3000 \
  -c zap-baseline.conf -r zap-report.html
```

In a service repo this runs as a **non-blocking** nightly/post-deploy job against
staging, uploading the HTML report as an artifact — DAST where it belongs
(against a deployed app), not pretending to scan static YAML.

## Why one workflow

The owner runs close to the Actions-minute cap on another repo. Even though this
is a separate repo, the CI is kept to a single workflow with:
- `on: [push, pull_request]` only,
- `concurrency: { group: ..., cancel-in-progress: true }`,
- tool binaries pulled via lightweight setup actions / `brew`-equivalent installs,
- no matrix fan-out.
