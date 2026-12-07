# DevSecOps reference project — local verification entrypoints.
# `make test` runs every scanner + policy test green (incl. should-fail fixtures
# failing correctly and the insecure IaC example being flagged).
# `make verify` is CI parity (lint + test).

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help
export PATH := /opt/homebrew/bin:$(PATH)

TF_DIR := iac/terraform
OPA_DIR := policy-as-code/opa

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# --------------------------------------------------------------------------
.PHONY: lint
lint: fmt-check secrets sast ## Formatting checks + secrets + SAST

.PHONY: fmt-check
fmt-check: ## terraform fmt + opa fmt (check only)
	@echo "== terraform fmt =="
	terraform fmt -check -recursive $(TF_DIR)
	@echo "== opa fmt =="
	opa fmt --list --fail $(OPA_DIR)/policies $(OPA_DIR)/tests

.PHONY: fmt
fmt: ## Auto-format terraform + rego
	terraform fmt -recursive $(TF_DIR)
	opa fmt -w $(OPA_DIR)/policies $(OPA_DIR)/tests

# --------------------------------------------------------------------------
.PHONY: test
test: policy iac k8s istio ## Run all policy + IaC + k8s + mesh checks

# ---- policy-as-code ----
.PHONY: policy
policy: opa-test conftest kyverno-test ## OPA tests + conftest fixtures + kyverno tests

.PHONY: opa-test
opa-test: ## Rego unit tests
	@echo "== opa test =="
	opa test $(OPA_DIR)/policies $(OPA_DIR)/tests -v

.PHONY: conftest
conftest: ## conftest: pass fixture passes, fail fixture fails
	@echo "== conftest pass fixture (expect clean) =="
	conftest test $(OPA_DIR)/fixtures/pass/deployment.yaml -p $(OPA_DIR)/policies
	@echo "== conftest fail fixture (expect violations) =="
	@if conftest test $(OPA_DIR)/fixtures/fail/deployment.yaml -p $(OPA_DIR)/policies >/dev/null 2>&1; then \
	  echo "ERROR: fail fixture unexpectedly passed"; exit 1; \
	else echo "OK: fail fixture correctly produced violations"; fi

.PHONY: kyverno-test
kyverno-test: ## Kyverno declarative test suite
	@echo "== kyverno test =="
	cd policy-as-code/kyverno/tests && kyverno test .

# ---- IaC ----
.PHONY: iac
iac: tf-validate tf-scan iac-insecure ## terraform validate + scanners (secure clean, insecure flagged)

.PHONY: tf-validate
tf-validate: ## terraform fmt-check + init + validate (secure root)
	terraform fmt -check -recursive $(TF_DIR)
	cd $(TF_DIR)/secure && terraform init -backend=false -input=false >/dev/null && terraform validate

.PHONY: tf-scan
tf-scan: ## tfsec/checkov/trivy must be clean on secure modules
	@echo "== tfsec (0 HIGH/CRITICAL) =="
	tfsec $(TF_DIR)/secure --no-color -m HIGH
	@echo "== checkov (0 failed) =="
	checkov -d $(TF_DIR)/secure --compact --quiet
	@echo "== trivy config (0 misconfig) =="
	trivy config $(TF_DIR)/secure --severity HIGH,CRITICAL --exit-code 1 -q

.PHONY: iac-insecure
iac-insecure: ## Assert the insecure example IS flagged by all scanners
	bash scripts/assert-insecure-flagged.sh

# ---- kubernetes ----
.PHONY: k8s
k8s: ## kubeconform (schema) + kube-score (no CRITICAL)
	@echo "== kubeconform =="
	kubeconform -strict -summary -ignore-missing-schemas k8s/base k8s/policies
	@echo "== kube-score (fail on CRITICAL) =="
	@out=$$(kube-score score k8s/base/*.yaml k8s/policies/*.yaml 2>&1); \
	  echo "$$out" | grep -E '\[CRITICAL\]' && { echo "CRITICAL findings"; exit 1; } || echo "OK: no CRITICAL findings"

# ---- istio ----
.PHONY: istio
istio: ## istioctl validate (fallback: kubeconform) on mesh manifests
	@echo "== istioctl validate =="
	@if command -v istioctl >/dev/null 2>&1; then \
	  for f in istio/*.yaml; do istioctl validate -f "$$f"; done; \
	else \
	  echo "istioctl not found; falling back to kubeconform"; \
	  kubeconform -ignore-missing-schemas -summary istio; \
	fi

# --------------------------------------------------------------------------
.PHONY: secrets
secrets: ## gitleaks secret scan
	@echo "== gitleaks =="
	gitleaks dir . --no-banner

.PHONY: sast
sast: ## semgrep SAST with local ruleset
	@echo "== semgrep =="
	semgrep scan --config ci/semgrep.yml --error --quiet .

.PHONY: sca
sca: ## osv-scanner + trivy fs dependency scan
	@echo "== osv-scanner =="
	-osv-scanner scan --recursive . 2>/dev/null || true
	@echo "== trivy fs (HIGH/CRIT) =="
	trivy fs . --scanners vuln --severity HIGH,CRITICAL -q

.PHONY: sbom
sbom: ## Generate CycloneDX SBOM of the repo
	syft dir:. -o cyclonedx-json=sbom.cdx.json
	@echo "SBOM written to sbom.cdx.json"

# --------------------------------------------------------------------------
.PHONY: verify
verify: lint test ## CI parity: everything that CI runs

.PHONY: install-tools
install-tools: ## Install required CLIs via Homebrew
	brew install opa conftest tfsec checkov trivy kubeconform kube-score \
	  istioctl semgrep gitleaks osv-scanner syft cosign pre-commit kyverno terraform
