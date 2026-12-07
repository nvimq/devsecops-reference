#!/usr/bin/env bash
# Proves the IaC scanners actually detect problems: the insecure-example MUST
# produce findings. If any scanner reports it clean, that's a regression and we
# fail. Mirror image of the "secure modules are clean" checks in the Makefile.
set -uo pipefail

DIR="iac/terraform/insecure-example"
fail=0

echo ">> tfsec must flag ${DIR}"
if tfsec "${DIR}" --no-color -s >/dev/null 2>&1; then
  : # tfsec with -s (soft-fail) always exits 0; count findings instead
fi
tfsec_hits=$(tfsec "${DIR}" --no-color --format json 2>/dev/null | grep -c '"rule_id"')
echo "   tfsec findings: ${tfsec_hits}"
[ "${tfsec_hits}" -ge 1 ] || { echo "   !! tfsec found nothing in insecure-example"; fail=1; }

echo ">> checkov must flag ${DIR}"
if checkov -d "${DIR}" --compact --quiet >/dev/null 2>&1; then
  echo "   !! checkov reported insecure-example clean"; fail=1
else
  echo "   checkov reported failures (expected)"
fi

echo ">> trivy config must flag ${DIR}"
if trivy config "${DIR}" --severity HIGH,CRITICAL --exit-code 1 -q >/dev/null 2>&1; then
  echo "   !! trivy found no HIGH/CRITICAL in insecure-example"; fail=1
else
  echo "   trivy reported HIGH/CRITICAL (expected)"
fi

if [ "${fail}" -ne 0 ]; then
  echo "FAIL: insecure-example was not flagged as expected"
  exit 1
fi
echo "OK: insecure-example flagged by tfsec + checkov + trivy"
