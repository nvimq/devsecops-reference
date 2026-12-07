# METADATA
# title: Kubernetes workload security baseline
# description: >
#   Admission-style guardrails for Pod-spec workloads, authored in Rego so the
#   same intent can be enforced with OPA/Gatekeeper or conftest in CI. Mirrors
#   the Kyverno ClusterPolicies under ../../kyverno.
# scope: package
package main

import rego.v1

# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------

# Kinds that embed a Pod template at .spec.template.spec
workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "Pod"}

# Normalise the pod spec regardless of the enclosing workload kind.
pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.template.spec if input.kind != "Pod"

# All containers (regular + init + ephemeral) from the resolved pod spec.
all_containers contains c if {
	some c in object.get(pod_spec, "containers", [])
}

all_containers contains c if {
	some c in object.get(pod_spec, "initContainers", [])
}

all_containers contains c if {
	some c in object.get(pod_spec, "ephemeralContainers", [])
}

is_workload if input.kind in workload_kinds

# ---------------------------------------------------------------------------
# 1. Deny containers that may run as root
# ---------------------------------------------------------------------------

# runAsNonRoot must be true at pod OR container level for every container.
container_runs_as_nonroot(c) if c.securityContext.runAsNonRoot == true

container_runs_as_nonroot(_) if pod_spec.securityContext.runAsNonRoot == true

deny contains msg if {
	is_workload
	some c in all_containers
	not container_runs_as_nonroot(c)
	msg := sprintf("container '%s' must set securityContext.runAsNonRoot=true (deny root)", [c.name])
}

# Explicitly block runAsUser 0 even if runAsNonRoot is missing/confused.
deny contains msg if {
	is_workload
	some c in all_containers
	c.securityContext.runAsUser == 0
	msg := sprintf("container '%s' must not set runAsUser=0 (root)", [c.name])
}

# ---------------------------------------------------------------------------
# 2. Require CPU + memory requests and limits on every container
# ---------------------------------------------------------------------------

deny contains msg if {
	is_workload
	some c in all_containers
	some resource in {"cpu", "memory"}
	not c.resources.limits[resource]
	msg := sprintf("container '%s' must define resources.limits.%s", [c.name, resource])
}

deny contains msg if {
	is_workload
	some c in all_containers
	some resource in {"cpu", "memory"}
	not c.resources.requests[resource]
	msg := sprintf("container '%s' must define resources.requests.%s", [c.name, resource])
}

# ---------------------------------------------------------------------------
# 3. Require signed / digest-pinned images
#    Static proxy for signature verification: image MUST be pinned by @sha256
#    digest. Signature verification itself is enforced at admission by the
#    cosign-backed Kyverno verifyImages policy (see ../../kyverno).
# ---------------------------------------------------------------------------

deny contains msg if {
	is_workload
	some c in all_containers
	not contains(c.image, "@sha256:")
	msg := sprintf("container '%s' image '%s' must be pinned by @sha256 digest (signed-image requirement)", [c.name, c.image])
}

# ---------------------------------------------------------------------------
# 4. Disallow the :latest tag (and untagged images)
# ---------------------------------------------------------------------------

image_ref_tag(image) := tag if {
	not contains(image, "@sha256:")
	parts := split(image, ":")
	count(parts) > 1
	tag := parts[count(parts) - 1]
}

deny contains msg if {
	is_workload
	some c in all_containers
	image_ref_tag(c.image) == "latest"
	msg := sprintf("container '%s' must not use the ':latest' tag", [c.name])
}

# ---------------------------------------------------------------------------
# 5. Enforce required labels (organisation + ownership metadata)
# ---------------------------------------------------------------------------

required_labels := {"app.kubernetes.io/name", "app.kubernetes.io/part-of", "owner"}

deny contains msg if {
	is_workload
	some label in required_labels
	not object.get(input.metadata, ["labels", label], false)
	msg := sprintf("metadata.labels must include '%s'", [label])
}

# ---------------------------------------------------------------------------
# 6. Hardening extras shared with the Kyverno policies
# ---------------------------------------------------------------------------

deny contains msg if {
	is_workload
	some c in all_containers
	c.securityContext.privileged == true
	msg := sprintf("container '%s' must not run privileged", [c.name])
}

deny contains msg if {
	is_workload
	some c in all_containers
	c.securityContext.allowPrivilegeEscalation != false
	msg := sprintf("container '%s' must set allowPrivilegeEscalation=false", [c.name])
}

deny contains msg if {
	is_workload
	some c in all_containers
	not c.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("container '%s' must set readOnlyRootFilesystem=true", [c.name])
}

deny contains msg if {
	is_workload
	some c in all_containers
	not drops_all_caps(c)
	msg := sprintf("container '%s' must drop ALL capabilities", [c.name])
}

drops_all_caps(c) if {
	some cap in c.securityContext.capabilities.drop
	cap == "ALL"
}
