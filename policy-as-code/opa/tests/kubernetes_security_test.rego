package main

import rego.v1

# ---------------------------------------------------------------------------
# A fully compliant Deployment used as the baseline for "pass" assertions.
# ---------------------------------------------------------------------------

good_deployment := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"metadata": {"name": "payments-api", "labels": {
		"app.kubernetes.io/name": "payments-api",
		"app.kubernetes.io/part-of": "wallet",
		"owner": "payments-team",
	}},
	"spec": {"template": {"spec": {
		"securityContext": {"runAsNonRoot": true},
		"containers": [{
			"name": "api",
			"image": "registry.example.com/payments-api@sha256:abc123def4567890abc123def4567890abc123def4567890abc123def4567890",
			"securityContext": {
				"runAsNonRoot": true,
				"allowPrivilegeEscalation": false,
				"readOnlyRootFilesystem": true,
				"privileged": false,
				"capabilities": {"drop": ["ALL"]},
			},
			"resources": {
				"requests": {"cpu": "100m", "memory": "128Mi"},
				"limits": {"cpu": "500m", "memory": "256Mi"},
			},
		}],
	}}},
}

# Shallow-replace one container's top-level fields for failure cases
# (object.union deep-merges, which would silently keep the compliant values).
with_container(overrides) := out if {
	base := good_deployment.spec.template.spec.containers[0]
	kept := {k: v | some k, v in base; not k in object.keys(overrides)}
	merged := object.union(kept, overrides)
	out := json.patch(good_deployment, [{
		"op": "replace",
		"path": "/spec/template/spec/containers/0",
		"value": merged,
	}])
}

test_good_deployment_passes if {
	count(deny) == 0 with input as good_deployment
}

# ---------------------------------------------------------------------------
# 1. root containers
# ---------------------------------------------------------------------------

test_denies_missing_runasnonroot if {
	bad := with_container({"securityContext": {
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["ALL"]},
	}})

	# container-level runAsNonRoot removed, and pod-level too
	patched := json.patch(bad, [{"op": "remove", "path": "/spec/template/spec/securityContext"}])
	some msg in deny with input as patched
	contains(msg, "runAsNonRoot")
}

test_denies_runasuser_zero if {
	bad := with_container({"securityContext": {
		"runAsNonRoot": true,
		"runAsUser": 0,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["ALL"]},
	}})
	some msg in deny with input as bad
	contains(msg, "runAsUser=0")
}

# ---------------------------------------------------------------------------
# 2. resource requests / limits
# ---------------------------------------------------------------------------

test_denies_missing_limits if {
	bad := with_container({"resources": {"requests": {"cpu": "100m", "memory": "128Mi"}}})
	some msg in deny with input as bad
	contains(msg, "resources.limits")
}

test_denies_missing_requests if {
	bad := with_container({"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}}})
	some msg in deny with input as bad
	contains(msg, "resources.requests")
}

# ---------------------------------------------------------------------------
# 3. signed / digest-pinned image
# ---------------------------------------------------------------------------

test_denies_unpinned_image if {
	bad := with_container({"image": "registry.example.com/payments-api:1.2.3"})
	some msg in deny with input as bad
	contains(msg, "@sha256")
}

# ---------------------------------------------------------------------------
# 4. :latest tag
# ---------------------------------------------------------------------------

test_denies_latest_tag if {
	bad := with_container({"image": "registry.example.com/payments-api:latest"})
	some msg in deny with input as bad
	contains(msg, ":latest")
}

# ---------------------------------------------------------------------------
# 5. required labels
# ---------------------------------------------------------------------------

test_denies_missing_owner_label if {
	bad := json.patch(good_deployment, [{
		"op": "remove",
		"path": "/metadata/labels/owner",
	}])
	some msg in deny with input as bad
	contains(msg, "owner")
}

# ---------------------------------------------------------------------------
# 6. hardening extras
# ---------------------------------------------------------------------------

test_denies_privileged if {
	bad := with_container({"securityContext": {
		"runAsNonRoot": true,
		"privileged": true,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["ALL"]},
	}})
	some msg in deny with input as bad
	contains(msg, "privileged")
}

test_denies_privilege_escalation if {
	bad := with_container({"securityContext": {
		"runAsNonRoot": true,
		"allowPrivilegeEscalation": true,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["ALL"]},
	}})
	some msg in deny with input as bad
	contains(msg, "allowPrivilegeEscalation")
}

test_denies_writable_rootfs if {
	bad := with_container({"securityContext": {
		"runAsNonRoot": true,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": false,
		"capabilities": {"drop": ["ALL"]},
	}})
	some msg in deny with input as bad
	contains(msg, "readOnlyRootFilesystem")
}

test_denies_caps_not_dropped if {
	bad := with_container({"securityContext": {
		"runAsNonRoot": true,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["NET_RAW"]},
	}})
	some msg in deny with input as bad
	contains(msg, "drop ALL")
}
