# Istio: mTLS + Zero-Trust Authorization

Real Istio security manifests for the `wallet` service mesh, built around three
layers of defense and validated offline with `istioctl validate`.

```
istio/
├── peer-authentication.yaml     # STRICT mTLS (service-to-service)
├── request-authentication.yaml  # JWT validation (end-user / caller identity)
└── authorization-policy.yaml    # deny-by-default + explicit SPIFFE allows
```

> Honesty note: on my CV, service mesh was a thin line. These are **real,
> `istioctl validate`-clean manifests** I wrote to make that claim concrete —
> reference-grade, not yet operated at scale in prod.

## The three layers

1. **PeerAuthentication `STRICT`** — every workload-to-workload call must use
   mutual TLS. Plaintext is rejected at the sidecar. This is *transport* identity.
2. **RequestAuthentication (JWT)** — validates the IdP-issued bearer token
   (issuer, JWKS, audience). It only *validates* a presented token; it does not
   require one on its own.
3. **AuthorizationPolicy (deny-by-default)** — an empty-spec `ALLOW` policy denies
   everything; explicit policies then allow only named **mTLS SPIFFE principals**
   (`cluster.local/ns/<ns>/sa/<sa>`) on specific methods/paths, gated on JWT
   claims (`iss`, `aud`). Requiring a claim here is what forces a valid token.

Together: *who you are on the wire* (mTLS) **and** *who you are as a caller/user*
(JWT) **and** *what you're allowed to do* (authz) — zero-trust east-west.

## Verify locally

```bash
istioctl validate -f istio/peer-authentication.yaml
istioctl validate -f istio/request-authentication.yaml
istioctl validate -f istio/authorization-policy.yaml
```

All three report `is valid`. Wired into `make test`. (If `istioctl` is absent,
the Makefile falls back to `kubeconform -ignore-missing-schemas`, since these are
CRDs.)

## PERMISSIVE → STRICT migration runbook

Flipping mTLS to STRICT in one step breaks any workload still sending plaintext
(jobs, legacy clients, probes hitting the pod IP). The safe sequence:

1. **Baseline PERMISSIVE.** Set `PeerAuthentication.mtls.mode: PERMISSIVE` mesh-
   or namespace-wide. Sidecars accept both mTLS and plaintext — nothing breaks.
2. **Inject sidecars everywhere.** Confirm every pod in scope has the proxy
   (`istioctl proxy-status`); a workload with no sidecar can never speak mTLS.
3. **Observe.** Use telemetry (`istio_requests_total{connection_security_policy}`)
   or `istioctl x describe pod` to find any remaining **plaintext** flows and fix
   the clients.
4. **Tighten per workload, then per namespace.** Apply STRICT with a
   `selector` on already-clean workloads first; roll outward as each goes 100% mTLS.
5. **Flip namespace STRICT** (this repo's end-state) once telemetry shows zero
   plaintext. Keep PERMISSIVE at mesh root only for narrow, documented exceptions.
6. **Layer authz last.** Add the deny-by-default `AuthorizationPolicy` only after
   STRICT is stable, so you debug transport and authorization separately.

Rollback is a one-line revert to PERMISSIVE — keep it in a fast-revert PR.

## Gap mapping

Closes the Istio/service-mesh JD gap with concrete, validated manifests:
STRICT mTLS, JWT request auth, and SPIFFE-principal deny-by-default authorization,
plus a real migration runbook.
