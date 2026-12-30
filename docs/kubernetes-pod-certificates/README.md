# Kubernetes pod certificates

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

On a tenant's Kubernetes cluster the kubelet generates a key for a Pod and asks a named signer for its certificate. go-xkms is that signer for the tenant's signer name and issues the same x509-SVID a native unit of the service gets, on the same evidence condition. A relying party therefore sees one workload identity whichever way the workload was deployed. It is compiled only under the shared build tag `kubernetes`, off by default.

## Acceptance

Behind the `kubernetes` build tag. go-xkms is an outside signer of the Kubernetes pod-certificate API: a Pod's certificate request under the tenant's signer name is answered with the x509-SVID the unit model issues for that service, on the evidence condition of `attested-workload-identity`, for the key the kubelet generated on the node. It is the Pod identity path on the minors that serve the stable pod-certificate API (1.37 and later); on an older supported minor the node agent delivers the same certificate at the same path. Names, profile and paths are [attested-workload-identity/engineering.md](../attested-workload-identity/engineering.md). Acceptance: a Pod and a native unit of one service present certificates with the same SPIFFE ID, and a Pod on a node whose attestation result is not affirming gets none.

## Planned, and what is on main

The feature is planned: the sections above are the target. No part of the signer is on main yet.
