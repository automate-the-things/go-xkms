# Kubernetes pod certificates

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

On a tenant's Kubernetes cluster the kubelet generates a key for a Pod and asks a named signer for its certificate. go-xkms is that signer for the tenant's signer name and issues the same x509-SVID a native unit of the service gets, on the same evidence condition. A relying party therefore sees one workload identity whichever way the workload was deployed. It is compiled only under the shared build tag `kubernetes`, off by default.

## Acceptance

Behind the `kubernetes` build tag. go-xkms is an outside signer of the Kubernetes pod-certificate API: a Pod's certificate request under the tenant's signer name is answered with the x509-SVID the unit model issues for that service, on the evidence condition of `attested-workload-identity`, for the key the kubelet generated on the node. It is the Pod identity path on the minors that serve the stable pod-certificate API (1.37 and later); on an older supported minor the node agent delivers the same certificate at the same path. Names, profile and paths are [attested-workload-identity/engineering.md](../attested-workload-identity/engineering.md). Acceptance: a Pod and a native unit of one service present certificates with the same SPIFFE ID, and a Pod on a node whose attestation result is not affirming gets none.

## Planned, and what is on main

The feature is planned: the sections above are the target. On main today:

- `pkg/kubernetes/podcertificate` (tag `kubernetes`) reads a `certificates.k8s.io/v1` `PodCertificateRequest`. `Map` takes the tenant and the request and returns the SPIFFE ID of the service, the Pod's UID, the node's name and UID, the requested key and the request's bound on the lifetime.
  - The signer name is `<tenant>/pod`. A request of any other signer name is `ErrNotOurs` and is left untouched. So is every name that begins with `kubernetes.io`, which the API reserves: a tenant such as `kubernetes.io.example` gets no mapping.
  - An empty namespace, Pod name, Pod UID, service account UID, node name or node UID is `ErrFieldMissing`, with the field's name.
  - The identity comes from the Pod's service account and namespace, as for a native service of that name. Both must be DNS labels: a service account name with a dot is refused. Names inside the stub PKCS#10 request are ignored.
  - The key must fit the key policy of the `x509-svid` profile, and the stub request must be signed by it. The kubelet can also make ML-DSA keys; the profile does not certify them, so they are refused.

Not built yet: the signer that watches a cluster and answers its requests, the evidence condition for a Pod, the issuance, and the trust bundle. Nothing calls `Map` yet.
