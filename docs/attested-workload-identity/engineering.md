# Workload identity contract

> **Status: NORMATIVE** · Scope: go-xkms, and every issuer or consumer of a unit identity in go-quicbaas and go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The contract of SPEC row `attested-workload-identity`: the one identity a workload has, whichever way it was deployed. The SPIFFE grammar, the `x509-svid` profile and ACME issuance are specified in [workload-identity/engineering.md](../workload-identity/engineering.md) and are not repeated here; this page adds the name form for services, the evidence condition, lifetime and rotation, delivery into a unit, and the Kubernetes paths. Identifiers marked **new** are defined by this row.

What is built today: the name form, the condition of section 3 and the lifetime rule, as the library `pkg/workloadidentity` (`ServiceID`, `ParseService`, `Gate`). Its caller supplies the attestation results (`Results`), the release signatures (`Releases`) and whether the tenant requires the condition (`Request.Required`). Nothing outside the package calls it yet: no order or `SignCSR` request carries the two fields, no tenant setting exists, and go-xkms has no code for the delivery of section 5. The token signer of section 7 is the library `pkg/kubernetes/tokensigner`; no command serves it yet.

## 1. Name

`spiffe://<tenant>/svc/<name>.<namespace>`

| Part | Rule |
|---|---|
| `<tenant>` | The tenant, which is the SPIFFE trust domain (lowercase letters, digits, `.`, `-`, `_`) |
| kind | `svc` |
| `<name>` | A DNS label (lowercase letters, digits, `-`; at most 63 bytes; starts and ends with a letter or digit). For a native unit it is the service's name; for a Pod it is the Pod's service account name |
| `<namespace>` | A DNS label; `default` when the descriptor names none. For a Pod it is the Kubernetes namespace |

`<name>.<namespace>` is one path segment, so the grammar of `pkg/spiffe` is unchanged. Every instance of a service carries the same SPIFFE ID; an instance is told apart by its certificate serial and by the attestation result its certificate names. A native service and a Pod have the same identity exactly when the service name equals the service account name in the same namespace.

## 2. Certificate

The `x509-svid` profile (`NewX509SVIDProfile`, `pkg/ca/profile_ipsec_svid.go`).

| Field | Value |
|---|---|
| Subject | No common name; `OU[0]` is the tenant |
| Subject alternative name | Exactly one URI, the SPIFFE ID; no DNS, IP or email name. The profile refuses IP and email names; it allows DNS names, which this contract does not use |
| Basic constraints | Present, not a CA |
| Key usage | Critical; digital signature (and key encipherment for an RSA key); never certificate or CRL signing |
| Extended key usage | Server authentication and client authentication |
| Subject key | Negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)) within the profile's key policy (`ECDSA` on `P-256`, `P-384` or `P-521`, `Ed25519`, `RSA` of 2048 bits or more); default: `ECDSA` on `P-256` |
| Signature | The tenant CA's signature algorithm, within the tenant's policy; a hybrid certificate carries an alternative post-quantum signature when the tenant's policy requires one and the CA can issue it |
| Issuer | The tenant's own CA, a subordinate whose URI name constraint is the tenant's trust domain |
| `tp-attestationEvidence` extension | The identifier of the attestation result the issuance used, the digest of the launch-register values in that result, and the appraisal time (`AttestationEvidence`, `pkg/ca/attestation_evidence.go`) |
| Validity | 1 hour by default; a request may ask for up to 24 hours; anything longer is refused |

## 3. Issuance condition

An order or `SignCSR` for kind `svc` under this row carries (**new**) the identifier of the requesting node's attestation result and the launch-measurement digest of the instance. go-xkms finalizes only when all hold:

1. The caller's mTLS identity is the node the result belongs to, and the existing tenant checks of `workload-identity` pass.
2. The result is affirming and inside its validity (the evidence and key-release protocol, [attested-key-release/engineering.md](../attested-key-release/engineering.md), section 7).
3. The measurement log of that result holds the digest as a launch entry.
4. The digest is a launch measurement the tenant's release signing key signed for a release of the named service.

A tenant setting (**new**) requires the condition. With it set, an order without the two fields, or failing any check, is refused and nothing is issued on the account's tenant binding or the `certs:issue_service` permission alone.

| Refusal | Typed error (**new**) | ACME problem |
|---|---|---|
| The tenant requires the condition and the request carries no result, or the request carries only one of the two fields | `ErrSVIDAttestationRequired` | `unauthorized` |
| The result is not the caller's, not affirming or outside its validity | `ErrSVIDAttestationNotAffirming` | `unauthorized` |
| The launch measurement is not in the result's log | `ErrSVIDLaunchMeasurementAbsent` | `unauthorized` |
| The launch measurement is not signed for a release of that service | `ErrSVIDReleaseNotSigned` | `unauthorized` |

The library has two more refusals: `ErrSVIDLifetimeInvalid` for a negative lifetime or one over 24 hours, and `ErrAppraisalUnavailable` when the result or the release signature cannot be read. A request that carries both fields is judged whether or not the tenant requires the condition.

The errors of `workload-identity` (identifier, kind, tenant binding, tenant CA) are unchanged.

## 4. Lifetime, renewal and rotation

- The holder renews when half of the certificate's lifetime has passed, with a new key pair. A private key is never reused across certificates.
- Every renewal is a new issuance under section 3 with the node's current result; a node whose result has stopped being affirming gets no renewal, and its units' certificates lapse within one lifetime.
- There is no revocation step for a unit certificate in normal operation: the lifetime is the bound. Revoking a node's identity stops renewal for every unit on it.
- A rotation of the tenant CA publishes the new CA in the trust bundle before any certificate is issued under it, and the old CA stays in the bundle until the last certificate under it has expired.

## 5. Delivery into a unit

The identity is three files in one read-only, memory-backed directory, the same for a native unit and a Pod:

`/var/run/secrets/workload-identity/`

| File | Content |
|---|---|
| `svid.pem` | The certificate, then its intermediates, PEM |
| `svid.key` | The private key, PKCS#8 PEM, mode 0400, owned by the unit's user |
| `bundle.pem` | The tenant's trust bundle, PEM |

The directory and file names are an interface, not a cryptographic parameter, and are not negotiated. The directory layout is version 1 of this contract; a change of path or file name is a new contract version, and both layouts are written for one deprecation period. The certificate's format is the `x509-svid` profile, versioned by its profile name. Files are replaced atomically on renewal; a workload re-reads them when they change. No environment variable carries key material.

| Path | Who generates the key | Who requests | Who writes the files |
|---|---|---|---|
| Native unit | The node agent, in a go-enclave handle, per instance | The node agent, through go-quicbaas's re-export of go-xkms | The node agent, into the unit's sandbox before the first container starts |
| Pod, Kubernetes minor with the stable pod-certificate API | The kubelet | The kubelet, as a pod-certificate request under the tenant's signer name; go-xkms answers it (`kubernetes-pod-certificates`) and applies section 3 with the node's result and the Pod's launch measurement supplied by the node agent | The kubelet, through a projected volume mounted at the directory above with the three file names above |
| Pod, older supported minor | The node agent | The node agent, as for a native unit | The node agent, through the runtime's mount for that sandbox |

A native unit whose contract has it make its own key gets no key file: it hands the node agent a certificate request, the agent sends that request in `SignCSR` under section 3, and the certificate and the trust bundle go back to the unit, whose key never leaves it. Which units do so is the composing layer's to say; go-quicbaas has it for a plugin instance (go-quicbaas `docs/plugin-host/engineering.md` §3).

The signer name for pod certificates is a domain-prefixed name of the tenant; names under `kubernetes.io/` are reserved by Kubernetes and never used.

## 6. Trust bundle

A tenant's bundle is its own CA. A relying party verifies a peer's certificate against the bundle of the tenant it expects and reads the SPIFFE ID from the one URI name; a certificate of another tenant does not chain. Calls between tenants need explicit federation of bundles and are refused without it.

## 7. The Kubernetes service-account token

A Pod also gets the Kubernetes projected service-account token for its cluster's API server, signed in go-xkms (`kubernetes-token-signer`). Its subject, `system:serviceaccount:<namespace>:<name>`, names the same service as the certificate. The token authenticates to the Kubernetes API and to verifiers of that cluster's issuer; the certificate is the identity for workload-to-workload mutual TLS, for network policy and for key release. Neither is derived from the other, and a relying party that accepts both maps the token's namespace and name to the SPIFFE ID of section 1.

## 8. What this does not do

- It does not serve the SPIFFE Workload API socket.
- It does not issue an identity to a unit on a node with no affirming result when the tenant requires the condition, by any path.
- It does not give a Pod an IP or DNS name in its certificate; serving certificates for Kubernetes components are `kubernetes-pki`.

## attested-workload-identity

The detail behind the `attested-workload-identity` row of [SPEC.md](../SPEC.md).

- Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: an `ECDSA` key on `P-256`.
- The certificate's public key digest is listed in the service's manifest head, and the `tp-attestationEvidence` extension cites the head digest beside the result identifier.
