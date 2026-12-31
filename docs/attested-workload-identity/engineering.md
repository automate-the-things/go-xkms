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
| `tp-attestationEvidence` extension | The identifier of the attestation result the issuance used, the digest of the values of the registers its measurement log covers, and the appraisal time (`AttestationEvidence`, `pkg/ca/attestation_evidence.go`) |
| Validity | 1 hour by default; a request may ask for up to 24 hours; anything longer is refused |

## 3. Issuance condition

An order or `SignCSR` for kind `svc` under this row carries two fields (**new**), always together: the identifier of the requesting node's attestation result (`attestation_result`) and the instance's value in the measurement log of that result (`log_value`). An entry's value is what that entry alone leaves in its register at the register's reset value; it is also the form in which a signed set lists it. go-xkms knows a log entry and a signed set, not what was started. It issues only when all hold:

1. The caller is the node the result belongs to, proven by its connection and never by a field of the request, and the existing tenant checks of `workload-identity` pass. The node may be enrolled in another tenant than the one the SPIFFE ID names: one node serves several tenants.
2. The result is the node's current one, affirming and inside its validity at the moment of issue ([attested-key-release/engineering.md](../attested-key-release/engineering.md), section 7). A newer result of the node, affirming or not, a hold on the node or the revocation of its identity ends that. The store of results (`Results`) answers only for the node's current result; for an identifier that is not, or is no longer, that one it returns `ErrResultNotFound` (**new**).
3. The evidence of the result is no older than half of the lifetime asked for, counted from the time the server received it: 30 minutes for a certificate of one hour, 10 minutes for one of twenty minutes, 12 hours for one of 24 hours. The end of the result's validity holds beside it, and the earlier of the two decides. Both are judged by one clock reading, made after the result and the signed set were read for the last time, so evidence that grows too old during the decision grounds no certificate.
4. The value is an entry of the result's measurement log that is both proven (the log replays to the quoted register) and listed (the signed set the entry names lists the value).
5. The set that entry names belongs to the tenant the SPIFFE ID names (the entry's `set_owner`), and at the moment of issue it still lists the value on that register for the named service. A value withdrawn since the result gets no certificate.

The stores are read in the order result, signed set, result, signed set, result, signed set. The second read of the result must still hold the entry the set approved, and the set is then asked about that entry twice, with the last read of the result between. The two stores share no revision, so no order of reads shows both as they are when the grant is given. The moment of issue in conditions 2 and 5 is therefore one moment between the set's second-last answer and the last read of the result: at it the result was the caller's current one, affirming and with the approved entry, and the set listed the value for the service. Each store said so before that moment and again after it. The last read must give the same result as the second: the same standing, registers, approved entry and times (evidence, appraisal, end of validity). Any difference is a refusal, and the stores are not asked again. A change made and undone between two answers of its store is not seen.

A release that is withdrawn while any read of the result is pending, or a result that is replaced or loses its standing before its last read, therefore grounds no certificate. A result that is replaced only while the set gives its last answer is replaced after the moment of issue; the next decision sees it. One store has 10 seconds for one answer, and the last four answers have 10 seconds together, measured by the process and not by the clock that judges the result, so the moment of issue is at most 10 seconds before the grant. An answer that comes past either limit, or after the request's own context has ended, is not used, whether it approves or refuses: the request is refused with `ErrAppraisalUnavailable` and the cause of the context. A store must return when its context is done.

**Where the set names the service.** The reference value that lists the value names the service, `<name>.<namespace>`, as the model of its CoRIM environment (`class.model`; `Environment.Model` in `pkg/attestation/refvalue`), compared byte for byte. The name a set is stored under says nothing about the service, because whoever may store a set chooses it. The Verifier matches register values without reading the model, so the name changes no appraisal of a register. Two rules follow for whoever writes such a set:

- The environment has no class index. With an index the reference value is a boot component and lists no register value.
- A set that names more than one service holds no file entries of the operating system. Beside register values of two environments the Verifier leaves a file policy unevaluated (`ErrFilePolicyUnbound`).

A tenant setting (**new**) requires the condition. With it set, a request without the two fields, or failing any check, is refused and nothing is issued on the account's tenant binding or the `certs:issue_service` permission alone. A request that carries the fields is judged whether or not the setting is on, and one field without the other is refused either way.

| Refusal | Typed error (**new**) | ACME problem |
|---|---|---|
| The tenant requires the condition and the request carries neither field, or a request carries one field without the other | `ErrSVIDAttestationRequired` | `unauthorized` |
| The result is unknown, not the caller's or no longer the caller's current one, not affirming, outside its validity, or from evidence older than half of the lifetime asked for | `ErrSVIDAttestationNotAffirming` | `unauthorized` |
| The log value is not a proven and listed entry of the result's log | `ErrSVIDLogValueAbsent` | `unauthorized` |
| No set of the tenant that such an entry names lists the value for that service: the set is another tenant's, names no service or another one, or no longer lists the value | `ErrSVIDReleaseNotSigned` | `unauthorized` |

A refusal says which condition failed and nothing of another tenant or node. A result that is unknown, another tenant's, another node's or no longer the node's current one gets one answer, the same in type and in text. Age is judged last. Where it is all that is wrong, with the caller's own result, its log value and the signed set otherwise good, the refusal is also `ErrSVIDEvidenceTooOld` (**new**): the node runs a new attestation round and asks again with the new result. When the result or the set cannot be read in time, or no store of them is configured, the request is refused with `ErrAppraisalUnavailable` and nothing is issued. A signed set that cannot be read is reported that way with its own cause, also when the result read after it is superseded, on hold, without the entry or unreadable.

The library has two more refusals: `ErrSVIDLifetimeInvalid` for a negative lifetime or one over 24 hours, and `ErrAppraisalUnavailable` when the result or the release signature cannot be read. A request that carries both fields is judged whether or not the tenant requires the condition.

The errors of `workload-identity` (identifier, kind, tenant binding, tenant CA) are unchanged.

## 4. Lifetime, renewal and rotation

- The holder renews when half of the certificate's lifetime has passed, with a new key pair. A private key is never reused across certificates.
- Every renewal is a new issuance under section 3 with the node's current result. Evidence may be no older than half of the lifetime, and a renewal is due at half of the lifetime, so the evidence that grounded a certificate is too old for a renewal of the same lifetime made after that point: each such renewal needs a new attestation round.
- A node whose result has stopped being affirming gets no renewal, and neither does an instance whose value its set no longer lists. Their certificates lapse within one lifetime.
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
| Pod, Kubernetes minor with the stable pod-certificate API | The kubelet | The kubelet, as a pod-certificate request under the tenant's signer name; go-xkms answers it (`kubernetes-pod-certificates`) and applies section 3 with the node's result and the Pod's log value, both supplied by the node agent | The kubelet, through a projected volume mounted at the directory above with the three file names above |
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
