# Attested cluster join

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A clustered go-xkms node gets its Raft node certificate through ACME enrolment. This row adds appraisal to that step: the joiner's evidence is appraised against the tenant's reference values before the certificate is issued, and a seal strategy named `attested` obtains the node's barrier key through attested-key-release. Each node keeps its own barrier; nothing is handed from a live member to a joiner. With every member down, the tenant's custodian quorum opens members until a quorum stands, and the rest open by release; there is no provider recovery key. It does not change the attested-caller gate, which gates RBAC permissions after authentication.

## What is built

The ACME enrolment is built: in a cluster with `cluster.raft_enrollment`, the first node issues its own Raft certificate from the TrustedCA, and a joining node enrols a TPM-attested node key at the ACME directory of an existing node (`pkg/server/qrdb_node_cluster_acme.go`). A cluster may use operator-supplied PEM files (`cluster.raft_tls`) instead. The appraisal step and the `attested` seal strategy of this row are not built yet. The acceptance below is the target.

## Acceptance

A node certificate for a clustered node is issued only after the joiner's evidence (a TPM quote with its event log, or a confidential-VM report) is appraised against the tenant's reference values; possession of an enrolled TPM and a listed address is not sufficient when the tenant requires appraisal. A seal strategy `attested` unseals the node's barrier with a key from `attested-key-release`, so a replacement node of a signed image recovers with no operator secret, and no barrier key passes from one node to another. Seams: consumes go-qrdb's seal-strategy registry, its join-attestation gate (`ephemeral-replica-join`) and `attested-connection`, `attestation-verifier`, `reference-value-sets` and `confidential-vm-appraisal`.
