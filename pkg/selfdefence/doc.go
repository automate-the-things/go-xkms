// Package selfdefence is the device-independent core of the SPEC row
// hsm-self-defence (#2655): the two predetermined responses an HSM device
// applies to an incident, and the tenant-signed artefacts that choose and
// lift them.
//
// A response policy, an unlock statement and a custom script are
// tenant-signed artefacts. Verifier checks each signature against the
// trust-root store (RootSource, read on every check): the signer chains to a
// root filed under the configured purpose, its certificate names the
// code-signing extended key usage and its first OU is the tenant, and the
// signature verifies over SignedBytes: the artefact's kind, as a
// domain-separation prefix, then the payload, so a signature made for one
// kind never verifies as another.
//
// Guard holds the device's response state. Lockdown, the default, refuses
// key operations and unseal until an unlock signed by a quorum of distinct
// tenant signers; the lockdown is kept in the StateStore the caller passes
// in, so a restarted guard comes back locked down in the same episode. Key wipe is refused without a corroborating deterministic
// signal; the wipe itself is the KeyWiper the caller passes in, the backend
// that zeroizes the tenant's keys. Every decision goes to the AuditSink the
// caller passes in, the seam for the transparency-log append (#1601).
//
// Signal enforcement and policy selection happen on the device (trusted-imx95):
// the caller hands Guard the selected, verified policy and the incident's
// signals.
package selfdefence
