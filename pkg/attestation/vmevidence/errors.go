package vmevidence

import "errors"

// Every refusal of Verify wraps exactly one of these sentinels.
var (
	// ErrUnknownFormat reports evidence whose Format the verifier does not
	// read.
	ErrUnknownFormat = errors.New("vmevidence: unknown evidence format")

	// ErrMalformedEvidence reports a report or quote that does not parse:
	// its length, version or signature algorithm.
	ErrMalformedEvidence = errors.New("vmevidence: malformed evidence")

	// ErrChain reports a certificate chain with no path to a vm-vendor root
	// of the trust-root store, a chain that does not parse, or a store
	// error (the verifier fails closed).
	ErrChain = errors.New("vmevidence: certificate chain does not reach a vm-vendor root")

	// ErrEvidenceSignature reports evidence that is unsigned, signed by a
	// key kind the verifier does not accept, or whose signature does not
	// verify under the chain's leaf.
	ErrEvidenceSignature = errors.New("vmevidence: evidence signature does not verify")

	// ErrBinding reports a leaf certificate that does not belong to the
	// evidence: another chip, another TCB, or another signing key kind.
	ErrBinding = errors.New("vmevidence: leaf certificate does not match the evidence")

	// ErrQEIdentity reports a TDX quote whose PCK-signed QE report is not
	// from Intel's TD Quoting Enclave: another MRSIGNER or ISVPRODID, or a
	// debug QE.
	ErrQEIdentity = errors.New("vmevidence: QE report is not from Intel's TD Quoting Enclave")

	// ErrNonceMismatch reports evidence over another nonce.
	ErrNonceMismatch = errors.New("vmevidence: evidence is not over the nonce")
)
