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

// Every refusal of an appraisal wraps one of Verify's sentinels or exactly
// one of these.
var (
	// ErrReference reports reference values that would accept every
	// evidence (no reference values named, no signed TCB minimum, a value of
	// the wrong size), or stored reference values that name no launch
	// measurement, cannot be read or are missing.
	ErrReference = errors.New("vmevidence: reference values name nothing to appraise against")

	// ErrDebugPolicy reports a guest whose policy allows debugging: an SNP
	// guest policy with DEBUG set, or a TD whose TDATTRIBUTES set DEBUG.
	ErrDebugPolicy = errors.New("vmevidence: guest policy allows debugging")

	// ErrVMPL reports evidence requested from another privilege level than
	// the reference values name.
	ErrVMPL = errors.New("vmevidence: evidence is from another VMPL")

	// ErrTCBBelowFloor reports a reported TCB below the reference floor: a
	// rolled-back platform.
	ErrTCBBelowFloor = errors.New("vmevidence: TCB below the floor")

	// ErrMeasurement reports a launch measurement the reference values do
	// not name.
	ErrMeasurement = errors.New("vmevidence: launch measurement not in the reference values")

	// ErrReferenceSigner reports reference values no current reference
	// signer of the tenant signed: an unapproved image, a withdrawn or
	// absent signer, a tampered or expired CoRIM.
	ErrReferenceSigner = errors.New("vmevidence: reference values not signed by a current reference signer")

	// ErrCollateral reports revocation collateral the tenant's cache does
	// not hold, cannot be read, does not parse, is not signed by its
	// issuer in the chain, is not current, or is not a complete list.
	ErrCollateral = errors.New("vmevidence: revocation collateral missing, stale or unauthenticated")

	// ErrRevoked reports a signing chain with a certificate on its
	// issuer's revocation list.
	ErrRevoked = errors.New("vmevidence: signing chain revoked")

	// ErrUnbound reports an appraisal asked with no challenge, protocol or
	// recipient key for the REPORT_DATA to bind.
	ErrUnbound = errors.New("vmevidence: nothing to bind the report data to")

	// ErrHostData reports HOST_DATA other than the reference values name.
	ErrHostData = errors.New("vmevidence: host data does not match")

	// ErrRuntimeRegister reports a TD runtime measurement register (RTMR)
	// other than the value the reference values name for it.
	ErrRuntimeRegister = errors.New("vmevidence: runtime measurement register does not match")

	// ErrConfigID reports a TD MRCONFIGID other than the reference values
	// name.
	ErrConfigID = errors.New("vmevidence: MRCONFIGID does not match")

	// ErrInstance means the only reference values stating the report's
	// launch measurement are scoped to another instance (CHIP_ID), or to
	// any instance when the report's CHIP_ID is masked.
	ErrInstance = errors.New("vmevidence: reference values are for another instance")
)
