package selfdefence

import (
	"errors"
	"fmt"
)

var (
	// ErrNoRoots is returned by NewVerifier without a trust-root source.
	ErrNoRoots = errors.New("selfdefence: a trust-root source is required")

	// ErrNoPurpose is returned by NewVerifier without a trust-root purpose.
	ErrNoPurpose = errors.New("selfdefence: a trust-root purpose is required")

	// ErrNoTenant is returned when the tenant to verify for is empty.
	ErrNoTenant = errors.New("selfdefence: tenant is empty")

	// ErrUnsigned is returned for an artefact that carries no signature.
	ErrUnsigned = errors.New("selfdefence: artefact carries no signature")

	// ErrUntrustedSigner is returned when a signer's certificate does not
	// chain to a root the trust-root store holds for the configured purpose,
	// or is not valid at the verification time.
	ErrUntrustedSigner = errors.New("selfdefence: signer does not chain to a trust root")

	// ErrBadSignature is returned when a signature does not verify over the
	// artefact's payload with the signer certificate's key.
	ErrBadSignature = errors.New("selfdefence: signature does not verify")

	// ErrMalformedPolicy is returned for a policy payload that does not parse,
	// carries an unknown field or names no tenant.
	ErrMalformedPolicy = errors.New("selfdefence: malformed policy")

	// ErrUnknownResponse is returned for a policy naming a response other
	// than lockdown or key wipe.
	ErrUnknownResponse = errors.New("selfdefence: unknown response")

	// ErrTenantMismatch is returned when a policy or unlock statement names
	// a tenant other than the one it is verified or applied for.
	ErrTenantMismatch = errors.New("selfdefence: artefact names another tenant")

	// ErrNoVerifier is returned by NewGuard without a Verifier.
	ErrNoVerifier = errors.New("selfdefence: a verifier is required")

	// ErrBadQuorum is returned by NewGuard for a quorum below 1.
	ErrBadQuorum = errors.New("selfdefence: unlock quorum must be at least 1")

	// ErrUnverifiedPolicy is returned by Guard.Respond for a policy that did
	// not come from Verifier.VerifyPolicy.
	ErrUnverifiedPolicy = errors.New("selfdefence: policy is not verified")

	// ErrLockedDown is returned by Guard.CheckKeyOperation and
	// Guard.CheckUnseal while the guard is locked down.
	ErrLockedDown = errors.New("selfdefence: locked down")

	// ErrNotLockedDown is returned by Guard.Unlock when the guard is open.
	ErrNotLockedDown = errors.New("selfdefence: not locked down")

	// ErrMalformedUnlock is returned for an unlock payload that does not
	// parse, carries an unknown field, or names no tenant or episode.
	ErrMalformedUnlock = errors.New("selfdefence: malformed unlock statement")

	// ErrStaleUnlock is returned for an unlock statement of another
	// lockdown episode.
	ErrStaleUnlock = errors.New("selfdefence: unlock is for another lockdown episode")

	// ErrWipeNotCorroborated is returned when a key wipe is requested for an
	// incident without a deterministic signal. The guard locks down instead.
	ErrWipeNotCorroborated = errors.New("selfdefence: key wipe refused without a corroborating deterministic signal")

	// ErrNoWiper is returned when a key wipe is requested of a guard with no
	// KeyWiper. The guard locks down instead.
	ErrNoWiper = errors.New("selfdefence: key wipe refused: no key wiper configured")

	// ErrNoState is returned by NewGuard without a StateStore: a lockdown
	// held only in memory would lift on a restart.
	ErrNoState = errors.New("selfdefence: no lockdown state store")

	// ErrUnknownKind is returned for an artefact kind the verifier does not
	// know.
	ErrUnknownKind = errors.New("selfdefence: unknown artefact kind")
)

// StateError reports a StateStore failure. A failed load refuses NewGuard;
// a failed save of a lockdown leaves the guard locked down in memory and
// starts no wipe; a failed save of an unlock leaves the guard locked down.
type StateError struct {
	// Op is "load" or "save".
	Op  string
	Err error
}

func (e *StateError) Error() string {
	return fmt.Sprintf("selfdefence: %s lockdown state: %v", e.Op, e.Err)
}

func (e *StateError) Unwrap() error { return e.Err }

// QuorumError reports an unlock signed by fewer distinct tenant signers
// than the quorum.
type QuorumError struct {
	Need int
	Have int
}

func (e *QuorumError) Error() string {
	return fmt.Sprintf("selfdefence: unlock signed by %d distinct tenant signers, quorum is %d", e.Have, e.Need)
}

// WipeError reports a KeyWiper failure. The guard stays locked down.
type WipeError struct {
	Tenant string
	Err    error
}

func (e *WipeError) Error() string {
	return fmt.Sprintf("selfdefence: wipe of tenant %q keys failed: %v", e.Tenant, e.Err)
}

func (e *WipeError) Unwrap() error { return e.Err }

// AuditError reports an AuditSink failure for a decision.
type AuditError struct {
	Outcome Outcome
	Err     error
}

func (e *AuditError) Error() string {
	return fmt.Sprintf("selfdefence: record %s decision: %v", e.Outcome, e.Err)
}

func (e *AuditError) Unwrap() error { return e.Err }

// SignerError reports a signer whose certificate's first organizational
// unit is not the tenant the artefact is verified for.
type SignerError struct {
	// Tenant is the tenant the artefact was verified for.
	Tenant string
	// OU is the signer certificate's first organizational unit, empty when
	// the certificate has none.
	OU string
	// Subject is the signer certificate's subject.
	Subject string
}

func (e *SignerError) Error() string {
	if e.OU == "" {
		return fmt.Sprintf("selfdefence: signer %q has no organizational unit; want tenant %q", e.Subject, e.Tenant)
	}
	return fmt.Sprintf("selfdefence: signer %q is of tenant %q, not %q", e.Subject, e.OU, e.Tenant)
}
