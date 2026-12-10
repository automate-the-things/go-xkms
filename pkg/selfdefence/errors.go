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
)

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
