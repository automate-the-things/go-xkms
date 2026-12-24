package cca

import "errors"

// Errors Verify returns; test with errors.Is.
var (
	// ErrTrustSource reports options with no vendor root or no CPAK
	// certificate.
	ErrTrustSource = errors.New("cca: no vendor root or CPAK certificate")
	// ErrMalformed reports input that is not a well-formed CCA token.
	ErrMalformed = errors.New("cca: malformed token")
	// ErrPlatformChain reports a CPAK certificate that does not chain to
	// a vendor root at the verification time.
	ErrPlatformChain = errors.New("cca: CPAK certificate does not chain to a vendor root")
	// ErrSignature reports a platform token not signed by the CPAK or a
	// realm token not signed by its RAK.
	ErrSignature = errors.New("cca: token signature does not verify")
	// ErrRealmBinding reports a realm token whose RAK the platform
	// challenge does not bind.
	ErrRealmBinding = errors.New("cca: realm token not bound to the platform token")
	// ErrChallenge reports a realm challenge other than the verifier's.
	ErrChallenge = errors.New("cca: realm challenge differs from the verifier's")
	// ErrNoChallenge reports options with no Challenge and no
	// SkipChallenge: without the verifier's nonce a recorded token
	// replays.
	ErrNoChallenge = errors.New("cca: no verifier challenge to compare the realm challenge with")
	// ErrLifecycle reports a platform whose security lifecycle state is
	// not secured (a debug, provisioning or decommissioned platform).
	ErrLifecycle = errors.New("cca: platform security lifecycle is not secured")
)

// Causes under ErrMalformed that tell two legacy-path refusals apart.
var (
	// errLegacyProfile is the cause when Verify refuses the legacy
	// platform profile without VerifyOptions.AllowLegacyProfile.
	errLegacyProfile = errors.New("legacy platform profile without AllowLegacyProfile")
	// errRealmKey is the cause when the realm token's RAK does not parse.
	errRealmKey = errors.New("realm key does not parse")
)
