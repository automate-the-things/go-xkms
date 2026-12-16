package endorsement

import "errors"

var (
	// ErrUnknownVersion is returned for a payload that does not start
	// with RequestPrefix.
	ErrUnknownVersion = errors.New("endorsement: unknown request version")

	// ErrMalformedPayload is returned for a payload whose body is not
	// unpadded base64url of a CBOR request map with only the known keys.
	ErrMalformedPayload = errors.New("endorsement: malformed request payload")

	// ErrTrailingData is returned when bytes follow the CBOR request.
	ErrTrailingData = errors.New("endorsement: trailing data after request")

	// ErrPayloadTooLarge is returned for a payload longer than
	// MaxPayloadSize.
	ErrPayloadTooLarge = errors.New("endorsement: request payload too large")

	// ErrNonceTooShort is returned for a nonce shorter than MinNonceSize.
	ErrNonceTooShort = errors.New("endorsement: nonce too short")

	// ErrMalformedMAC is returned for a MAC that is not 6, 8 or 20 bytes.
	ErrMalformedMAC = errors.New("endorsement: malformed MAC address")

	// ErrInvalidEK is returned for an EK that is not a PKIX public key.
	ErrInvalidEK = errors.New("endorsement: EK is not a PKIX public key")

	// ErrEmptyPrincipal is returned when the endorsing admin has no
	// principal ID.
	ErrEmptyPrincipal = errors.New("endorsement: empty admin principal")

	// ErrEmptyTenant is returned when the endorsing admin has no tenant.
	ErrEmptyTenant = errors.New("endorsement: empty admin tenant")
	// ErrMalformedEndorserExtension is returned when the endorser certificate
	// extension cannot be built or parsed: bad ASN.1, trailing data, an
	// empty principal or tenant, or an unknown basis.
	ErrMalformedEndorserExtension = errors.New("endorsement: malformed endorser extension")
	// ErrUnknownBasis is returned for a basis name other than "endorsed" and
	// "tofu".
	ErrUnknownBasis = errors.New("endorsement: unknown approval basis")

	// ErrNoApproval is returned by an approvals source that holds no
	// approval for the requested tenant and EK.
	ErrNoApproval = errors.New("endorsement: no approval for the EK")

	// ErrApprovalExists is returned by ApprovalStore.Put when the tenant
	// already holds an approval for the EK.
	ErrApprovalExists = errors.New("endorsement: approval for the EK already exists")
)
