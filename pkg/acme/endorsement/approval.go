package endorsement

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"time"
)

// Endorser is the administrator approving a request.
type Endorser struct {
	// Tenant is the admin's tenant.
	Tenant string
	// Principal is the admin's principal ID.
	Principal string
	// Basis is how the admin vouched for the device: endorsed (the zero
	// value) or TOFU.
	Basis Basis
}

// Basis is how an approval vouches for a device's EK.
type Basis int

const (
	// BasisEndorsed is an admin's endorsement: the admin scanned the request
	// the device showed and approved it.
	BasisEndorsed Basis = iota
	// BasisTOFU is the EK of a node an admin bootstraps, accepted
	// trust-on-first-use: the admin takes the request the node reports on
	// first contact without checking it against the device.
	BasisTOFU
)

// String is the basis name: "endorsed" or "tofu".
func (b Basis) String() string {
	switch b {
	case BasisEndorsed:
		return "endorsed"
	case BasisTOFU:
		return "tofu"
	default:
		return fmt.Sprintf("Basis(%d)", int(b))
	}
}

// valid reports whether b is a known basis.
func (b Basis) valid() bool {
	return b == BasisEndorsed || b == BasisTOFU
}

// ParseBasis reads a basis name. The empty name is BasisEndorsed; a name
// other than "endorsed" and "tofu" is ErrUnknownBasis.
func ParseBasis(name string) (Basis, error) {
	switch name {
	case "", "endorsed":
		return BasisEndorsed, nil
	case "tofu":
		return BasisTOFU, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnknownBasis, name)
	}
}

// Approval records an administrator's endorsement of one request.
type Approval struct {
	// EKSHA256 is the SHA-256 of the approved EK's PKIX DER.
	EKSHA256 [sha256.Size]byte
	// MAC is the approved device's hardware address.
	MAC net.HardwareAddr
	// Nonce is the approved request's nonce.
	Nonce []byte
	// Principal is the endorsing admin's principal ID.
	Principal string
	// Tenant is the endorsing admin's tenant.
	Tenant string
	// ApprovedAt is when the admin approved the request.
	ApprovedAt time.Time
	// Basis is BasisEndorsed for an admin's endorsement and BasisTOFU for
	// the EK of a node an admin bootstraps.
	Basis Basis
}

// Approve records admin's endorsement of req at now. It checks the
// request and that the admin is named; it does not check the admin's
// endorse permission, which the caller does first.
func Approve(req Request, admin Endorser, now time.Time) (Approval, error) {
	return record(req, admin, BasisEndorsed, now)
}

// AcceptTOFU records that admin, bootstrapping a node, accepted the EK in the
// node's request trust-on-first-use at now: the approval names the admin and
// says BasisTOFU, so the EK certificate issued from it says TOFU, not
// endorsed. It checks what Approve checks; the caller checks the admin's
// permission first.
func AcceptTOFU(req Request, admin Endorser, now time.Time) (Approval, error) {
	return record(req, admin, BasisTOFU, now)
}

// record is Approve and AcceptTOFU: the approval of req by admin on basis,
// whatever basis admin names.
func record(req Request, admin Endorser, basis Basis, now time.Time) (Approval, error) {
	if admin.Principal == "" {
		return Approval{}, ErrEmptyPrincipal
	}
	if admin.Tenant == "" {
		return Approval{}, ErrEmptyTenant
	}
	if err := req.Validate(); err != nil {
		return Approval{}, err
	}
	return Approval{
		EKSHA256:   sha256.Sum256(req.EKPublic),
		MAC:        append(net.HardwareAddr(nil), req.MAC...),
		Nonce:      append([]byte(nil), req.Nonce...),
		Principal:  admin.Principal,
		Tenant:     admin.Tenant,
		ApprovedAt: now,
		Basis:      basis,
	}, nil
}

// Matches reports whether ekPub (PKIX DER), mac and nonce are exactly
// the approved request. The comparison is constant-time in the contents.
func (a Approval) Matches(ekPub []byte, mac net.HardwareAddr, nonce []byte) bool {
	if len(a.Nonce) == 0 {
		return false
	}
	ek := sha256.Sum256(ekPub)
	ok := subtle.ConstantTimeCompare(ek[:], a.EKSHA256[:])
	ok &= subtle.ConstantTimeCompare(mac, a.MAC)
	ok &= subtle.ConstantTimeCompare(nonce, a.Nonce)
	return ok == 1
}
