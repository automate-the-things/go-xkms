package handlers

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// EKRequirement is the consumer side of go-qrdb's EK-required IAM setting:
// whether enroll-01 and endorse-01 require a TPM endorsement key for a
// tenant. The setting is true by default and an admin may relax it; xkms
// inherits it and keeps no switch of its own (SPEC row
// enrollment-ek-required).
type EKRequirement interface {
	// EKRequired reports whether a device enrolling into tenantID must
	// present a TPM EK.
	EKRequired(ctx context.Context, tenantID string) (bool, error)
}

// ekRequired reports whether the account's tenant requires a TPM EK. It fails
// closed: with no EKRequirement, or when it cannot answer, the EK is
// required.
func (s *RestService) ekRequired(ctx context.Context, account *entities.ACMEAccount) bool {
	if s.ekRequirement == nil {
		return true
	}
	tenantID := issuanceTenant(account)
	required, err := s.ekRequirement.EKRequired(ctx, tenantID)
	if err != nil {
		s.logger.Warn("EK-required setting unreadable, requiring the EK",
			"error", err, "account_id", account.ID, "tenant_id", tenantID)
		return true
	}
	return required
}

// endorse01WithoutEK reports whether an endorse-01 request is for a device
// that has no TPM EK: its certificate request names no TPM manufacturer and
// the account's tenant has relaxed the EK requirement. Such a device's
// identifier key is its own key, so the request must be signed by it: the
// certificate it is issued certifies that key, with no hardware-provenance
// claim. An account whose external account binding registers a TPM
// manufacturer is refused: its device has an EK to present. So is every such
// request on a server with no approval store: with no hardware proof, the
// admin's approval is what vouches for the device. A request that names a
// manufacturer, or a tenant that requires the EK, is an EK endorsement
// (false, nil).
func (s *RestService) endorse01WithoutEK(
	ctx context.Context,
	account *entities.ACMEAccount,
	csr *x509.CertificateRequest,
	identifierKey crypto.PublicKey) (bool, *entities.Error) {

	if _, err := ca.TCGTPMManufacturerFromCSR(csr); !errors.Is(err, ca.ErrTCGEKManufacturerUnknown) {
		return false, nil
	}
	if s.ekRequired(ctx, account) {
		return false, nil
	}
	key, ok := identifierKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(csr.PublicKey) {
		return false, common.BadCSR("endorse-01 certificate request for a device without an EK " +
			"must be signed by the key the order identifies")
	}
	bound, problem := s.endorse01BoundManufacturer(ctx, account)
	if problem != nil {
		return false, problem
	}
	if bound != "" {
		s.logger.Warn("endorse-01 request names no TPM manufacturer, but the external account binding does",
			"account_id", account.ID, "authorized", bound)
		return false, common.Unauthorized("The external account binding registers a device with a TPM of manufacturer " +
			bound + ", but the request names none")
	}
	if s.endorsementApprovals == nil {
		s.logger.Warn("endorse-01 request without an EK refused: the server has no endorsement approval store",
			"account_id", account.ID)
		return false, common.Unauthorized("A device without an EK needs an admin's approval, and this server takes none")
	}
	return true, nil
}
