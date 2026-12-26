// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// defaultInspectionCAValidityYears is the life of an inspection authority
// whose request names none.
const defaultInspectionCAValidityYears = 5

// IssuerSignaturePolicy refuses issuer, a CA certificate of tenant, when the
// crypto policies in force allow no issuer signature under its key.
type IssuerSignaturePolicy func(ctx context.Context, tenant string, issuer *x509.Certificate) error

// SetIssuerSignaturePolicy sets the crypto policy check a new inspection
// authority must pass before it is kept. Without one no inspection authority
// is created.
func (s *TenantAwareAdminService) SetIssuerSignaturePolicy(policy IssuerSignaturePolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuerPolicy = policy
}

func (s *TenantAwareAdminService) issuerSignaturePolicy() IssuerSignaturePolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.issuerPolicy
}

// CreateInspectionCARequest asks for a tenant's inspection authority.
type CreateInspectionCARequest struct {
	CommonName string `json:"common_name"`
	// KeyAlgorithm names the key algorithm with its curve or size, such as
	// "ECDSA-P384". Empty means ECDSA on P-256.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// ValidityYears is the life of the authority; 0 means 5 years.
	ValidityYears int `json:"validity_years,omitempty"`
}

// InspectionCAInfo describes a tenant's inspection authority.
type InspectionCAInfo struct {
	ID             string    `json:"id"`
	CommonName     string    `json:"common_name"`
	SerialNumber   string    `json:"serial_number,omitempty"`
	KeyAlgorithm   string    `json:"key_algorithm,omitempty"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	Status         string    `json:"status"`
	CertificatePEM string    `json:"certificate_pem,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

func inspectionCAInfo(a *entities.TenantInspectionCA) *InspectionCAInfo {
	return &InspectionCAInfo{
		ID:             a.ID,
		CommonName:     a.CommonName,
		SerialNumber:   a.SerialNumber,
		KeyAlgorithm:   a.KeyAlgorithm,
		NotBefore:      a.NotBefore,
		NotAfter:       a.NotAfter,
		Status:         a.Status,
		CertificatePEM: a.CertificatePEM,
		CreatedAt:      a.CreatedAt,
	}
}

// CreateInspectionCA makes the tenant's inspection authority: a self-signed
// CA of its own, under no CA of the tenant's identity and cached beside none.
// Its key is generated in the tenant's key backend, which must hold it as
// non-exportable (kms.ErrKeyExportable otherwise). A tenant has at most one:
// a second is refused with ErrInspectionCAExists, on every replica, since the
// tenant record is reserved by compare-and-swap before a key is generated.
func (s *TenantAwareAdminService) CreateInspectionCA(ctx context.Context, tenantID string, req CreateInspectionCARequest) (*InspectionCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "create tenant inspection authority", tenantID); err != nil {
		return nil, err
	}
	if req.CommonName == "" {
		return nil, wrapInputError("common_name", "common name is required")
	}
	if req.ValidityYears < 0 {
		return nil, wrapInputError("validity_years", "validity must not be negative")
	}
	if req.ValidityYears == 0 {
		req.ValidityYears = defaultInspectionCAValidityYears
	}
	keys := s.tenantCAKeys()
	if keys == nil {
		return nil, ErrTenantCAKeysNotConfigured
	}
	permit := s.issuerSignaturePolicy()
	if permit == nil {
		return nil, ErrIssuerPolicyNotConfigured
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	if _, err := s.caInventoryRecord(ctx, tenantID); err != nil {
		return nil, err
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, caerrors.InternalServerError("admin: failed to generate the inspection authority's identifier: %s", err)
	}
	now := time.Now().UTC()
	reserved := &entities.TenantInspectionCA{
		ID:         kms.TenantInspectionCAIDPrefix + hex.EncodeToString(suffix[:]),
		CommonName: req.CommonName,
		Status:     entities.CAStatusCreating,
		CreatedAt:  now,
	}
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if tenant.InspectionCA != nil {
			return ErrInspectionCAExists
		}
		tenant.InspectionCA = reserved
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		return nil, inspectionRecordError("reserve", err)
	}

	active, err := s.makeInspectionCA(ctx, keys, permit, tenantID, *reserved, req)
	if err != nil {
		return nil, errors.Join(err, s.abandonInspectionCA(ctx, keys, tenantID, reserved.ID))
	}
	s.logger.Info("tenant inspection authority created",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", active.ID),
		slog.String("serial", active.SerialNumber))
	return inspectionCAInfo(active), nil
}

// makeInspectionCA generates the key and certificate of the reserved
// authority and makes it active in the tenant record. The caller cleans up
// after an error.
func (s *TenantAwareAdminService) makeInspectionCA(ctx context.Context, keys kms.TenantCAKeys, permit IssuerSignaturePolicy, tenantID string, authority entities.TenantInspectionCA, req CreateInspectionCARequest) (*entities.TenantInspectionCA, error) {
	signer, err := keys.CreateNonExportableCAKey(ctx, tenantID, authority.ID, req.KeyAlgorithm)
	if err != nil {
		if errors.Is(err, kms.ErrInvalidInput) {
			return nil, wrapInputError("key_algorithm", err.Error())
		}
		return nil, fmt.Errorf("admin: create the inspection authority's key: %w", err)
	}
	cert, err := issueInspectionCA(signer, tenantID, authority.CreatedAt, req)
	if err != nil {
		return nil, fmt.Errorf("admin: issue the inspection authority's certificate: %w", err)
	}
	if err := permit(ctx, tenantID, cert); err != nil {
		return nil, fmt.Errorf("admin: the inspection authority's key algorithm: %w", err)
	}
	if err := keys.StoreCACertificate(ctx, tenantID, authority.ID, cert); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to store the inspection authority's certificate: %s", err)
	}

	authority.SerialNumber = cert.SerialNumber.String()
	authority.KeyAlgorithm = keyAlgorithmName(cert)
	authority.NotBefore = cert.NotBefore
	authority.NotAfter = cert.NotAfter
	authority.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	authority.Status = entities.CAStatusActive
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		current := tenant.InspectionCA
		if current == nil || current.ID != authority.ID || current.Status != entities.CAStatusCreating {
			return ErrInspectionCAInterrupted
		}
		tenant.InspectionCA = &authority
		tenant.UpdatedAt = time.Now().UTC()
		return nil
	}); err != nil {
		return nil, inspectionRecordError("activate", err)
	}
	return &authority, nil
}

// issueInspectionCA issues the authority's self-signed certificate. It allows
// one CA below it, the signing certificate of an inspecting point.
func issueInspectionCA(signer crypto.Signer, tenantID string, now time.Time, req CreateInspectionCARequest) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return (&ca.Issuer{Signer: signer}).Issue(rand.Reader, &ca.CertificateSpec{
		Serial: serial,
		Subject: pkix.Name{
			CommonName:         req.CommonName,
			Organization:       []string{tenantID},
			OrganizationalUnit: []string{tenantID},
		},
		NotBefore: now,
		NotAfter:  now.AddDate(req.ValidityYears, 0, 0),
		PublicKey: signer.Public(),
		Profile:   ca.NewInspectionAuthorityProfile(),
		Request: &ca.CertificateRequest{
			Subject:    ca.Subject{CommonName: req.CommonName, Organization: tenantID, OrganizationalUnit: tenantID},
			TenantID:   tenantID,
			IsCA:       true,
			MaxPathLen: 1,
		},
	})
}

// abandonInspectionCA removes what a failed creation made: the key first,
// then the reservation. While the key cannot be deleted the record keeps
// naming it, so that DestroyInspectionCA can finish.
func (s *TenantAwareAdminService) abandonInspectionCA(ctx context.Context, keys kms.TenantCAKeys, tenantID, caID string) error {
	// A cancelled request still removes what it made.
	ctx = context.WithoutCancel(ctx)
	if err := keys.DeleteCA(ctx, tenantID, caID); err != nil {
		s.logger.Error("failed to delete the key of an inspection authority whose creation failed",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", caID),
			slog.String("error", err.Error()))
		return fmt.Errorf("admin: delete the key of the failed inspection authority; destroy the authority to remove it: %w", err)
	}
	_, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if tenant.InspectionCA == nil || tenant.InspectionCA.ID != caID {
			return ErrInspectionCANotFound
		}
		tenant.InspectionCA = nil
		tenant.UpdatedAt = time.Now().UTC()
		return nil
	})
	// A destroy, or the tenant's deletion, that came first removed it.
	if err == nil || errors.Is(err, ErrInspectionCANotFound) || errors.Is(err, ErrTenantNotFound) || isNotFoundError(err) {
		return nil
	}
	return fmt.Errorf("admin: clear the failed inspection authority; destroy the authority to remove it: %w", err)
}

// GetInspectionCA returns the tenant's inspection authority, or
// ErrInspectionCANotFound when it has none. An authority whose status is not
// active is one whose creation or destruction has not finished: it signs
// nothing, and DestroyInspectionCA removes it.
func (s *TenantAwareAdminService) GetInspectionCA(ctx context.Context, tenantID string) (*InspectionCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "get tenant inspection authority", tenantID); err != nil {
		return nil, err
	}
	if s.tenantDAO == nil {
		return nil, fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil && !isNotFoundError(err) {
		return nil, inspectionRecordError("read", err)
	}
	if tenant == nil || tenant.InspectionCA == nil {
		return nil, ErrInspectionCANotFound
	}
	return inspectionCAInfo(tenant.InspectionCA), nil
}

// DestroyInspectionCA revokes the tenant's inspection authority and destroys
// its key. The record says revoked before the key is deleted, and the
// authority leaves the record only once the key is gone: a call that failed
// between the two is repeated until it answers nil. ErrInspectionCANotFound
// means the tenant has no authority.
func (s *TenantAwareAdminService) DestroyInspectionCA(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "destroy tenant inspection authority", tenantID); err != nil {
		return err
	}
	keys := s.tenantCAKeys()
	if keys == nil {
		return ErrTenantCAKeysNotConfigured
	}
	if s.tenantDAO == nil {
		return fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	now := time.Now().UTC()
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		authority := tenant.InspectionCA
		if authority == nil {
			return ErrInspectionCANotFound
		}
		if authority.Status != entities.CAStatusRevoked {
			authority.Status = entities.CAStatusRevoked
			authority.RevokedAt = &now
			tenant.UpdatedAt = now
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrTenantNotFound) || isNotFoundError(err) {
			return ErrInspectionCANotFound
		}
		return inspectionRecordError("revoke", err)
	}
	caID := record.InspectionCA.ID
	if err := keys.DeleteCA(ctx, tenantID, caID); err != nil {
		return caerrors.Wrap(caerrors.StorageFailure, err, "admin: the inspection authority is revoked but its key is not deleted yet; destroy it again: %s", err)
	}
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		authority := tenant.InspectionCA
		if authority == nil || authority.ID != caID {
			// Another call finished the same destruction.
			return nil
		}
		tenant.InspectionCA = nil
		tenant.RevokedInspectionCAs = unexpiredInspectionCAs(tenant.RevokedInspectionCAs, now)
		// An authority that never had a certificate has none to revoke.
		if authority.SerialNumber != "" {
			tenant.RevokedInspectionCAs = append(tenant.RevokedInspectionCAs, authority)
		}
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		return inspectionRecordError("remove", err)
	}
	s.logger.Info("tenant inspection authority destroyed",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", caID))
	return nil
}

// unexpiredInspectionCAs keeps the authorities whose certificates are still
// within their validity at now: an expired one needs no revocation.
func unexpiredInspectionCAs(revoked []*entities.TenantInspectionCA, now time.Time) []*entities.TenantInspectionCA {
	kept := make([]*entities.TenantInspectionCA, 0, len(revoked)+1)
	for _, a := range revoked {
		if a != nil && a.NotAfter.After(now) {
			kept = append(kept, a)
		}
	}
	return kept
}

// inspectionRecordError wraps a tenant record failure, and passes on the
// refusals the change itself made.
func inspectionRecordError(step string, err error) error {
	for _, refusal := range []error{ErrInspectionCAExists, ErrInspectionCANotFound, ErrInspectionCAInterrupted, ErrTenantNotFound} {
		if errors.Is(err, refusal) {
			return err
		}
	}
	return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to %s the inspection authority in the tenant record: %s", step, err)
}

// keyAlgorithmName names the algorithm of cert's key with its curve or size.
func keyAlgorithmName(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return cert.PublicKeyAlgorithm.String() + "-" + pub.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", pub.N.BitLen())
	}
	return cert.PublicKeyAlgorithm.String()
}
