// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package xkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
)

// profileX509SVID is ca.ProfileNameX509SVID, which this package cannot import.
const profileX509SVID = "x509-svid"

// parentTypeTenant is the parent type of an intermediate the tenant's own root
// signed; any other parent is the global CA.
const parentTypeTenant = "tenant"

// Refusals of a service certificate request (SignCSR with kind svc). The first
// three are returned wrapped in an *ErrValidation.
var (
	// ErrServiceValidityDays is a validity in days on a service certificate
	// request, whose lifetime is asked for in seconds.
	ErrServiceValidityDays = errors.New("ca: the lifetime of a service certificate is asked for in seconds, not days")

	// ErrServiceProfile is a profile other than x509-svid on a service
	// certificate request.
	ErrServiceProfile = errors.New("ca: a service certificate is issued under the x509-svid profile only")

	// ErrValiditySecondsNotService is a validity in seconds on a request for
	// any other certificate, whose lifetime is asked for in days.
	ErrValiditySecondsNotService = errors.New("ca: a lifetime in seconds is for service certificates (spiffe kind svc) only")

	// ErrServiceTenantInactive is a service certificate request of a tenant
	// that is suspended, disabled or deleted.
	ErrServiceTenantInactive = errors.New("ca: the tenant is not active")

	// ErrServiceTenantCAMismatch is a tenant CA whose key is not the one its
	// certificate names.
	ErrServiceTenantCAMismatch = errors.New("ca: the tenant CA key does not match the tenant CA certificate")
)

// signServiceCSR signs the CSR of a service, spiffe://<tenant>/svc/<name>,
// with the CA of tenant (the caller's own, "" for the system tenant) under the
// x509-svid profile. SignCSR has checked the kind, the permission and the
// service's name.
func (s *XKMSService) signServiceCSR(ctx context.Context, tenant string, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	const op = "sign service csr"
	if req.ValidityDays != 0 {
		return nil, &ErrValidation{Sentinel: ErrServiceValidityDays}
	}
	if req.Profile != "" && req.Profile != profileX509SVID {
		return nil, &ErrValidation{Sentinel: ErrServiceProfile}
	}
	lifetime, err := workloadidentity.LifetimeSeconds(req.ValiditySeconds)
	if err != nil {
		return nil, &ErrValidation{Sentinel: err}
	}
	if tenant == "" {
		return nil, workloadidentity.ErrSVIDTenantCARequired
	}

	csr, err := parseCSRAny(req.CSRPEM)
	if err != nil {
		return nil, &ErrValidation{Sentinel: ErrCSRMalformed, Detail: err.Error()}
	}
	uri, err := spiffe.BuildURI(s.SPIFFETrustDomain(), tenant, spiffe.KindService, csr.Subject.CommonName)
	if err != nil {
		return nil, &ErrValidation{Sentinel: ErrSPIFFENameInvalid, Detail: err.Error()}
	}
	id := spiffe.ID{TenantID: tenant, Kind: spiffe.KindService, Name: csr.Subject.CommonName}
	if err := workloadidentity.CheckCSR(csr, id); err != nil {
		return nil, &ErrValidation{Sentinel: err}
	}

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}
	signerCA, ok := ca.(provider.ServiceSVIDCA)
	if !ok {
		return nil, fmt.Errorf("%w: %s: the CA signs no service certificates", ErrNotConfigured, op)
	}
	issuer, err := s.serviceIssuer(ctx, op, tenant, ca)
	if err != nil {
		return nil, err
	}
	if err := s.permitIssuerSignature(ctx, op, tenant, issuer.cert); err != nil {
		return nil, err
	}

	cert, err := signerCA.SignServiceSVID(ctx, req.CSRPEM, provider.ServiceSVID{
		Tenant:   tenant,
		URI:      uri.String(),
		Lifetime: lifetime,
		Signer:   issuer.signer,
		Issuer:   issuer.cert,
	})
	if err != nil {
		return nil, &ErrCAOperation{Operation: op, Err: err}
	}
	return &transport.SignCSRResponse{
		CertificatePEM: certificatePEM(cert),
		ChainPEM:       issuer.chainPEM,
		SerialNumber:   cert.SerialNumber.Text(16),
	}, nil
}

// tenantServiceIssuer is the CA that signs a tenant's service certificates.
type tenantServiceIssuer struct {
	signer crypto.Signer
	cert   *x509.Certificate
	// chainPEM is cert and the CAs above it, up to the root.
	chainPEM []byte
}

// serviceIssuer resolves the tenant's own signing CA: the one an ACME
// x509-svid order of the tenant is signed by. A tenant without one is refused
// with ErrSVIDTenantCARequired, and a CA that cannot be read refuses too; the
// global CA is never used in its place.
func (s *XKMSService) serviceIssuer(ctx context.Context, op, tenant string, ca provider.CA) (*tenantServiceIssuer, error) {
	info, err := s.serviceSigningCA(ctx, op, tenant)
	if err != nil {
		return nil, err
	}
	caID := kms.TenantRootCAID
	if info.Type == entities.SigningCATypeIntermediate {
		caID = info.IntermediateCA.ID
	}

	keys := s.TenantCAKeys()
	if keys == nil {
		return nil, fmt.Errorf("%w: %s: no tenant CA keys", ErrNotConfigured, op)
	}
	issuer := &tenantServiceIssuer{}
	if issuer.signer, err = keys.CASigner(ctx, tenant, caID); err != nil {
		return nil, &ErrCAOperation{Operation: "get the tenant CA key", Err: err}
	}
	if issuer.cert, err = tenantCACertificate(ctx, keys, tenant, caID); err != nil {
		return nil, err
	}
	if !signsAs(issuer.signer, issuer.cert) {
		return nil, &ErrCAOperation{Operation: op, Err: ErrServiceTenantCAMismatch}
	}

	issuer.chainPEM = certificatePEM(issuer.cert)
	switch {
	case info.Type == entities.SigningCATypeRoot:
	case info.IntermediateCA.ParentType == parentTypeTenant:
		root, err := tenantCACertificate(ctx, keys, tenant, kms.TenantRootCAID)
		if err != nil {
			return nil, err
		}
		issuer.chainPEM = append(issuer.chainPEM, certificatePEM(root)...)
	default:
		bundle, err := ca.CABundle()
		if err != nil {
			return nil, &ErrCAOperation{Operation: "get ca bundle", Err: err}
		}
		issuer.chainPEM = append(issuer.chainPEM, bundle...)
	}
	return issuer, nil
}

// serviceSigningCA reads which of its CAs the tenant's record names for
// general issuance, by the rule ACME orders follow
// (entities.Tenant.GetSigningCA).
func (s *XKMSService) serviceSigningCA(ctx context.Context, op, tenant string) (*entities.SigningCAInfo, error) {
	if err := s.tenantRecordsAwaited(); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrNotConfigured, op, err)
	}
	// go-qrdb's tenant status, where the deployment has one, is the one an
	// administrator changes; the CA record has its own beside it.
	if s.tenantService != nil {
		active, err := s.WebAuthnTenantExists(ctx, tenant)
		if err != nil {
			return nil, &ErrCAOperation{Operation: "read the tenant status", Err: err}
		}
		if !active {
			return nil, ErrServiceTenantInactive
		}
	}
	records := s.tenantRecords.load()
	if records == nil {
		return nil, workloadidentity.ErrSVIDTenantCARequired
	}
	record, err := records.TenantRecord(ctx, tenant)
	if err != nil {
		return nil, &TenantRecordError{Op: "read tenant record", TenantID: tenant, Err: err}
	}
	if record == nil {
		return nil, workloadidentity.ErrSVIDTenantCARequired
	}
	if record.Status != transport.TenantStatusActive {
		return nil, ErrServiceTenantInactive
	}

	info := caRecordTenant(tenant, record).GetSigningCA(entities.CAPurposeGeneral)
	switch {
	case info.Type == entities.SigningCATypeIntermediate && info.IntermediateCA.ID != "":
		return info, nil
	case info.Type == entities.SigningCATypeRoot:
		return info, nil
	default:
		return nil, workloadidentity.ErrSVIDTenantCARequired
	}
}

// caRecordTenant is the part of a tenant's CA record that chooses its signing
// CA, as the entity that holds the rule.
func caRecordTenant(tenant string, record *transport.TenantRecord) *entities.Tenant {
	t := &entities.Tenant{
		ID:                      tenant,
		Status:                  record.Status,
		DefaultIntermediateCAID: record.DefaultIntermediateCAID,
	}
	if record.RootCA != nil {
		t.RootCA = &entities.TenantRootCA{Status: record.RootCA.Status}
	}
	for _, ca := range record.IntermediateCAs {
		if ca == nil {
			continue
		}
		t.IntermediateCAs = append(t.IntermediateCAs, &entities.TenantIntermediateCA{
			ID:         ca.ID,
			ParentType: ca.ParentType,
			Purpose:    ca.Purpose,
			Status:     ca.Status,
		})
	}
	return t
}

// tenantCACertificate reads the certificate of one of the tenant's CAs.
func tenantCACertificate(ctx context.Context, keys kms.TenantCAKeys, tenant, caID string) (*x509.Certificate, error) {
	cert, err := keys.CACertificate(ctx, tenant, caID)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "get the tenant CA certificate", Err: err}
	}
	if cert == nil {
		return nil, &ErrCAOperation{Operation: "get the tenant CA certificate", Err: ErrCertNotFound}
	}
	return cert, nil
}

// signsAs reports whether signer holds the key cert names.
func signsAs(signer crypto.Signer, cert *x509.Certificate) bool {
	if signer == nil {
		return false
	}
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return false
	}
	return bytes.Equal(pub, cert.RawSubjectPublicKeyInfo)
}

// certificatePEM is cert as one PEM block.
func certificatePEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}
