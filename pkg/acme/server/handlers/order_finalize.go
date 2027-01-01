// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package handlers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/ct"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/issuance"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/linter"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

type OrderFinalizeRequest struct {
	CSR string `json:"csr"`
	// EndorsementRequest is, for an endorse-01 order, the QR request the
	// device showed its admin (endorsement.Request.Encode): finalize issues
	// the EK certificate only when an admin approved this request, its EK,
	// MAC and nonce. Other orders ignore it.
	EndorsementRequest string `json:"endorsementRequest,omitempty"`
}

// Tenant CA resolution errors. These are returned by resolveTenantSigningCA,
// getTenantCASigner, and tenantIssuerCertificate whenever a tenant-bound
// account's signing CA cannot be safely resolved. Per the fail-closed
// policy, none of these conditions may fall back to the global CA: a
// tenant-bound order whose CA cannot be resolved is rejected outright. The
// only legitimate way to sign a tenant-bound order with the global CA is an
// explicit SigningCAInfo.UseGlobalDefault, which entities.Tenant.GetSigningCA
// returns when the tenant has no root or intermediate CA configured at all.
var (
	// ErrTenantStorageUnsupported is returned when a tenant-bound account's
	// storage factory does not implement storage.TenantAwareFactory, so the
	// tenant's CA configuration cannot be looked up at all.
	ErrTenantStorageUnsupported = errors.New("handlers: tenant-bound issuance requires a tenant-aware storage factory")

	// ErrTenantDAOUnavailable is returned when the tenant-aware storage
	// factory cannot produce a TenantDAO.
	ErrTenantDAOUnavailable = errors.New("handlers: tenant DAO unavailable")

	// ErrTenantSignerUnavailable is returned when the tenant's CA signer
	// cannot be obtained from KMS, including when no KMSService is configured.
	ErrTenantSignerUnavailable = errors.New("handlers: tenant CA signer unavailable")

	// ErrTenantCATypeUnsupported is returned when a resolved SigningCAInfo
	// carries a CA type other than intermediate or root.
	ErrTenantCATypeUnsupported = errors.New("handlers: unsupported tenant signing CA type")

	// ErrTenantIssuerCertUnavailable is returned when the tenant's own
	// issuer certificate cannot be retrieved or parsed from KMS.
	ErrTenantIssuerCertUnavailable = errors.New("handlers: tenant CA issuer certificate unavailable")

	// ErrTenantSignerIssuerMismatch is returned when a tenant CA signer's
	// public key does not match the issuer certificate it would be paired
	// with, which would produce a certificate chain that never verifies.
	ErrTenantSignerIssuerMismatch = errors.New("handlers: tenant CA signer does not match issuer certificate")

	// ErrCAAAuthorizationLookup is returned when an order's authorization
	// cannot be retrieved from storage while resolving the challenge type
	// that validated a DNS identifier, needed to enforce a CAA record's RFC
	// 8657 validationmethods parameter.
	ErrCAAAuthorizationLookup = errors.New("handlers: failed to retrieve order authorization for CAA validation")

	// ErrCAAAuthorizationNotFound is returned when none of an order's
	// authorizations match the DNS identifier and wildcard flag being CAA
	// validated, so the challenge type that validated it cannot be
	// determined.
	ErrCAAAuthorizationNotFound = errors.New("handlers: no authorization found for CAA-validated identifier")

	// ErrCAAChallengeNotValidated is returned when an identifier's
	// authorization has no challenge in the "valid" state, so the RFC 8657
	// validationmethods check cannot determine which method validated it.
	ErrCAAChallengeNotValidated = errors.New("handlers: authorization has no validated challenge")
)

// resolveTenantSigningCA determines which CA should sign certificates for the given account.
// For multi-tenant deployments, this looks up the tenant and uses GetSigningCA to determine
// the signing authority. For single-tenant deployments (account.TenantID == ""), it returns
// (nil, nil) to indicate the global CA should be used.
//
// Tenant-bound accounts fail closed: if the tenant cannot be resolved, or is
// suspended/inactive, this returns a non-nil error rather than silently
// falling back to the global CA. The global CA is only used for a
// tenant-bound account when GetSigningCA explicitly reports
// SigningCAInfo.UseGlobalDefault, which reflects the tenant's own
// configuration rather than a resolution failure.
//
// Parameters:
//   - ctx: the request context
//   - account: the ACME account requesting certificate issuance
//   - purpose: the intended purpose (e.g., "tpm-endorsement", "general")
//
// Returns the SigningCAInfo indicating which CA should sign, (nil, nil) to
// use the global default for a non-tenant account, or a non-nil error if a
// tenant-bound account's signing CA could not be resolved.
func (s *RestService) resolveTenantSigningCA(ctx context.Context, account *entities.ACMEAccount, purpose string) (*entities.SigningCAInfo, error) {
	// If no tenant ID, use global CA
	if account.TenantID == "" {
		s.logger.Debug("Account has no tenant ID, using global CA",
			"account_id", account.ID)
		return nil, nil
	}

	// The authoritative tenant status is checked first, before any other
	// lookup can return: the ACME record's status is not moved by
	// UpdateTenantStatus, and a failed read of it refuses issuance.
	if err := s.checkTenantOperational(ctx, account.TenantID); err != nil {
		return nil, err
	}

	// Check if storage factory supports tenant-aware operations
	tenantAwareFactory, ok := s.storageFactory.(storage.TenantAwareFactory)
	if !ok {
		s.logger.Error("Storage factory does not support tenant-aware operations, refusing tenant-bound issuance",
			"account_id", account.ID,
			"tenant_id", account.TenantID)
		return nil, ErrTenantStorageUnsupported
	}

	// Get TenantDAO
	tenantDAO, err := tenantAwareFactory.TenantDAO()
	if err != nil {
		s.logger.Error("Failed to get TenantDAO, refusing tenant-bound issuance",
			"error", err,
			"account_id", account.ID,
			"tenant_id", account.TenantID)
		return nil, ErrTenantDAOUnavailable
	}

	// Look up the tenant by string ID
	tenant, err := tenantDAO.Get(ctx, entities.StringToEntityID(account.TenantID))
	if err != nil {
		s.logger.Error("Failed to get tenant, refusing tenant-bound issuance",
			"error", err,
			"account_id", account.ID,
			"tenant_id", account.TenantID)
		return nil, ErrTenantNotFound
	}

	// Check if tenant is active
	if !tenant.IsActive() {
		s.logger.Error("Tenant is not active, refusing tenant-bound issuance",
			"account_id", account.ID,
			"tenant_id", account.TenantID,
			"tenant_status", tenant.Status)
		return nil, ErrTenantInactive
	}

	// Get the signing CA for this tenant
	signingCA := tenant.GetSigningCA(purpose)

	s.logger.Info("Resolved tenant signing CA",
		"account_id", account.ID,
		"tenant_id", account.TenantID,
		"signing_ca_type", signingCA.Type,
		"purpose", purpose,
		"use_global_default", signingCA.UseGlobalDefault)

	return signingCA, nil
}

// getTenantCASigner retrieves the appropriate signer for tenant CA operations.
// Returns a crypto.Signer from KMS if tenant-specific CA is configured, or
// (nil, nil) when signingCAInfo is nil or explicitly configured to use the
// global default.
//
// A tenant-bound SigningCAInfo whose signer cannot be obtained from KMS -
// including when no KMSService is configured at all - fails closed with a
// non-nil error rather than falling back to the global CA.
//
// Parameters:
//   - ctx: the request context
//   - signingCAInfo: the resolved signing CA info from resolveTenantSigningCA
//
// Returns the crypto.Signer for tenant signing, (nil, nil) to use the global
// CA when explicitly configured, or a non-nil error if the tenant signer
// could not be resolved.
func (s *RestService) getTenantCASigner(ctx context.Context, signingCAInfo *entities.SigningCAInfo) (crypto.Signer, error) {
	// If no signing CA info or explicitly configured to use the global
	// default, use the global CA.
	if signingCAInfo == nil || signingCAInfo.UseGlobalDefault {
		return nil, nil
	}

	// The tenant CA key service finds the key by CA identifier, so the order
	// is signed by the very intermediate the tenant resolved, not by whichever
	// key holds the purpose.
	if caID, ok := tenantCAID(signingCAInfo); ok && s.tenantCAKeys != nil {
		var signer crypto.Signer
		err := s.withKMSBreaker(ctx, func(ctx context.Context) error {
			var innerErr error
			signer, innerErr = s.tenantCAKeys.CASigner(ctx, signingCAInfo.TenantID, caID)
			return innerErr
		})
		if err != nil {
			s.logger.Error("Failed to get tenant CA signer, refusing tenant-bound issuance",
				"error", err,
				"tenant_id", signingCAInfo.TenantID,
				"ca_id", caID)
			return nil, ErrTenantSignerUnavailable
		}
		return signer, nil
	}

	// A tenant-bound signing CA with no KMS service configured cannot be
	// resolved: fail closed rather than silently using the global CA.
	if s.kmsService == nil {
		s.logger.Error("KMSService not configured, refusing tenant-bound issuance",
			"tenant_id", signingCAInfo.TenantID)
		return nil, ErrTenantSignerUnavailable
	}

	// Determine the key purpose based on signing CA type
	var purpose kms.KeyPurpose
	switch signingCAInfo.Type {
	case entities.SigningCATypeIntermediate:
		purpose = kms.KeyPurposeTenantIntermediateCA
	case entities.SigningCATypeRoot:
		purpose = kms.KeyPurposeTenantRootCA
	default:
		s.logger.Error("Unsupported signing CA type, refusing tenant-bound issuance",
			"type", signingCAInfo.Type,
			"tenant_id", signingCAInfo.TenantID)
		return nil, ErrTenantCATypeUnsupported
	}

	// Get the signer from KMS
	signer, err := s.kmsService.GetSigningKey(ctx, signingCAInfo.TenantID, purpose)
	if err != nil {
		s.logger.Error("Failed to get tenant CA signer from KMS, refusing tenant-bound issuance",
			"error", err,
			"tenant_id", signingCAInfo.TenantID,
			"purpose", purpose)
		return nil, ErrTenantSignerUnavailable
	}

	s.logger.Info("Using tenant CA signer from KMS",
		"tenant_id", signingCAInfo.TenantID,
		"purpose", purpose,
		"signing_ca_type", signingCAInfo.Type)

	return signer, nil
}

// tenantCAID names the tenant CA that signingCAInfo resolved: the
// intermediate's identifier, or kms.TenantRootCAID for the tenant root. ok is
// false when the info names no CA by identifier.
func tenantCAID(signingCAInfo *entities.SigningCAInfo) (string, bool) {
	switch signingCAInfo.Type {
	case entities.SigningCATypeIntermediate:
		if signingCAInfo.IntermediateCA == nil || signingCAInfo.IntermediateCA.ID == "" {
			return "", false
		}
		return signingCAInfo.IntermediateCA.ID, true
	case entities.SigningCATypeRoot:
		return kms.TenantRootCAID, true
	default:
		return "", false
	}
}

// withKMSBreaker runs fn through the KMS circuit breaker when one is set.
func (s *RestService) withKMSBreaker(ctx context.Context, fn func(context.Context) error) error {
	if s.kmsBreaker == nil {
		return fn(ctx)
	}
	// fn runs synchronously: it writes the caller's signer or certificate,
	// so it must have returned before this does. ExecuteContext would
	// abandon it running on a breaker timeout. The configured operation
	// timeout bounds it instead through its context, so a stalled backend
	// releases the admission once the deadline passes.
	adm, err := s.kmsBreaker.Allow()
	if err != nil {
		return err
	}
	if s.kmsTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.kmsTimeout)
		defer cancel()
	}
	err = fn(ctx)
	// A key or certificate one tenant lacks is that tenant's state, not a
	// KMS fault: the backend answered, so it settles as a success and is
	// never counted as a failure by the breaker every tenant shares.
	if errors.Is(err, kms.ErrKeyNotFound) || errors.Is(err, kms.ErrNotFound) {
		s.kmsBreaker.Complete(adm, nil)
		return err
	}
	s.kmsBreaker.Complete(adm, err)
	return err
}

// tenantIssuerCertificate retrieves and parses the tenant's own issuing
// certificate from KMS for the CA type described by signingCAInfo. It never
// falls back to the global CA's certificates: a tenant-specific signer must
// only ever be paired with that same tenant's issuer certificate, since
// x509.CreateCertificate signs with the supplied signer but stamps the
// issuer identity from the supplied certificate. Pairing a tenant key with
// a different CA's certificate produces a certificate whose signature does
// not verify against its stated issuer.
func (s *RestService) tenantIssuerCertificate(ctx context.Context, signingCAInfo *entities.SigningCAInfo) (*x509.Certificate, error) {
	if caID, ok := tenantCAID(signingCAInfo); ok && s.tenantCAKeys != nil {
		var cert *x509.Certificate
		err := s.withKMSBreaker(ctx, func(ctx context.Context) error {
			var innerErr error
			cert, innerErr = s.tenantCAKeys.CACertificate(ctx, signingCAInfo.TenantID, caID)
			return innerErr
		})
		if err != nil || cert == nil {
			s.logger.Error("Failed to get tenant CA certificate, refusing tenant-bound issuance",
				"error", err,
				"tenant_id", signingCAInfo.TenantID,
				"ca_id", caID)
			return nil, ErrTenantIssuerCertUnavailable
		}
		return cert, nil
	}

	if s.kmsService == nil {
		return nil, ErrTenantIssuerCertUnavailable
	}

	purpose := kms.KeyPurposeTenantIntermediateCA
	if signingCAInfo.Type == entities.SigningCATypeRoot {
		purpose = kms.KeyPurposeTenantRootCA
	}

	certDER, err := s.kmsService.GetCertificate(ctx, signingCAInfo.TenantID, purpose)
	if err != nil {
		s.logger.Error("Failed to get tenant CA certificate from KMS, refusing tenant-bound issuance",
			"error", err,
			"tenant_id", signingCAInfo.TenantID)
		return nil, ErrTenantIssuerCertUnavailable
	}
	if len(certDER) == 0 {
		s.logger.Error("Tenant CA certificate from KMS is empty, refusing tenant-bound issuance",
			"tenant_id", signingCAInfo.TenantID)
		return nil, ErrTenantIssuerCertUnavailable
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		s.logger.Error("Failed to parse tenant CA certificate from KMS, refusing tenant-bound issuance",
			"error", err,
			"tenant_id", signingCAInfo.TenantID)
		return nil, ErrTenantIssuerCertUnavailable
	}

	// The KMS service keeps one tenant-intermediate slot, which need not
	// hold the intermediate the tenant resolved for this purpose (a
	// code-signing order may find the general intermediate there): the
	// certificate must be the selected one, or issuance is refused.
	if err := legacySlotHoldsSelectedCA(signingCAInfo, cert); err != nil {
		s.logger.Error("Tenant CA certificate from KMS is not the selected intermediate, refusing tenant-bound issuance",
			"error", err,
			"tenant_id", signingCAInfo.TenantID)
		return nil, ErrTenantSignerIssuerMismatch
	}

	s.logger.Info("Using tenant CA certificate from KMS",
		"tenant_id", signingCAInfo.TenantID,
		"signing_ca_type", signingCAInfo.Type)

	return cert, nil
}

// legacySlotHoldsSelectedCA reports whether cert, read from the KMS
// service's single tenant-intermediate slot, is the intermediate
// signingCAInfo selected. Only the selection's own certificate identifies
// it: a serial number is chosen by whoever issued the intermediate and two
// issuers may share one, so a selection without a certificate cannot be
// shown to be in the slot and is refused, whatever its purpose.
func legacySlotHoldsSelectedCA(signingCAInfo *entities.SigningCAInfo, cert *x509.Certificate) error {
	if signingCAInfo.Type != entities.SigningCATypeIntermediate || signingCAInfo.IntermediateCA == nil {
		return nil
	}
	selected := signingCAInfo.IntermediateCA
	if selected.CertificatePEM == "" {
		return fmt.Errorf("intermediate %q: no certificate to match the KMS slot against", selected.ID)
	}
	block, _ := pem.Decode([]byte(selected.CertificatePEM))
	if block == nil {
		return fmt.Errorf("intermediate %q: certificate PEM does not decode", selected.ID)
	}
	if !bytes.Equal(block.Bytes, cert.Raw) {
		return fmt.Errorf("intermediate %q: the KMS slot holds another certificate", selected.ID)
	}
	return nil
}

// signerMatchesIssuer reports whether signer's public key matches the
// issuer certificate's public key. x509.CreateCertificate signs the new
// certificate with signer but populates the issuer name and Authority Key
// Identifier from issuerCert; if the two keys do not correspond to the same
// private key, the resulting signature will never verify against
// issuerCert, so a mismatch here must never be allowed to reach signing.
func signerMatchesIssuer(signer crypto.Signer, issuerCert *x509.Certificate) bool {
	type publicKeyEqualer interface {
		Equal(x crypto.PublicKey) bool
	}
	pub, ok := signer.Public().(publicKeyEqualer)
	if !ok {
		return false
	}
	return pub.Equal(issuerCert.PublicKey)
}

// tenantSigningCAProblem converts a tenant CA resolution failure into the
// RFC 8555 problem document returned to the client. Every case here is a
// rejection, never a fallback to the global CA: a suspended or inactive
// tenant is the account's own fault (unauthorized), while every other cause
// is a server-side CA resolution failure the client cannot correct.
func tenantSigningCAProblem(err error) *entities.Error {
	if errors.Is(err, ErrTenantInactive) {
		return common.Unauthorized("Tenant is not active")
	}
	return common.ServerInternal("Failed to resolve tenant signing CA")
}

// verifyIssued checks that a freshly issued certificate chains to the CA
// that signed it. A tenant's own CA is not in the global CA's pools, so a
// certificate it signed is verified with that tenant's issuer certificate
// as the trust anchor; anything else is verified by the global CA. No
// signer is passed, since only the chain is checked.
func (s *RestService) verifyIssued(cert, tenantIssuer *x509.Certificate) error {
	if tenantIssuer == nil {
		_, err := s.ca.Verify(cert, nil)
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(tenantIssuer)
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// issuanceTenant returns the tenant a certificate issued for account carries
// as its subject's first organizational unit: the account's tenant, or the
// system tenant for an account that is not tenant-bound. It never comes from
// the CSR.
func issuanceTenant(account *entities.ACMEAccount) string {
	if account.TenantID == "" {
		return qrdbsdk.SystemTenantID
	}
	return account.TenantID
}

// IssuerSignaturePolicy rates issuer, the certificate of the CA about to
// sign a certificate for tenant, under the crypto policies that govern
// the issuer signature; an error refuses the issuance.
type IssuerSignaturePolicy func(ctx context.Context, tenant string, issuer *x509.Certificate) error

// ErrIssuerSignatureRefused is returned when the issuer signature policy
// refuses the CA that would sign an order's certificate.
var ErrIssuerSignatureRefused = errors.New("acme: the crypto policy refuses the issuer signature")

// permitIssuerSignature applies the issuer signature policy, if any, to
// the CA that signs the order: issuerCert when the tenant's own CA signs,
// otherwise the CA's issuing certificate (intermediate, else root), as
// the tenant records resolve it for the XKMS issuance verbs.
func (s *RestService) permitIssuerSignature(ctx context.Context, tenant string, issuerCert *x509.Certificate) error {
	if s.issuerSignaturePolicy == nil {
		return nil
	}
	issuer := issuerCert
	if issuer == nil {
		if s.ca == nil {
			return fmt.Errorf("%w: no CA certificate to rate", ErrIssuerSignatureRefused)
		}
		cert, err := s.ca.TrustedIntermediate()
		if err != nil || cert == nil {
			cert, err = s.ca.TrustedRoot()
		}
		if err != nil || cert == nil {
			return fmt.Errorf("%w: the CA certificate cannot be read: %v", ErrIssuerSignatureRefused, err)
		}
		issuer = cert
	}
	if err := s.issuerSignaturePolicy(ctx, tenant, issuer); err != nil {
		return fmt.Errorf("%w: %w", ErrIssuerSignatureRefused, err)
	}
	return nil
}

// endorse01Endorser takes the admin approval of the endorse-01 EK (the
// base64url PKIX DER of the order's identifier) for the account's tenant
// out of the store and returns its endorser extension for the EK
// certificate, with the taken approval: an approval endorses one EK
// certificate. The caller returns the approval when issuance fails. An EK
// the tenant has not approved is refused: the approval is the admin's
// endorsement of the device.
func (s *RestService) endorse01Endorser(ctx context.Context, account *entities.ACMEAccount, identifier, encodedRequest string) (*pkix.Extension, *endorsement.Approval, *entities.Error) {
	ekDER, err := base64.RawURLEncoding.DecodeString(identifier)
	if err != nil {
		return nil, nil, common.BadCSR("endorse-01 identifier is not a base64url EK")
	}
	// The request is checked before the approval is taken, so a device
	// that sends a bad one can correct it without touching the store.
	if encodedRequest == "" {
		return nil, nil, common.MalformedError("endorse-01 finalize must carry the endorsement request the device showed", nil)
	}
	shown, err := endorsement.ParseRequest(encodedRequest)
	if err != nil {
		return nil, nil, common.MalformedError("Invalid endorsement request", nil)
	}
	if !bytes.Equal(shown.EKPublic, ekDER) {
		return nil, nil, common.MalformedError("The endorsement request is not for the order's EK", nil)
	}
	tenant := issuanceTenant(account)
	ekSHA256 := sha256.Sum256(ekDER)
	approval, err := s.endorsementApprovals.TakeApproval(ctx, tenant, ekSHA256)
	if errors.Is(err, endorsement.ErrNoApproval) {
		return nil, nil, common.Unauthorized("No admin of the account's tenant has approved this EK")
	}
	if err != nil {
		s.logger.Error("Failed to take endorse-01 approval", "error", fmt.Errorf("endorse-01 approval take: %w", err))
		return nil, nil, common.ServerInternal("Failed to look up the EK approval")
	}
	if approval == nil {
		return nil, nil, common.Unauthorized("No admin of the account's tenant has approved this EK")
	}
	if approval.Tenant != tenant || approval.EKSHA256 != ekSHA256 {
		s.returnEndorse01Approval(ctx, approval)
		return nil, nil, common.Unauthorized("No admin of the account's tenant has approved this EK")
	}
	// The approval endorses the one request the admin scanned: the same
	// EK, MAC and nonce.
	if !approval.Matches(ekDER, shown.MAC, shown.Nonce) {
		s.returnEndorse01Approval(ctx, approval)
		return nil, nil, common.Unauthorized("No admin of the account's tenant has approved this endorsement request")
	}
	ext, err := approval.Extension()
	if err != nil {
		s.returnEndorse01Approval(ctx, approval)
		s.logger.Error("Failed to build endorser extension", "error", fmt.Errorf("endorse-01 endorser extension: %w", err))
		return nil, nil, common.ServerInternal("Failed to record the approving admin")
	}
	return &ext, approval, nil
}

// returnEndorse01Approval puts a taken approval back in the store, so an
// order that did not get its EK certificate can be retried. A failure is
// logged and never answered to the client.
func (s *RestService) returnEndorse01Approval(ctx context.Context, approval *endorsement.Approval) {
	if err := s.endorsementApprovals.Put(context.WithoutCancel(ctx), *approval); err != nil {
		s.logger.Error("Failed to return endorse-01 approval", "error", fmt.Errorf("endorse-01 approval put: %w", err))
	}
}

// resolveTenantComplianceConfig retrieves the effective compliance configuration
// for certificate issuance based on tenant settings and global configuration.
//
// Parameters:
//   - ctx: the request context
//   - account: the ACME account requesting certificate issuance
//
// Returns the effective ComplianceConfig, or nil if compliance is not configured.
func (s *RestService) resolveTenantComplianceConfig(ctx context.Context, account *entities.ACMEAccount) *ComplianceConfig {
	// Get global compliance config
	globalConfig := s.globalComplianceConfig

	// If no tenant ID, use global config
	if account.TenantID == "" {
		if globalConfig != nil {
			return &globalConfig.ComplianceConfig
		}
		return nil
	}

	// Check if storage factory supports tenant-aware operations
	tenantAwareFactory, ok := s.storageFactory.(storage.TenantAwareFactory)
	if !ok {
		if globalConfig != nil {
			return &globalConfig.ComplianceConfig
		}
		return nil
	}

	// Get TenantDAO
	tenantDAO, err := tenantAwareFactory.TenantDAO()
	if err != nil {
		s.logger.Warn("Failed to get TenantDAO for compliance config, using global config",
			"error", err,
			"account_id", account.ID,
			"tenant_id", account.TenantID)
		if globalConfig != nil {
			return &globalConfig.ComplianceConfig
		}
		return nil
	}

	// Look up the tenant by string ID
	tenant, err := tenantDAO.Get(ctx, entities.StringToEntityID(account.TenantID))
	if err != nil {
		s.logger.Warn("Failed to get tenant for compliance config, using global config",
			"error", err,
			"account_id", account.ID,
			"tenant_id", account.TenantID)
		if globalConfig != nil {
			return &globalConfig.ComplianceConfig
		}
		return nil
	}

	// Use ResolveComplianceConfig to determine effective config
	return entities.ResolveComplianceConfig(globalConfig, tenant.Settings)
}

func (s *RestService) OrderFinalizeHandler(w http.ResponseWriter, r *http.Request) {

	s.logger.Debug("OrderFinalizeHandler", "method", r.Method, "url", r.URL)
	ctx := r.Context()

	// start covers the whole finalize call, from request parsing through
	// signing (or the terminal failure), matching what operators mean by
	// "issuance latency": ObserveCertificateIssuanceDuration in
	// sendFinalizeResponse/failOrder measures time.Since(start).
	start := time.Now()

	account, payload, err := s.parseKID(ctx, r)
	if err != nil {
		writeError(w, common.MalformedError("Failed to parse account key", nil))
		return
	}

	orderDAO, err := s.storageFactory.OrderDAO(account.ID)
	if err != nil {
		writeError(w, common.ServerInternal("Failed to create order DAO"))
		return
	}

	vars := mux.Vars(r)
	strOrderID := vars["id"]
	orderID, err := strconv.ParseUint(strOrderID, 10, 64)
	if err != nil {
		writeError(w, common.MalformedError("Invalid order ID", nil))
		return
	}

	order, err := orderDAO.Get(ctx, orderID)
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) {
			writeError(w, common.MalformedError("Order not found", nil))
		} else {
			s.logger.Error("Storage error retrieving order", "error", err)
			writeError(w, common.ServerInternal("Storage error"))
		}
		return
	}

	if order.AccountID != account.ID {
		writeError(w, common.Unauthorized("Unauthorized"))
		return
	}

	if order.Status != common.StatusReady {
		writeError(w, common.OrderNotReady("Order is not ready for finalization"))
		return
	}
	// An order past its expiry is finalized no more: a check made while it
	// was live (the device configuration probe) authorizes nothing after.
	if orderExpired(order, time.Now()) {
		writeError(w, common.OrderNotReady("The order expired: it can no longer be finalized"))
		return
	}

	// The order is not moved to "processing" until the payload, the CSR and
	// the identifiers it carries have all been validated: a malformed
	// submission must leave the order retryable in "ready", not stranded in
	// "processing" forever with no path back to a usable state.

	var finalizeRequest OrderFinalizeRequest

	// Decode the finalize request paylaod
	if err := json.Unmarshal(payload, &finalizeRequest); err != nil {
		writeError(w, common.MalformedError("Invalid request payload", nil))
		return
	}

	// Decode the CSR from the request payload
	csrDER, err := base64.RawURLEncoding.DecodeString(finalizeRequest.CSR)
	if err != nil {
		writeError(w, common.MalformedError("Invalid CSR encoding", nil))
		return
	}

	var serialNumber string
	var pem []byte

	// Parse the CSR as a standard x509 certificate request
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {

		// Failed, attempt to parse as TCG-CSR-IDEVID for enroll-01
		if len(order.Identifiers) > 0 {
			if order.Identifiers[0].Type == common.AuthzTypeIP ||
				order.Identifiers[0].Type == common.AuthzTypePermanentIdentifier {

				// The tenant is checked as for an x509 finalize: an account
				// of a tenant that is not active, or whose status cannot be
				// read, fails its order here.
				if _, err := s.resolveTenantSigningCA(ctx, account, entities.CAPurposeGeneral); err != nil {
					s.logger.Error("Failed to resolve tenant for a TCG-CSR finalize",
						"error", err, "account_id", account.ID, "tenant_id", account.TenantID)
					s.failOrder(ctx, orderDAO, order, account, start, w, tenantSigningCAProblem(err))
					return
				}

				authzDAO, daoErr := s.storageFactory.AuthorizationDAO(account.ID)
				if daoErr != nil {
					writeError(w, common.ServerInternal("Failed to create authorization DAO"))
					return
				}
				// A TCG-CSR-IDEVID is enroll-01's finalize request. It is
				// honored only for an order enroll-01 validated, and only for
				// the TPM that passed credential activation there (#1391,
				// #1392): an endorse-01 or device-attest-01 authorization
				// cannot be turned into an IDevID, and neither can an order
				// no attestation challenge validated.
				validatedChallenges, problem := s.bindTCGCSRToActivation(ctx, authzDAO, order, csrDER)
				if problem != nil {
					writeError(w, problem)
					return
				}
				// With device configurations held, an enroll-01 order is
				// signed only for the device its ready-order check matched,
				// and only while that configuration still exists.
				if problem := s.requireDeviceConfigurationMatch(ctx, account, order); problem != nil {
					writeError(w, problem)
					return
				}

				var (
					tcgHookCtx *OrderFinalizeHookContext
					expiresAt  time.Time
				)
				serialNumber, expiresAt, pem, tcgHookCtx, err = s.finalizeTCGCSR(
					order.Identifiers[0].Value, csrDER, r, account, order, validatedChallenges)
				if err != nil {
					// finalizeTCGCSR returns *entities.Error or common errors
					if acmeErr, ok := err.(*entities.Error); ok {
						writeError(w, acmeErr)
					} else {
						writeError(w, common.MalformedError("Invalid CSR", nil))
					}
					return
				}

				// Send the final order response
				s.sendFinalizeResponse(ctx, orderDAO, order, account, start, serialNumber, expiresAt, pem, tcgHookCtx, w)
				return
			}
		}

		// If we couldn't parse as TCG-CSR either, return the original error
		writeError(w, common.MalformedError("Invalid CSR", nil))
		return
	}

	// ... continue processing x509 certificate request

	// Determine whether this is an endorse-01 order (x509 CSR + permanent-identifier
	// whose value is the EK public key being certified, not a name in the CSR). The
	// permanent identifier itself was already authorized when the endorse-01
	// challenge was validated (via EAB/server policy), so it is not re-checked
	// against the CSR here - only the CSR's DNS/IP SANs (and the blanket
	// email/URI rejection) are still enforced, via matchesEndorse01Identifier.
	//
	// What the order is, is decided by the challenge that validated it, never
	// by the bytes of its identifier: a device identity can happen to decode
	// as a public key, and an identifier that decodes as one is not an
	// endorse-01 order unless endorse-01 validated it (go-xkms#1392). The
	// decision made here is the one issuance below acts on.
	var (
		validated    *validatedAttestations
		isEndorse01  bool
		endorse01Key crypto.PublicKey
	)
	if orderHasPermanentIdentifier(order) {
		authzDAO, daoErr := s.storageFactory.AuthorizationDAO(account.ID)
		if daoErr != nil {
			writeError(w, common.ServerInternal("Failed to create authorization DAO"))
			return
		}
		var problem *entities.Error
		validated, problem = s.validatedAttestations(ctx, authzDAO, order)
		if problem != nil {
			writeError(w, problem)
			return
		}
		if len(validated.types()) == 1 && len(validated.challenges[common.ChallengeTypeEndorse01]) > 0 &&
			order.Identifiers[0].Type == common.AuthzTypePermanentIdentifier {
			endorse01Key, isEndorse01 = decodeEndorse01PublicKey(order.Identifiers[0].Value)
		}
	}

	// Ensure the CSR's identity set corresponds exactly to the order's
	// authorized identifiers per RFC 8555 Section 7.4 before any certificate
	// work begins.
	// An x509-svid order is re-checked against the account's tenant binding
	// as it stands now, and its CSR may ask only for the order's SPIFFE ID.
	var matches bool
	var matchErr error
	var svid *spiffe.ID
	var publisherName string
	switch {
	case order.Profile == ca.ProfileNamePublisher:
		name, problem := s.publisherFinalizeName(ctx, account.ID, order)
		if problem != nil {
			writeError(w, problem)
			return
		}
		publisherName = name
		matches, matchErr = matchesIdentifier(csr, order)
	case order.Profile == ca.ProfileNameX509SVID:
		id, problem := svidFinalizeIdentity(account, order, csr)
		if problem != nil {
			writeError(w, problem)
			return
		}
		svid = &id
		matches = true
	case isEndorse01:
		matches, matchErr = matchesEndorse01Identifier(csr, order)
	default:
		matches, matchErr = matchesIdentifier(csr, order)
	}
	if matchErr != nil {
		writeError(w, matchErr.(*entities.Error))
		return
	}
	if !matches {
		writeError(w, common.MalformedError("CSR does not match order identifiers", nil))
		return
	}
	// The publisher profile's CSR rules are checked here, before the order
	// moves, so a correctable request is a badCSR the client may retry
	// rather than an order failed after its DNS-01 validation.
	if publisherName != "" {
		if problem := publisherCSRProblem(csr); problem != nil {
			writeError(w, problem)
			return
		}
		// docs/SPEC.md publisher-identity: the publisher key is held in the
		// KMS or a hardware token. A finalize request carries no evidence
		// naming one, and the CA's generic signing refuses the profile
		// (ca.ErrPublisherProfileRefused), so the order is refused here,
		// before it moves, and stays ready.
		writeError(w, common.Unauthorized(errPublisherResidencyUnproved.Error()))
		return
	}

	// An endorse-01 CSR must also assert the TPM's manufacturer code for the
	// EK certificate to record. Checked here, before the order moves, so a
	// device that sends a bad request can correct it and retry.
	// It must also name the TPM's model and firmware version and the TPM
	// specification it implements: TCG EK Credential Profile v2.7 §3.2.9 and
	// the TPM specification attribute make them mandatory in the EK
	// certificate, and the CA never defaults them.
	var endorse01Manufacturer, endorse01Model, endorse01Firmware string
	var endorse01Spec *ca.TCGTPMSpecification
	if isEndorse01 {
		var problem *entities.Error
		endorse01Manufacturer, problem = s.endorse01TPMManufacturer(ctx, account, csr)
		if problem != nil {
			writeError(w, problem)
			return
		}
		var err error
		endorse01Model, endorse01Firmware, err = ca.TCGTPMModelFromCSR(csr)
		if err != nil {
			writeError(w, common.BadCSR("endorse-01 certificate request must name the TPM model and firmware version "+
				"(tcg-at-tpmModel and tcg-at-tpmVersion in a subjectAltName directoryName)"))
			return
		}
		endorse01Spec, err = ca.TCGTPMSpecificationFromCSR(csr)
		if err != nil {
			writeError(w, common.BadCSR("endorse-01 certificate request must carry the TPM specification "+
				"(tcg-at-tpmSpecification extension): "+err.Error()))
			return
		}
	}
	var endorse01Endorser *pkix.Extension
	var endorse01Approval *endorsement.Approval
	if isEndorse01 && s.endorsementApprovals != nil {
		var problem *entities.Error
		endorse01Endorser, endorse01Approval, problem = s.endorse01Endorser(ctx, account, order.Identifiers[0].Value, finalizeRequest.EndorsementRequest)
		if problem != nil {
			writeError(w, problem)
			return
		}
		// The taken approval goes back to the store unless the CA issues
		// the EK certificate, so a finalize that fails can be retried.
		defer func() {
			if endorse01Approval != nil {
				s.returnEndorse01Approval(ctx, endorse01Approval)
			}
		}()
	}

	// A permanent-identifier order that is not endorse-01 is a
	// device-attest-01 order: enroll-01 never reaches this point (its CSR is
	// a TCG-CSR-IDEVID, which fails x509.ParseCertificateRequest above and is
	// handled by finalizeTCGCSR instead). Its certificate request's key must
	// be the key a device-attest-01 challenge attested (go-xkms#789) -- a
	// requirement checked here, before the order moves to "processing", so a
	// mismatch is refused as a normal badCSR response rather than leaving the
	// order stranded in "processing". findDeviceAttestation refuses to sign
	// when no validated device-attest-01 challenge left a record to bind
	// against, rather than treat that absence as "not device-attest-01" and
	// sign anyway.
	// attestedIdentity is the device identity the verified evidence carries,
	// for the certificate to assert (device-attest-01 orders only).
	var attestedIdentity string
	if !isEndorse01 && orderHasPermanentIdentifier(order) {
		deviceIdentity, problem := csrPermanentIdentifier(csr)
		if problem != nil {
			writeError(w, problem)
			return
		}
		authzDAO, err := s.storageFactory.AuthorizationDAO(account.ID)
		if err != nil {
			writeError(w, common.ServerInternal("Failed to create authorization DAO"))
			return
		}
		if problem := validated.requireOnly(order.ID, common.ChallengeTypeDeviceAttest01, "certificate"); problem != nil {
			writeError(w, problem)
			return
		}
		rec, problem := s.findDeviceAttestation(ctx, authzDAO, order, deviceIdentity)
		if problem != nil {
			writeError(w, problem)
			return
		}
		if problem := s.bindDeviceAttestationKey(ctx, rec, order, csr); problem != nil {
			writeError(w, problem)
			return
		}
		attestedIdentity = rec.DeviceIdentityValue
	}

	// The CSR and its identifiers are now validated: only from this point can
	// the order meaningfully move to "processing". Any failure past this line
	// must drive the order to a terminal "invalid" state via failOrder rather
	// than leave it stranded. An order replacing a certificate another order
	// already replaces stays "ready" (RFC 9773 Section 5).
	if problem := s.moveToProcessing(ctx, orderDAO, order); problem != nil {
		writeError(w, problem)
		return
	}

	// Perform CAA validation for DNS identifiers before certificate issuance
	// per RFC 8555 Section 8.1, RFC 8659, and RFC 8657 (accounturi /
	// validationmethods).
	if s.caaValidator != nil {
		authzDAO, err := s.storageFactory.AuthorizationDAO(account.ID)
		if err != nil {
			writeError(w, common.ServerInternal("Failed to create authorization DAO"))
			return
		}

		accountURI := s.accountURL(account)

		for _, identifier := range order.Identifiers {
			// Only validate DNS identifiers - skip IP and permanent-identifier types
			if identifier.Type != common.AuthzTypeDNS {
				continue
			}

			// Check if this is a wildcard certificate request
			isWildcard := strings.HasPrefix(identifier.Value, "*.")
			domain := identifier.Value
			if isWildcard {
				// Remove the wildcard prefix for CAA validation
				domain = strings.TrimPrefix(domain, "*.")
			}

			// RFC 8657 Section 4 restricts issuance to the challenge type
			// that actually validated the identifier, so resolve it before
			// invoking the CAA validator.
			validationMethod, err := s.caaValidationMethod(ctx, authzDAO, order, domain, isWildcard)
			if err != nil {
				s.logger.Error("Failed to resolve validated challenge type for CAA",
					"domain", domain, "wildcard", isWildcard, "error", err)
				s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("Failed to resolve validated challenge type for CAA validation"))
				return
			}

			// Perform CAA validation
			if err := s.caaValidator.Validate(ctx, domain, isWildcard, accountURI, validationMethod); err != nil {
				s.logger.Error("CAA validation failed",
					"domain", domain,
					"wildcard", isWildcard,
					"error", err)

				// Check if this is a CAA validation failure
				var caaErr *server.ErrCAAValidationFailed
				if errors.As(err, &caaErr) {
					s.failOrder(ctx, orderDAO, order, account, start, w, common.CAAError(err.Error()))
					return
				}

				// Other errors (DNS errors, etc.) - return as CAA error per RFC
				s.failOrder(ctx, orderDAO, order, account, start, w, common.CAAError(fmt.Sprintf("CAA validation error: %v", err)))
				return
			}

			s.logger.Debug("CAA validation passed",
				"domain", domain,
				"wildcard", isWildcard)
		}
	}

	// Resolve tenant signing CA for multi-tenant deployments
	// This determines which CA should sign the certificate based on:
	// 1. Tenant's purpose-specific intermediate CA (e.g., tpm-endorsement)
	// 2. Tenant's default intermediate CA
	// 3. Tenant's root CA (if no intermediate)
	// 4. Global default CA (fallback)
	var signingCAInfo *entities.SigningCAInfo
	// The purpose follows the challenge that validated the order, never the
	// identifier type: device-attest-01 also validates a permanent
	// identifier, and its device identity is not an EK certificate.
	purpose := entities.CAPurposeGeneral
	if isEndorse01 {
		purpose = entities.CAPurposeTPMEndorsement
	}
	signingCAInfo, err = s.resolveTenantSigningCA(ctx, account, purpose)
	if err != nil {
		s.logger.Error("Failed to resolve tenant signing CA",
			"error", err, "account_id", account.ID, "tenant_id", account.TenantID)
		s.failOrder(ctx, orderDAO, order, account, start, w, tenantSigningCAProblem(err))
		return
	}

	// Get the appropriate signer based on tenant CA configuration. A nil
	// signer means the account is not tenant-bound, or the tenant is
	// explicitly configured (SigningCAInfo.UseGlobalDefault) to use the
	// global CA - never a fallback from an unresolved tenant CA.
	tenantSigner, err := s.getTenantCASigner(ctx, signingCAInfo)
	if err != nil {
		s.logger.Error("Failed to get tenant CA signer",
			"error", err, "tenant_id", account.TenantID)
		s.failOrder(ctx, orderDAO, order, account, start, w, tenantSigningCAProblem(err))
		return
	}

	// Resolve the tenant's own issuer certificate when a tenant-specific
	// signer is in play. The tenant key must never be paired with the
	// global CA's issuer certificate, so there is no fallback here: if the
	// tenant's certificate cannot be retrieved, or its key does not match
	// the tenant signer, issuance fails closed.
	var issuerCert *x509.Certificate
	if tenantSigner != nil {
		issuerCert, err = s.tenantIssuerCertificate(ctx, signingCAInfo)
		if err != nil {
			s.logger.Error("Failed to resolve tenant CA issuer certificate",
				"error", err, "tenant_id", signingCAInfo.TenantID)
			s.failOrder(ctx, orderDAO, order, account, start, w, tenantSigningCAProblem(err))
			return
		}

		if !signerMatchesIssuer(tenantSigner, issuerCert) {
			s.logger.Error("Tenant CA signer does not match issuer certificate",
				"error", ErrTenantSignerIssuerMismatch, "tenant_id", signingCAInfo.TenantID)
			s.failOrder(ctx, orderDAO, order, account, start, w, tenantSigningCAProblem(ErrTenantSignerIssuerMismatch))
			return
		}
	}

	// An SVID is signed only by its tenant's own CA, never the global one,
	// so that each tenant's trust bundle is its own CA.
	if svid != nil && tenantSigner == nil {
		s.failOrder(ctx, orderDAO, order, account, start, w, svidOrderProblem(ErrSVIDTenantCARequired))
		return
	}

	// An endorse-01 order is issued an EK certificate for the identifier's key.
	// Whether this is one was decided above from the challenge that validated
	// the order, so the request that was bound and checked is the request that
	// is issued; device-attest-01 uses permanent-identifier too, and its
	// identity may decode as a key without making it an EK.
	var cert *x509.Certificate
	isEndorse01Order := false
	// ekIssuerCert is the global TPM endorsement intermediate when it signs
	// this order's EK certificate: the issued certificate is verified, and
	// its chain served, under that issuer, not the TLS issuer.
	var ekIssuerCert *x509.Certificate

	if isEndorse01 {
		ekPubKey := endorse01Key
		// This is an endorse-01 order - issue EK certificate with TCG/TP extensions
		isEndorse01Order = true

		ekRequest := &ca.CertificateRequest{
			Subject: ca.Subject{
				CommonName: csr.Subject.CommonName,
			},
			PermanentID: order.Identifiers[0].Value,
			TenantID:    issuanceTenant(account),
		}

		// Validated with the CSR, before the order moved to processing.
		ekRequest.TPMManufacturer = endorse01Manufacturer
		ekRequest.TPMModel = endorse01Model
		ekRequest.TPMFirmwareVersion = endorse01Firmware
		ekRequest.TPMSpecification = endorse01Spec
		// The approving admin, looked up before the order moved to processing.
		if endorse01Endorser != nil {
			ekRequest.ExtraExtensions = append(ekRequest.ExtraExtensions, *endorse01Endorser)
		}

		// Copy organization info from CSR if available. The organizational
		// unit is the account's tenant, never the CSR's.
		if len(csr.Subject.Organization) > 0 {
			ekRequest.Subject.Organization = csr.Subject.Organization[0]
		}
		if len(csr.Subject.Country) > 0 {
			ekRequest.Subject.Country = csr.Subject.Country[0]
		}
		if len(csr.Subject.Locality) > 0 {
			ekRequest.Subject.Locality = csr.Subject.Locality[0]
		}
		if len(csr.Subject.Province) > 0 {
			ekRequest.Subject.Province = csr.Subject.Province[0]
		}

		// Add SANs from CSR. matchesEndorse01Identifier has already
		// rejected email/URI SANs and any DNS/IP SAN not present in the
		// order's authorized identifiers, so every name copied here was
		// already authorized.
		if len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0 {
			ekRequest.SANS = &ca.SubjectAlternativeNames{
				DNS: csr.DNSNames,
			}
			for _, ip := range csr.IPAddresses {
				ekRequest.SANS.IPs = append(ekRequest.SANS.IPs, ip.String())
			}
		}

		// Issue EK certificate using tenant CA if available
		if tenantSigner != nil && issuerCert != nil {
			ekRequest.Signer = tenantSigner
			ekRequest.IssuerCert = issuerCert
		} else {
			// Resolved before issuance, so a CA without an endorsement
			// intermediate refuses before the approval is consumed.
			ekIssuerCert, err = s.globalEndorsementIssuer()
			if err != nil {
				s.logger.Error("No TPM endorsement intermediate for EK issuance", "error", err)
				s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("No TPM endorsement intermediate is configured"))
				return
			}
		}
		// The EK certificate bypasses the issuer and is never CT-logged.
		// The EK is the TPM's own key, not the CSR's subject key, so the
		// issuer's CSR pipeline cannot apply. Its certificate identifies
		// the TPM itself (TCG DevID v1.1 §3.11), and logging it would
		// publish a permanent, correlatable device identifier that TCG
		// DevID v1.1 §11 keeps private. CT exists to audit Web PKI
		// certificates (RFC 6962 §1), not private device identities.
		// The token is the EK credential activation the endorse-01
		// challenge completed (#2875); the CA spends it and refuses unless
		// it names this EK and this tenant.
		cert, err = s.ca.IssueEKCertificate(r.Context(), ekRequest, ekPubKey, endorse01Activation(validated))
		if err != nil {
			s.logger.Error("Failed to issue EK certificate", "error", err)
			s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("Failed to issue EK certificate"))
			return
		}
		// The CA issued the EK certificate: the approval is consumed.
		endorse01Approval = nil
	}

	if !isEndorse01Order {
		// Execute pre-issuance hooks before certificate signing
		if s.params != nil && s.params.PreIssuanceHooks != nil && s.params.PreIssuanceHooks.Count() > 0 {
			// Resolve compliance configuration for this account
			complianceConfig := s.resolveTenantComplianceConfig(ctx, account)

			preHookCtx := &PreIssuanceHookContext{
				Context:          ctx,
				Order:            order,
				CSR:              csr,
				ClientIP:         r.RemoteAddr,
				IsTCGCSR:         false,
				ComplianceConfig: complianceConfig,
			}

			s.logger.Info("Executing pre-issuance hooks",
				"hook_count", s.params.PreIssuanceHooks.Count(),
				"is_tcg_csr", false,
				"client_ip", r.RemoteAddr,
				"compliance_enabled", complianceConfig != nil && complianceConfig.Enabled)

			if err := s.params.PreIssuanceHooks.Execute(preHookCtx); err != nil {
				s.logger.Warn("Pre-issuance hook failed, blocking certificate issuance",
					"error", err,
					"order_id", order.ID,
					"account_id", account.ID)
				s.failOrder(ctx, orderDAO, order, account, start, w,
					common.Unauthorized(fmt.Sprintf("Pre-issuance check failed: %v", err)))
				return
			}
		}

		// Standard certificate or device-attest-01 - sign the CSR
		signOpts := &ca.SignOptions{TenantID: issuanceTenant(account)}

		// The certificate asserts the identity the attestation established,
		// as the RFC 4043 permanentIdentifier otherName. It is the issuer's
		// statement, taken from the verified evidence: the CA copies no
		// otherName a CSR requests, so without this the certificate would
		// carry no device identity at all.
		if attestedIdentity != "" {
			identifier, err := ca.MarshalPermanentIdentifier(attestedIdentity, nil)
			if err != nil {
				s.logger.Error("Failed to encode the attested device identity", "error", err, "order_id", order.ID)
				s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("Failed to encode device identity"))
				return
			}
			signOpts.OtherNames = []ca.OtherName{{TypeID: ca.OIDPermanentIdentifier, Value: identifier}}
		}
		// Use tenant CA if available
		if tenantSigner != nil && issuerCert != nil {
			signOpts.Signer = tenantSigner
			signOpts.IssuerCert = issuerCert
		}
		// x509-svid takes its names from the issuer only: the order's SPIFFE
		// ID is the one URI SAN, and the CA stamps the tenant in OU[0].
		if svid != nil {
			signOpts.Profile = ca.ProfileNameX509SVID
			signOpts.TenantID = svid.TenantID
			signOpts.Subject = &ca.Subject{}
			signOpts.SANS = &ca.SubjectAlternativeNames{URIs: []string{svid.String()}}
		}

		// Execute pre-sign extension hooks and append returned extensions and
		// the names the hooks granted to signOpts.
		if s.preSignHooks != nil && s.preSignHooks.Count() > 0 {
			preSignCtx := &OrderPreSignHookContext{
				Context:             ctx,
				Order:               order,
				CSR:                 csr,
				ClientIP:            r.RemoteAddr,
				IsTCGCSR:            false,
				ValidatedChallenges: validated.types(),
			}
			extraExts, hookErr := s.preSignHooks.Execute(preSignCtx)
			if hookErr == nil {
				signOpts.SANS, hookErr = withURISANs(signOpts.SANS, preSignCtx.URIs, extraExts)
			}
			if hookErr != nil {
				s.logger.Warn("Pre-sign hook failed, aborting certificate issuance",
					"error", hookErr,
					"order_id", order.ID,
					"account_id", account.ID)
				s.failOrder(ctx, orderDAO, order, account, start, w,
					common.ServerInternal(fmt.Sprintf("Pre-sign hook failed: %v", hookErr)))
				return
			}
			signOpts.ExtraExtensions = append(signOpts.ExtraExtensions, extraExts...)
		}

		// RFC 8555 §7.4: the Issuer checks the key with goodkey, reserves the
		// serial (RFC 5280 §4.1.2.2) and has the CA sign a linted
		// precertificate and then the linted final certificate. Only a
		// verified device identity gets the issuer whose linter admits its
		// permanentIdentifier otherName, and only an x509-svid order the one
		// whose linter admits its SPIFFE URI SAN.
		// The crypto policies rate the CA before it produces either
		// signature, as they do for the XKMS issuance verbs.
		if err := s.permitIssuerSignature(ctx, issuanceTenant(account), signOpts.IssuerCert); err != nil {
			s.logger.Warn("Certificate issuance refused by the issuer signature policy",
				"error", err, "order_id", order.ID, "account_id", account.ID)
			s.failOrder(ctx, orderDAO, order, account, start, w, common.Unauthorized("The crypto policy does not allow the issuer's signature"))
			return
		}
		issuer := s.issuer
		switch {
		case attestedIdentity != "":
			issuer = s.deviceIssuer
		case svid != nil:
			issuer = s.svidIssuer
		}
		issued, issueErr := issuer.Issue(r.Context(), &issuance.Request{
			CSR:      csr,
			Options:  *signOpts,
			Actor:    "account:" + auditAccountID(account.ID),
			Resource: "order:" + strconv.FormatUint(order.ID, 10),
		})
		if issueErr != nil {
			s.logger.Warn("Certificate issuance refused",
				"error", issueErr,
				"order_id", order.ID,
				"account_id", account.ID)
			s.failOrder(ctx, orderDAO, order, account, start, w, issuanceProblem(issueErr))
			return
		}
		cert = issued.Certificate
	}

	// The certificate's full serial number - never truncated - is its
	// identity for ACME purposes: the ID stored on the ACMECertificate
	// record and the "id" path segment of its certificate URL. X.509 serial
	// numbers can be up to 20 octets (RFC 5280 Section 4.1.2.2), well beyond
	// uint64, so the canonical lowercase-hex encoding used elsewhere in this
	// codebase for certificate serials is used here too (see
	// pkg/xkms.servicer_ca.go and pkg/api/grpc/service_ca.go).
	if cert.SerialNumber == nil {
		s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("Certificate serial number is nil"))
		return
	}
	serialNumber = cert.SerialNumber.Text(16)

	// Verify the certificate as a final sanity check before delivering to
	// the client: it must chain to the CA that signed it.
	verifyIssuer := issuerCert
	if ekIssuerCert != nil {
		verifyIssuer = ekIssuerCert
	}
	if err := s.verifyIssued(cert, verifyIssuer); err != nil {
		s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("Failed to verify certificate"))
		return
	}

	// Encode the certificate to PEM, followed by the issuing chain so the
	// body matches the application/pem-certificate-chain media type it is
	// served under (RFC 8555 §7.4.2).
	switch {
	case ekIssuerCert != nil:
		pem = s.appendEndorsementChain(encodeCertificatePEM(cert.Raw), ekIssuerCert)
	case issuerCert != nil:
		// A tenant CA signed: the chain is that CA's and its parents',
		// never the global CA's bundle, which lacks the tenant issuer.
		pem = s.appendTenantIssuingChain(ctx, encodeCertificatePEM(cert.Raw), signingCAInfo, issuerCert)
	default:
		pem = s.appendIssuingChain(encodeCertificatePEM(cert.Raw))
	}

	// The CA has signed: the certificate exists in the world from here on, so
	// it is audited now rather than after delivery. A finalization hook or a
	// storage failure below may still abort the response, but it cannot unsign
	// the certificate, and an audit trail that omitted it would be wrong.
	var rooting []map[string]interface{}
	if isEndorse01Order {
		// Whether the EK was proven to be rooted in hardware is part of the
		// record (go-xkms#2819).
		rooting = append(rooting, endorseCertificateDetails(validated))
	}
	if auditErr := s.recordAudit(audit.EventCertificateIssued, audit.LogCertificateIssued(auditContext(r), s.auditLog,
		auditAccountID(account.ID),
		strconv.FormatUint(order.ID, 10),
		cert.Subject.CommonName,
		auditValidityDays(cert),
		cert.SerialNumber.String(), rooting...)); auditErr != nil {
		s.failOrder(ctx, orderDAO, order, account, start, w, common.ServerInternal("Failed to record audit event"))
		return
	}

	// Execute order finalization hooks if registered
	// The finalize hooks see this context before persistence; the commit
	// hooks see the same context in sendFinalizeResponse after the saves.
	var hookCtx *OrderFinalizeHookContext
	if s.params != nil && (s.params.OrderFinalizeHooks != nil || s.params.OrderFinalizeCommitHooks != nil) {
		hookCtx = &OrderFinalizeHookContext{
			Context:        ctx,
			Order:          order,
			Certificate:    cert,
			CertificatePEM: pem,
			CSR:            csr,
			ClientIP:       r.RemoteAddr,
			IsTCGCSR:       false,
		}
	}

	if s.params != nil && s.params.OrderFinalizeHooks != nil {
		s.logger.Info("Executing order finalization hooks",
			"hook_count", s.params.OrderFinalizeHooks.Count(),
			"is_tcg_csr", false,
			"client_ip", r.RemoteAddr)

		if err := s.params.OrderFinalizeHooks.Execute(hookCtx); err != nil {
			// A hook vetoed issuance: an earlier hook may have staged
			// state, so the commit hooks undo it with the veto error.
			s.runOrderFinalizeCommitHooks(hookCtx, err)
			s.failOrder(ctx, orderDAO, order, account, start, w,
				common.ServerInternal(fmt.Sprintf("Order finalization hook failed: %v", err)))
			return
		}
	} else {
		s.logger.Warn("No order finalization hooks registered",
			"params_nil", s.params == nil,
			"hooks_nil", s.params != nil && s.params.OrderFinalizeHooks == nil)
	}

	// Send the final order response
	s.sendFinalizeResponse(ctx, orderDAO, order, account, start, serialNumber, cert.NotAfter, pem, hookCtx, w)
}

// sendFinalizeResponse sends the final order response to the client. It is
// the single success sink for OrderFinalizeHandler (the standard x509 CSR
// path and the TCG-CSR-IDEVID path both funnel through it), so it is also
// where a completed order stops counting as active and where issuance is
// recorded as successful: account carries the tenant scope for the
// tenant-aware counters, and start is when OrderFinalizeHandler began, used
// to observe the finalize call's total latency. The stored record expires
// at expiresAt, the NotAfter of the certificate whose serial is
// serialNumber: profiles fix lifetimes other than 90 days (publisher: 365),
// and an enroll-01 response carries the IAK before the IDevID it records.
func (s *RestService) sendFinalizeResponse(
	ctx context.Context,
	orderDAO qrdbsdk.GenericDAO[*entities.ACMEOrder],
	order *entities.ACMEOrder,
	account *entities.ACMEAccount,
	start time.Time,
	serialNumber string,
	expiresAt time.Time,
	pem []byte,
	hookCtx *OrderFinalizeHookContext,
	w http.ResponseWriter) {

	certURL := fmt.Sprintf("%s/acme/cert/%s", s.baseRESTURI, serialNumber)

	certificate := &entities.ACMECertificate{
		Serial:    serialNumber,
		CertURL:   certURL,
		PEM:       string(pem),
		IssuedAt:  time.Now(),
		ExpiresAt: expiresAt,
	}

	certDAO, err := s.storageFactory.CertificateDAO()
	if err != nil {
		s.runOrderFinalizeCommitHooks(hookCtx, err)
		writeError(w, common.ServerInternal("Failed to create certificate DAO"))
		return
	}
	if err := storage.SaveCertificateNoCollision(ctx, certDAO, certificate); err != nil {
		var collisionErr *storage.CertificateSerialCollisionError
		if errors.As(err, &collisionErr) {
			s.logger.Error("Certificate storage row collision on issuance",
				"wanted_serial", collisionErr.Wanted,
				"existing_serial", collisionErr.Existing)
		}
		s.runOrderFinalizeCommitHooks(hookCtx, err)
		writeError(w, common.ServerInternal("Failed to save certificate"))
		return
	}

	order.Status = common.StatusValid
	order.Certificate = certURL
	if err := s.saveOrderState(ctx, orderDAO, order); err != nil {
		s.runOrderFinalizeCommitHooks(hookCtx, err)
		writeError(w, common.ServerInternal("Failed to update order"))
		return
	}

	// Both the certificate and the order are persisted: the commit hooks may
	// now make the consumer's state durable.
	s.runOrderFinalizeCommitHooks(hookCtx, nil)

	metrics.DecActiveOrders()
	if account.TenantID != "" {
		metrics.DecTenantActiveOrders(account.TenantID)
	}
	metrics.NewMetricsCollector(account.TenantID).RecordCertificateIssued()
	metrics.ObserveCertificateIssuanceDuration(time.Since(start).Seconds())

	s.orderResponse(w, order)
}

// runOrderFinalizeCommitHooks runs the registered order finalize commit hooks
// once, after persistence was attempted: persistErr is nil when the
// certificate and the order were both saved, the save error otherwise. The
// hooks cannot change the response.
func (s *RestService) runOrderFinalizeCommitHooks(hookCtx *OrderFinalizeHookContext, persistErr error) {
	if hookCtx == nil || s.params == nil || s.params.OrderFinalizeCommitHooks == nil {
		return
	}
	s.logger.Info("Executing order finalize commit hooks",
		"hook_count", s.params.OrderFinalizeCommitHooks.Count())
	s.params.OrderFinalizeCommitHooks.Execute(hookCtx, persistErr)
}

// matchesIdentifier verifies that a CSR's complete identity set corresponds
// exactly to the order's authorized identifiers, per RFC 8555 Section 7.4.
//
// An order carrying a permanent-identifier identifier (enroll-01,
// device-attest-01) is delegated to matchesPermanentIdentifierOrder in full:
// every identifier the order authorizes - permanent-identifier as well as
// any accompanying dns/ip identifiers - must be satisfied, and the CSR's
// Subject Common Name is never consulted, since RFC 4043 defines the
// permanent identifier as a subjectAltName otherName, not a name in the
// subject DN. The endorse-01 flow, where the order's permanent identifier is
// the EK public key being certified rather than a name the CSR carries,
// uses matchesEndorse01Identifier instead and never reaches this branch.
//
// Otherwise the CSR's Subject Common Name together with every DNS and IP
// Subject Alternative Name must correspond exactly to the order's
// identifiers. Both directions are checked: a name the CSR carries that the
// order did not authorize is rejected (this is what previously let
// unauthorized SAN issuance through, since only the CommonName was ever
// compared), and an authorized identifier the CSR omits is also rejected. A
// CSR with no CommonName is valid as long as its SANs alone cover the
// authorized set exactly.
//
// Email address and URI SANs are never permitted in an ACME CSR and are
// rejected outright in either case, since the CA has no order-identifier
// type to authorize them against and RFC 8555 orders only ever carry "dns"
// or "ip" identifiers (aside from the permanent-identifier extension).
func matchesIdentifier(
	csr *x509.CertificateRequest,
	order *entities.ACMEOrder) (bool, error) {

	if len(csr.EmailAddresses) > 0 {
		return false, common.MalformedError("CSR must not contain email address SANs", nil)
	}
	if len(csr.URIs) > 0 {
		return false, common.MalformedError("CSR must not contain URI SANs", nil)
	}

	var permanentIDs []string
	authorized := make(map[string]bool, len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		switch identifier.Type {
		case common.AuthzTypeDNS, common.AuthzTypeIP:
			authorized[identifier.Value] = true
		case common.AuthzTypePermanentIdentifier:
			permanentIDs = append(permanentIDs, identifier.Value)
		default:
			return false,
				common.UnsupportedIdentifier(fmt.Sprintf("Invalid identifier: %s", identifier.Type))
		}
	}

	if len(permanentIDs) > 0 {
		return matchesPermanentIdentifierOrder(csr, permanentIDs, authorized)
	}

	requested := make(map[string]bool, len(csr.DNSNames)+len(csr.IPAddresses)+1)
	if csr.Subject.CommonName != "" {
		requested[csr.Subject.CommonName] = true
	}
	for _, name := range csr.DNSNames {
		requested[name] = true
	}
	for _, ip := range csr.IPAddresses {
		requested[ip.String()] = true
	}

	if len(requested) == 0 || len(requested) != len(authorized) {
		return false, nil
	}
	for name := range requested {
		if !authorized[name] {
			return false, nil
		}
	}
	return true, nil
}

// orderHasPermanentIdentifier reports whether any of the order's identifiers
// is a permanent-identifier, wherever it sits in the list: a device-attest-01
// authorization can accompany dns or ip identifiers in the same order, and
// the key binding it exists for must not depend on which one is listed first.
func orderHasPermanentIdentifier(order *entities.ACMEOrder) bool {
	for _, identifier := range order.Identifiers {
		if identifier.Type == common.AuthzTypePermanentIdentifier {
			return true
		}
	}
	return false
}

// csrPermanentIdentifier reads the permanent identifier a certificate request
// names from its RFC 4043 permanentIdentifier otherName (OID
// 1.3.6.1.5.5.7.8.3) inside its subjectAltName. The request must carry
// exactly that one otherName and no other; anything else is badCSR.
func csrPermanentIdentifier(csr *x509.CertificateRequest) (string, *entities.Error) {
	otherNames, err := ca.ParseOtherNames(csr.Extensions)
	if err != nil {
		return "", common.BadCSR(fmt.Sprintf("certificate request subjectAltName could not be decoded: %v", err))
	}

	var value string
	found := false
	for _, other := range otherNames {
		if !other.TypeID.Equal(ca.OIDPermanentIdentifier) {
			return "", common.BadCSR(fmt.Sprintf(
				"certificate request subjectAltName carries an otherName (%s) the order does not authorize",
				other.TypeID))
		}
		if found {
			return "", common.BadCSR(
				"certificate request subjectAltName carries more than one permanentIdentifier otherName")
		}
		parsed, err := ca.ParsePermanentIdentifierExtension(other.Value)
		if err != nil {
			return "", common.BadCSR("certificate request permanentIdentifier otherName could not be decoded")
		}
		value = parsed.IdentifierValue
		found = true
	}
	if !found {
		return "", common.BadCSR(
			"certificate request subjectAltName must carry an RFC 4043 permanentIdentifier otherName " +
				"(OID 1.3.6.1.5.5.7.8.3)")
	}
	return value, nil
}

// matchesPermanentIdentifierOrder validates a permanent-identifier order's
// CSR (enroll-01 or device-attest-01, arriving as a standard x509 CSR rather
// than a TCG-CSR-IDEVID) against every identifier the order authorizes.
//
// The permanent identifier is read from the CSR's RFC 4043
// permanentIdentifier otherName (OID 1.3.6.1.5.5.7.8.3) inside its
// subjectAltName extension - never from the Subject Common Name, which is
// unauthenticated display text a client controls freely. A CSR missing the
// otherName, carrying more than one, or carrying any other otherName is
// rejected as badCSR: the shape of the request is wrong regardless of the
// order. A CSR whose otherName decodes but names a value the order did not
// authorize, or whose DNS/IP SANs are not exactly the order's authorized
// dns/ip identifiers, is rejected as rejectedIdentifier: the request is
// well-formed but asserts an identity the order does not grant.
func matchesPermanentIdentifierOrder(
	csr *x509.CertificateRequest,
	permanentIDs []string,
	authorizedNames map[string]bool) (bool, error) {

	permanentIdentifierValue, problem := csrPermanentIdentifier(csr)
	if problem != nil {
		return false, problem
	}

	authorizedPermanentIDs := make(map[string]bool, len(permanentIDs))
	for _, id := range permanentIDs {
		authorizedPermanentIDs[id] = true
	}
	if !authorizedPermanentIDs[permanentIdentifierValue] {
		return false, common.RejectedIdentifier(
			"certificate request permanent identifier is not authorized by the order")
	}

	requested := make(map[string]bool, len(csr.DNSNames)+len(csr.IPAddresses))
	for _, name := range csr.DNSNames {
		requested[name] = true
	}
	for _, ip := range csr.IPAddresses {
		requested[ip.String()] = true
	}
	if len(requested) != len(authorizedNames) {
		return false, common.RejectedIdentifier(
			"certificate request DNS/IP names do not match the order's authorized identifiers")
	}
	for name := range requested {
		if !authorizedNames[name] {
			return false, common.RejectedIdentifier(fmt.Sprintf(
				"certificate request contains a name the order did not authorize: %s", name))
		}
	}
	return true, nil
}

// matchesEndorse01Identifier validates a permanent-identifier order's CSR
// for the endorse-01 flow, where the order's identifier is the EK public
// key being certified rather than a name the CSR is expected to carry. The
// permanent-identifier comparison performed by matchesIdentifier is
// intentionally left out here - that identity was already authorized when
// the endorse-01 challenge was validated - but every other identity the CSR
// carries must still correspond exactly to the order's authorized DNS/IP
// identifiers, and email/URI SANs remain forbidden, exactly as in
// matchesIdentifier.
func matchesEndorse01Identifier(
	csr *x509.CertificateRequest,
	order *entities.ACMEOrder) (bool, error) {

	if len(csr.EmailAddresses) > 0 {
		return false, common.MalformedError("CSR must not contain email address SANs", nil)
	}
	if len(csr.URIs) > 0 {
		return false, common.MalformedError("CSR must not contain URI SANs", nil)
	}

	authorized := make(map[string]bool, len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		switch identifier.Type {
		case common.AuthzTypeDNS, common.AuthzTypeIP:
			authorized[identifier.Value] = true
		case common.AuthzTypePermanentIdentifier:
			// The permanent identifier is the EK public key authorized during
			// the endorse-01 challenge, not a name the CSR carries. It is
			// intentionally excluded from the CSR name comparison below.
		default:
			return false,
				common.UnsupportedIdentifier(fmt.Sprintf("Invalid identifier: %s", identifier.Type))
		}
	}

	requested := make(map[string]bool, len(csr.DNSNames)+len(csr.IPAddresses))
	for _, name := range csr.DNSNames {
		requested[name] = true
	}
	for _, ip := range csr.IPAddresses {
		requested[ip.String()] = true
	}

	if len(requested) != len(authorized) {
		return false, nil
	}
	for name := range requested {
		if !authorized[name] {
			return false, nil
		}
	}
	return true, nil
}

// endorse01TPMManufacturer returns the TCG TPM manufacturer code to record in
// an endorse-01 EK certificate.
//
// A TPM that needs endorse-01 has no manufacturer EK certificate, so the code a
// later enroll-01 names it by (TCG DevID v1 r12 §8.1) can come only from the
// device: it asserts the code in its certificate request, as a subjectAltName
// directoryName in the TCG EK Credential Profile form. The claim carries no
// more assurance than the EK public key the same order asserts. When the
// account's external account binding names a manufacturer, the claim must
// match it, so an operator who registered the device bounds what it may assert.
func (s *RestService) endorse01TPMManufacturer(
	ctx context.Context,
	account *entities.ACMEAccount,
	csr *x509.CertificateRequest) (string, *entities.Error) {

	manufacturer, err := ca.TCGTPMManufacturerFromCSR(csr)
	if err != nil {
		return "", common.BadCSR("endorse-01 certificate request must carry the TPM manufacturer code " +
			"(tcg-at-tpmManufacturer in a subjectAltName directoryName)")
	}
	if err := ca.ValidateTCGTPMManufacturer(manufacturer); err != nil {
		return "", common.BadCSR(err.Error())
	}

	if _, err := s.storageFactory.ExternalAccountBindingDAO(); err != nil {
		s.logger.Error("Failed to create EAB DAO for endorse-01 manufacturer binding",
			"error", err.Error(), "account_id", account.ID)
		return "", common.ServerInternal("Failed to resolve external account binding")
	}
	validator := newEndorseValidator(newBindingLookup(s.storageFactory), s.endorseEABRequired, s.endorseDeviceIDMetaKey)
	bound, err := validator.BoundTPMManufacturer(ctx, account)
	if err != nil {
		s.logger.Error("Failed to resolve the TPM manufacturer bound by the external account binding",
			"error", err.Error(), "account_id", account.ID)
		if errors.Is(err, ErrEndorseEABNotFound) || errors.Is(err, ErrEndorseEABInvalid) {
			return "", common.Unauthorized("Account not authorized for endorse-01: " + err.Error())
		}
		return "", common.ServerInternal("Failed to resolve external account binding")
	}
	if bound != "" && !strings.EqualFold(bound, manufacturer) {
		s.logger.Warn("endorse-01 TPM manufacturer does not match the external account binding",
			"account_id", account.ID, "asserted", manufacturer, "authorized", bound)
		return "", common.Unauthorized(fmt.Sprintf(
			"TPM manufacturer %s does not match %s authorized by the external account binding",
			manufacturer, bound))
	}
	return manufacturer, nil
}

// decodeEndorse01PublicKey attempts to decode a permanent-identifier order's
// identifier value as a base64url-encoded PKIX public key. This is what
// distinguishes an endorse-01 order - where the identifier IS the EK public
// key being certified - from a device-attest-01 order, where the identifier
// is an IP address or hostname. Returns the parsed key and true on success.
func decodeEndorse01PublicKey(identifierValue string) (crypto.PublicKey, bool) {
	ekPubKeyBytes, err := base64.RawURLEncoding.DecodeString(identifierValue)
	if err != nil {
		return nil, false
	}
	ekPubKey, err := x509.ParsePKIXPublicKey(ekPubKeyBytes)
	if err != nil {
		return nil, false
	}
	return ekPubKey, true
}

// failOrder transitions an order to the terminal "invalid" status with the
// given error and writes the error response. It must be used for every
// failure that occurs once the order has moved to "processing": per RFC
// 8555 Section 7.1.6, an order the CA cannot fulfill must reach a terminal
// state with its error field populated, never remain stranded in
// "processing" indefinitely. Being the single failure sink for
// OrderFinalizeHandler also makes it the single place a failed finalize is
// recorded: account carries the tenant scope for the tenant-aware counters,
// and start is when OrderFinalizeHandler began, used to observe the
// finalize call's total latency even on failure.
func (s *RestService) failOrder(
	ctx context.Context,
	orderDAO qrdbsdk.GenericDAO[*entities.ACMEOrder],
	order *entities.ACMEOrder,
	account *entities.ACMEAccount,
	start time.Time,
	w http.ResponseWriter,
	acmeErr *entities.Error) {

	order.Status = common.StatusInvalid
	order.Error = acmeErr
	if saveErr := s.saveOrderState(ctx, orderDAO, order); saveErr != nil {
		s.logger.Error("Failed to persist invalid order status",
			"error", saveErr, "order_id", order.ID)
	}
	metrics.DecActiveOrders()
	if account.TenantID != "" {
		metrics.DecTenantActiveOrders(account.TenantID)
	}
	metrics.RecordError("issuance_failed")
	metrics.ObserveCertificateIssuanceDuration(time.Since(start).Seconds())
	writeError(w, acmeErr)
}

// caaValidationMethod returns the RFC 8657 method-label (e.g. "http-01",
// "dns-01") of the challenge that validated the order's authorization for
// domain, so the CAA validator can enforce a record's validationmethods
// parameter (RFC 8657 Section 4). It matches authorizations by identifier
// value and wildcard flag, since a wildcard and non-wildcard identifier for
// the same domain name are authorized separately per RFC 8555 Section 7.1.3.
func (s *RestService) caaValidationMethod(
	ctx context.Context,
	authzDAO qrdbsdk.GenericDAO[*entities.ACMEAuthorization],
	order *entities.ACMEOrder,
	domain string,
	isWildcard bool,
) (string, error) {

	for _, authzURL := range order.Authorizations {
		pieces := strings.Split(authzURL, "/")
		authzID, err := strconv.ParseUint(pieces[len(pieces)-1], 10, 64)
		if err != nil {
			s.logger.Error("Failed to parse authorization ID from URL for CAA validation",
				"authz_url", authzURL, "error", err)
			return "", ErrCAAAuthorizationLookup
		}

		authz, err := authzDAO.Get(ctx, authzID)
		if err != nil {
			s.logger.Error("Failed to retrieve authorization for CAA validation",
				"authz_id", authzID, "error", err)
			return "", ErrCAAAuthorizationLookup
		}

		if authz.Identifier.Type != common.AuthzTypeDNS ||
			!strings.EqualFold(authz.Identifier.Value, domain) ||
			authz.Wildcard != isWildcard {
			continue
		}

		for _, challenge := range authz.Challenges {
			if challenge.Status == common.StatusValid {
				return challenge.Type, nil
			}
		}

		s.logger.Error("Authorization has no validated challenge for CAA validation",
			"authz_id", authzID, "domain", domain, "wildcard", isWildcard)
		return "", ErrCAAChallengeNotValidated
	}

	s.logger.Error("No authorization found for CAA-validated identifier",
		"domain", domain, "wildcard", isWildcard, "order_id", order.ID)
	return "", ErrCAAAuthorizationNotFound
}

// Finalize a TCG-CSR-IDEVID for a successful enroll-01 challenge verification.
// validatedChallenges are the attestation challenge types that validated the
// order; they reach the pre-sign hooks as OrderPreSignHookContext.ValidatedChallenges.
//
// The IAK and IDevID certificates issued here are never CT-logged. They
// bind a device's model and serial number to keys rooted in its EK (TCG
// DevID v1.1 §3.11), and TCG DevID v1.1 §11 keeps that identity private.
// CT exists to audit Web PKI certificates (RFC 6962 §1), and a public log
// would make the device identity permanent and correlatable.
func (s *RestService) finalizeTCGCSR(
	ip string,
	csrDER []byte,
	r *http.Request,
	account *entities.ACMEAccount,
	order *entities.ACMEOrder,
	validatedChallenges []string,
) (string, time.Time, []byte, *OrderFinalizeHookContext, error) {
	var pem []byte
	ctx := r.Context()

	// Unmarshal the TCG-CSR-IDEVID
	tcgCSR, err := xkmssdk.UnmarshalIDevIDCSR(csrDER)
	if err != nil {
		return "", time.Time{}, nil, nil, common.MalformedError("Failed to parse TCG-CSR-IDEVID", nil)
	}

	// Read the EK certificate as the challenge does, one DER certificate or a
	// PEM bundle with the leaf first, and before anything is signed.
	ekcert, _, err := evidence.ParseEKCertificateChain(tcgCSR.CsrContents.EkCert)
	if err != nil {
		return "", time.Time{}, nil, nil, common.BadCSR("Failed to parse EK certificate")
	}

	// Get the CA's issuing certificate to populate the subject fields
	// Use TrustedIntermediate if available, otherwise TrustedRoot
	caCert, err := s.ca.TrustedIntermediate()
	if err != nil || caCert == nil {
		caCert, err = s.ca.TrustedRoot()
		if err != nil {
			return "", time.Time{}, nil, nil, common.ServerInternal("Failed to get CA certificate")
		}
	}

	// Build the IDevID common name and internal CSR request object -

	// The TCG specifications regarding the TCG-CSR-IDEVID structure don't
	// provide the needed x509 PKIX subject for the client to send a proper
	// CSR. For now, this will only support "enterprise enrollments" where
	// it's assumed all devices are part of the same enterprise / domain as
	// this ACME server, but in the future, this will be extended to support
	// any domain via the TCG-CSR-IDEVID prodCAData field, where it will store
	// the necessary PKIX attributes. This, along with each platform having it's
	// own CA with cross-signing abilities, enables a decentralized, private
	// PKI Web of Trust between platforms.

	// Construct the common name for the certificate using the device
	// product model and serial number
	idevidCN := fmt.Sprintf("%s-%s",
		tcgCSR.CsrContents.ProdModel,
		tcgCSR.CsrContents.ProdSerial)

	// Build the IDevID certificate request using CA subject information.
	// The organizational unit is the account's tenant, not the CA's.
	organization := ""
	country := ""
	locality := ""
	province := ""
	if len(caCert.Subject.Organization) > 0 {
		organization = caCert.Subject.Organization[0]
	}
	if len(caCert.Subject.Country) > 0 {
		country = caCert.Subject.Country[0]
	}
	if len(caCert.Subject.Locality) > 0 {
		locality = caCert.Subject.Locality[0]
	}
	if len(caCert.Subject.Province) > 0 {
		province = caCert.Subject.Province[0]
	}

	tcgCSRRequest := &ca.CertificateRequest{
		Subject: ca.Subject{
			CommonName:   idevidCN,
			Organization: organization,
			Country:      country,
			Locality:     locality,
			Province:     province,
		},
		TenantID: issuanceTenant(account),
	}

	// Execute pre-issuance hooks before TCG-CSR signing
	if s.params != nil && s.params.PreIssuanceHooks != nil && s.params.PreIssuanceHooks.Count() > 0 {
		// Resolve compliance configuration for this account
		complianceConfig := s.resolveTenantComplianceConfig(ctx, account)

		// Build TCG enrollment data for hook context
		tcgData := &TCGEnrollmentData{
			ProductModel:         string(tcgCSR.CsrContents.ProdModel),
			ProductSerial:        string(tcgCSR.CsrContents.ProdSerial),
			PermanentIdentifier:  idevidCN,
			EKCertificate:        ekcert,
			AttestationPublicKey: tcgCSR.CsrContents.AttestPub,
			SigningPublicKey:     tcgCSR.CsrContents.SigningPub,
			EventLog:             tcgCSR.CsrContents.BootEvntLog,
			ProdCaData:           tcgCSR.CsrContents.ProdCaData,
		}

		preHookCtx := &PreIssuanceHookContext{
			Context:          ctx,
			Order:            order,
			ClientIP:         ip,
			IsTCGCSR:         true,
			TCGData:          tcgData,
			ComplianceConfig: complianceConfig,
		}

		s.logger.Info("Executing pre-issuance hooks for TCG-CSR",
			"hook_count", s.params.PreIssuanceHooks.Count(),
			"is_tcg_csr", true,
			"client_ip", ip,
			"product_model", string(tcgCSR.CsrContents.ProdModel),
			"product_serial", string(tcgCSR.CsrContents.ProdSerial),
			"compliance_enabled", complianceConfig != nil && complianceConfig.Enabled,
			"prodcadata_size", len(tcgCSR.CsrContents.ProdCaData),
			"eventlog_size", len(tcgCSR.CsrContents.BootEvntLog))

		if err := s.params.PreIssuanceHooks.Execute(preHookCtx); err != nil {
			s.logger.Warn("Pre-issuance hook failed for TCG-CSR, blocking certificate issuance",
				"error", err,
				"order_id", order.ID,
				"account_id", account.ID,
				"product_serial", string(tcgCSR.CsrContents.ProdSerial))
			return "", time.Time{}, nil, nil, common.Unauthorized(fmt.Sprintf("Pre-issuance check failed: %v", err))
		}
	}

	// Execute pre-sign extension hooks and append returned extensions to the IDevID request.
	// SignTCGCSRIDevID puts the request's ExtraExtensions and SANS in the IDevID certificate
	// only, and encodes the SANS in one extension with the otherNames both certificates carry.
	if s.preSignHooks != nil && s.preSignHooks.Count() > 0 {
		preSignCtx := &OrderPreSignHookContext{
			Context:             ctx,
			Order:               order,
			ClientIP:            ip,
			IsTCGCSR:            true,
			ValidatedChallenges: validatedChallenges,
			TCGData: &TCGEnrollmentData{
				ProductModel:        string(tcgCSR.CsrContents.ProdModel),
				ProductSerial:       string(tcgCSR.CsrContents.ProdSerial),
				PermanentIdentifier: idevidCN,
			},
		}
		extraExts, hookErr := s.preSignHooks.Execute(preSignCtx)
		if hookErr == nil {
			tcgCSRRequest.SANS, hookErr = withURISANs(tcgCSRRequest.SANS, preSignCtx.URIs, extraExts)
		}
		if hookErr != nil {
			return "", time.Time{}, nil, nil, common.ServerInternal(fmt.Sprintf("Pre-sign hook failed: %v", hookErr))
		}
		tcgCSRRequest.ExtraExtensions = append(tcgCSRRequest.ExtraExtensions, extraExts...)
	}

	// Route issuance through the dedicated cluster intermediate when configured,
	// so Raft node transport certificates chain to a purpose-built intermediate
	// (root signs intermediates only) rather than the CA's default issuing
	// identity. resolveTCGSigner honors request.Signer+IssuerCert as the external
	// issuer. Fail closed: a configured but unresolvable cluster CA must not
	// silently fall back to the default issuer.
	clusterSigner, clusterIssuerCert, issuerErr := s.clusterIssuerOverride(ctx)
	if issuerErr != nil {
		s.logger.Error("Failed to resolve cluster CA issuer for enroll-01 issuance",
			"cluster_ca_cn", s.clusterCACN, "error", issuerErr.Error())
		return "", time.Time{}, nil, nil, common.ServerInternal("Failed to resolve cluster CA issuer")
	}
	var clusterChain []byte
	if clusterSigner != nil {
		tcgCSRRequest.Signer = clusterSigner
		tcgCSRRequest.IssuerCert = clusterIssuerCert
		clusterChain, err = s.clusterIssuerPath(ctx, clusterIssuerCert)
		if err != nil {
			return "", time.Time{}, nil, nil, err
		}
	}

	// Sign the TCG-CSR-IDEVID
	iakDER, idevidDER, err := s.ca.SignTCGCSRIDevID(ctx, tcgCSR, tcgCSRRequest)
	if err != nil {
		s.logger.Error("Failed to sign TCG-CSR-IDEVID",
			"order_id", order.ID,
			"account_id", account.ID,
			"permanent_identifier", idevidCN,
			"error", err.Error())
		return "", time.Time{}, nil, nil, common.ServerInternal("Failed to sign TCG-CSR-IDEVID")
	}

	idevidCert, err := x509.ParseCertificate(idevidDER)
	if err != nil {
		return "", time.Time{}, nil, nil, common.ServerInternal("Failed to parse certificate")
	}

	// The IAK certificate's subject is the CA's business: SignTCGCSRIDevID
	// issues it under ca.IAKCommonName(model, serial), apart from the IDevID
	// record, and the DER returned here is handed to the finalize hooks and
	// the client unchanged.
	pem = encodeCertificatePEM(iakDER)

	// Encode the IDevID certificate to PEM
	idevidPEM := encodeCertificatePEM(idevidDER)

	// Append the IDevID certificate to the IAK certificate, then the issuing
	// chain: enroll-01 delivers two end-entity certificates, and RFC 8555
	// §7.4.2 puts the chain after them.
	pem = append(pem, idevidPEM...)
	if clusterSigner != nil {
		pem = append(pem, clusterChain...)
	} else {
		pem = s.appendIssuingChain(pem)
	}

	// enroll-01 binds a device identity to a TPM, so the trail records both the
	// enrollment decision and the IDevID certificate it produced.
	auditCtx := auditContext(r)
	if auditErr := s.recordAudit(audit.EventTPMEnrollment, audit.LogTPMEnrollment(auditCtx, s.auditLog,
		auditAccountID(account.ID), idevidCN,
		ekcert.Subject.CommonName, idevidCert.Subject.CommonName)); auditErr != nil {
		return "", time.Time{}, nil, nil, common.ServerInternal("Failed to record audit event")
	}
	if auditErr := s.recordAudit(audit.EventCertificateIssued, audit.LogCertificateIssued(auditCtx, s.auditLog,
		auditAccountID(account.ID),
		strconv.FormatUint(order.ID, 10),
		idevidCert.Subject.CommonName,
		auditValidityDays(idevidCert),
		idevidCert.SerialNumber.String())); auditErr != nil {
		return "", time.Time{}, nil, nil, common.ServerInternal("Failed to record audit event")
	}

	// The hook context is built whenever finalize or commit hooks are
	// registered: the finalize hooks see it here, before persistence, and
	// the commit hooks see the same context in sendFinalizeResponse, after
	// the certificate and order saves.
	var hookCtx *OrderFinalizeHookContext
	if s.params != nil && (s.params.OrderFinalizeHooks != nil || s.params.OrderFinalizeCommitHooks != nil) {
		hookCtx = &OrderFinalizeHookContext{
			Context:        r.Context(),
			Certificate:    idevidCert,
			CertificatePEM: pem,
			ClientIP:       ip,
			IsTCGCSR:       true,
			TCGData: &TCGEnrollmentData{
				ProductModel:         string(tcgCSR.CsrContents.ProdModel),
				ProductSerial:        string(tcgCSR.CsrContents.ProdSerial),
				PermanentIdentifier:  idevidCN,
				EKCertificate:        ekcert,
				IAKCertificateDER:    iakDER,
				IDevIDCertificateDER: idevidDER,
				AttestationPublicKey: tcgCSR.CsrContents.AttestPub,
				SigningPublicKey:     tcgCSR.CsrContents.SigningPub,
				EventLog:             tcgCSR.CsrContents.BootEvntLog,
				ProdCaData:           tcgCSR.CsrContents.ProdCaData,
			},
		}
	}

	// Execute order finalization hooks if registered
	if s.params != nil && s.params.OrderFinalizeHooks != nil {
		s.logger.Info("Executing TCG CSR order finalization hooks",
			"hook_count", s.params.OrderFinalizeHooks.Count(),
			"is_tcg_csr", true,
			"client_ip", ip,
			"product_model", string(tcgCSR.CsrContents.ProdModel),
			"product_serial", string(tcgCSR.CsrContents.ProdSerial),
			"prodcadata_size", len(tcgCSR.CsrContents.ProdCaData),
			"eventlog_size", len(tcgCSR.CsrContents.BootEvntLog))

		if err := s.params.OrderFinalizeHooks.Execute(hookCtx); err != nil {
			// A hook vetoed issuance: an earlier hook may have staged
			// state, so the commit hooks undo it with the veto error.
			s.runOrderFinalizeCommitHooks(hookCtx, err)
			return "", time.Time{}, nil, nil, common.ServerInternal(fmt.Sprintf("Order finalization hook failed: %v", err))
		}
	} else {
		s.logger.Warn("No order finalization hooks registered for TCG CSR")
	}

	// Device profile features for automated remote provisioning are implemented via
	// the OrderFinalizeHooks system. Applications can register hooks to:
	// - Enforce system state policies by verifying EventLog and PCR values
	// - Compare initial device state with expected pre-provisioning state
	// - Trigger automated provisioning workflows
	// - Capture device boot logs and attestation data for audit
	// - Register the device in an asset management system
	//
	// See OrderFinalizeHookRegistry and TCGEnrollmentData for available hook context.

	// The IDevID certificate's full serial number, never truncated - see the
	// identical treatment in OrderFinalizeHandler above.
	if idevidCert.SerialNumber == nil {
		s.runOrderFinalizeCommitHooks(hookCtx, errors.New("certificate serial number is nil"))
		return "", time.Time{}, nil, nil, common.ServerInternal("Certificate serial number is nil")
	}
	serialNumber := idevidCert.SerialNumber.Text(16)

	return serialNumber, idevidCert.NotAfter, pem, hookCtx, nil
}

// encodeCertificatePEM encodes DER-encoded certificate data to PEM format.
// appendIssuingChain appends the CA's issuing chain (intermediate, then root)
// after the end-entity certificate(s) already in pem.
//
// RFC 8555 §7.4.2 defines application/pem-certificate-chain as the end-entity
// certificate FOLLOWED BY THE CHAIN, and the certificate resource serves this
// body verbatim under that media type. Without the chain a client that is not
// already provisioned with this CA cannot build a path to a trust anchor, and
// an enrolled device cannot resolve the issuer of its own certificate at all
// (go-trusted-platform#653: every enroll-01 node compiled a caller-admission
// policy that admitted nobody, because CA.RootCertificate walks only the
// LOCAL store and the issuer is remote).
//
// A CA that cannot produce a bundle is not fatal to issuance: the certificate
// is already signed at this point, and withholding it would be worse than
// serving a leaf-only body. The omission is logged instead.
func (s *RestService) appendIssuingChain(pem []byte) []byte {
	bundle, err := s.ca.CABundle()
	if err != nil {
		s.logger.Warn("ACME: serving a certificate with no issuing chain; the CA bundle is unavailable",
			"error", err)
		return pem
	}
	if len(bundle) == 0 {
		s.logger.Warn("ACME: serving a certificate with no issuing chain; the CA bundle is empty")
		return pem
	}
	return append(pem, bundle...)
}

// clusterIssuerPath returns, in PEM, the chain of a CA identity that signs in
// place of the default issuer: issuer, then its parents up to the root.
// CABundle is the default issuer's chain, so it lists neither a sibling of
// that issuer nor the sibling's own parents.
//
// It runs before anything is signed. The delivered chain is stored with the
// order, so a chain cut short by one failed read would stay short in every
// later download, and the joining node could not verify its certificate. A
// parent that cannot be read is therefore an internal error.
//
// The rule includes the root, which a joining node does not need: it trusts
// the root it was bootstrapped with. A parent that was not read cannot be told
// from a needed intermediate, and the root of a node's anchor comes from
// CABundle, which the CA answers without its certificate store.
//
// The path ends at a certificate its own key signed. Equal names alone do not
// make a root: a CA that changed its key can have an intermediate its older
// key signed under the same name.
func (s *RestService) clusterIssuerPath(ctx context.Context, issuer *x509.Certificate) ([]byte, error) {
	var bundled []*x509.Certificate
	bundle, err := s.ca.CABundle()
	if err == nil {
		bundled, err = ca.ParsePEMCertificateChain(bundle)
	}
	if err != nil {
		s.logger.Warn("ACME: the CA bundle is unavailable; reading the issuer's parents one by one", "error", err)
	}

	path := []*x509.Certificate{issuer}
	pemBytes := encodeCertificatePEM(issuer.Raw)
	for cur := issuer; !bytes.Equal(cur.RawSubject, cur.RawIssuer) || cur.CheckSignatureFrom(cur) != nil; {
		parent := s.parentCertificate(ctx, cur, bundled)
		if parent == nil || slices.ContainsFunc(path, parent.Equal) {
			s.logger.Error("ACME: the cluster CA issuer has no readable path to its root; nothing is signed",
				"certificate", cur.Subject.CommonName, "issuer", cur.Issuer.CommonName)
			return nil, common.ServerInternal("Failed to read the cluster CA issuer's certificate chain")
		}
		path = append(path, parent)
		pemBytes = append(pemBytes, encodeCertificatePEM(parent.Raw)...)
		cur = parent
	}
	return pemBytes, nil
}

// parentCertificate returns the certificate whose key signed cert, from
// bundled or else from the CA's stored certificates, or nil when there is none.
func (s *RestService) parentCertificate(ctx context.Context, cert *x509.Certificate, bundled []*x509.Certificate) *x509.Certificate {
	signed := func(candidate *x509.Certificate) bool {
		return bytes.Equal(candidate.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(candidate) == nil
	}
	if i := slices.IndexFunc(bundled, signed); i >= 0 {
		return bundled[i]
	}
	stored, err := s.ca.Certificate(ctx, &types.KeyAttributes{CN: cert.Issuer.CommonName})
	if err != nil || stored == nil || !signed(stored) {
		return nil
	}
	return stored
}

// appendTenantIssuingChain appends the chain of the tenant CA that signed
// the certificate(s) in pem: the issuer, then its parents up to a root. A
// tenant root that signs is the whole chain; a tenant intermediate is
// followed by the tenant root, or by the global CA's bundle when the global
// CA is its parent. A parent that cannot be read is logged and left out, as
// appendIssuingChain does: the certificate is already signed.
func (s *RestService) appendTenantIssuingChain(ctx context.Context, pem []byte, signingCAInfo *entities.SigningCAInfo, issuer *x509.Certificate) []byte {
	pem = append(pem, encodeCertificatePEM(issuer.Raw)...)
	if signingCAInfo == nil || signingCAInfo.Type != entities.SigningCATypeIntermediate {
		return pem
	}
	// The admin service signs an intermediate with the tenant root only
	// when its parent type is "tenant"; any other parent is the global CA.
	if signingCAInfo.IntermediateCA == nil || signingCAInfo.IntermediateCA.ParentType != "tenant" {
		return s.appendIssuingChain(pem)
	}
	root, err := s.tenantIssuerCertificate(ctx, &entities.SigningCAInfo{
		Type:     entities.SigningCATypeRoot,
		TenantID: signingCAInfo.TenantID,
	})
	if err != nil {
		s.logger.Warn("ACME: serving a tenant certificate without its tenant root; the root is unavailable",
			"error", err, "tenant_id", signingCAInfo.TenantID)
		return pem
	}
	// The root is read as it is now: a tenant root replaced since the
	// issuer was signed is not the issuer's parent, and a chain that names
	// it builds no path (RFC 8555 section 7.4.2: each certificate certifies
	// the one before it).
	if err := issuer.CheckSignatureFrom(root); err != nil {
		s.logger.Warn("ACME: serving a tenant certificate without its tenant root; the current root did not sign its issuer",
			"error", err, "tenant_id", signingCAInfo.TenantID)
		return pem
	}
	return append(pem, encodeCertificatePEM(root.Raw)...)
}

// endorsementIssuerSource is the CA that names its TPM endorsement
// intermediate (ca.CA.EndorsementIssuerCertificate).
type endorsementIssuerSource interface {
	EndorsementIssuerCertificate() (*x509.Certificate, error)
}

// globalEndorsementIssuer returns the global CA's TPM endorsement
// intermediate, which signs every EK certificate the tenant's own
// endorsement CA does not. A CA without one refuses: an EK is never signed
// by the TLS issuer.
func (s *RestService) globalEndorsementIssuer() (*x509.Certificate, error) {
	src, ok := s.ca.(endorsementIssuerSource)
	if !ok {
		return nil, ca.ErrEndorsementIssuerNotConfigured
	}
	cert, err := src.EndorsementIssuerCertificate()
	if err != nil {
		return nil, fmt.Errorf("tpm endorsement intermediate: %w", err)
	}
	return cert, nil
}

// appendEndorsementChain appends the chain of an EK certificate the global
// TPM endorsement intermediate signed: that intermediate, then the root it
// chains to (the last certificate of the CA bundle).
func (s *RestService) appendEndorsementChain(pemBytes []byte, endorsementIssuer *x509.Certificate) []byte {
	issuerPEM := encodeCertificatePEM(endorsementIssuer.Raw)
	out := make([]byte, 0, len(pemBytes)+len(issuerPEM))
	out = append(out, pemBytes...)
	out = append(out, issuerPEM...)
	bundle, err := s.ca.CABundle()
	if err != nil || len(bundle) == 0 {
		s.logger.Warn("ACME: serving an EK certificate without its root; the CA bundle is unavailable", "error", err)
		return out
	}
	var root []byte
	for rest := bundle; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		root = pem.EncodeToMemory(block)
	}
	return append(out, root...)
}

func encodeCertificatePEM(derBytes []byte) []byte {
	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	}
	return pem.EncodeToMemory(block)
}

// issuanceProblem maps an Issuer error to its RFC 8555 §6.7 problem: a key
// goodkey refuses is badPublicKey, a certificate zlint refuses (CA/Browser
// Forum Baseline Requirements §4.3.1.2) is badCSR, and anything else -- an
// audit or signing failure included -- is serverInternal.
func issuanceProblem(err error) *entities.Error {
	switch {
	case errors.Is(err, issuance.ErrBadPublicKey):
		return common.BadPublicKey(err.Error())
	case errors.Is(err, issuance.ErrAudit):
		return common.ServerInternal("Failed to record certificate issuance")
	case errors.Is(err, issuance.ErrCertificateTransparency):
		return certificateTransparencyProblem(err)
	case errors.Is(err, linter.ErrRefused):
		return common.BadCSR("Certificate request yields a certificate that fails lint")
	default:
		return common.ServerInternal("Failed to sign CSR")
	}
}

// certificateTransparencyProblem is the problem document (RFC 8555 §6.7)
// for an order the Certificate Transparency policy refused. The CSR is
// sound: the CA could not obtain the SCTs its certificates embed (RFC 6962
// §3.3), so the type is serverInternal. The detail names the unmet policy
// requirement and whether a log failed, never a log's URL or error. A failure
// whose cause is itself a policy violation is of a log that was sent nothing,
// so the detail does not blame that log.
func certificateTransparencyProblem(err error) *entities.Error {
	detail := "Certificate transparency submission failed"
	var violation *ct.PolicyViolationError
	switch {
	case errors.As(err, &violation):
		detail = fmt.Sprintf("Certificate transparency policy not met: %d %s obtained, %d required",
			violation.Obtained, violation.Requirement, violation.Required)
	case errors.Is(err, ct.ErrNoRFC6962Log):
		detail = "Certificate transparency policy not met: no SCT from an RFC 6962 log"
	case errors.Is(err, ct.ErrNoEligibleLogs):
		detail = "Certificate transparency policy not met: no log accepts the certificate's expiry"
	}

	var failure *ct.CTSubmissionError
	var notSent *ct.PolicyViolationError
	switch {
	case errors.Is(err, ct.ErrCTSubmissionTimeout):
		detail += "; a log did not respond in time"
	case errors.As(err, &failure) && !errors.As(failure.Cause, &notSent):
		detail += "; a log returned no valid SCT"
	}
	return common.ServerInternal(detail)
}

// ErrClusterIssuerUnsupported is returned when cluster CA issuance is configured
// (ClusterCACN set) but the CA does not implement ca.IdentityIssuer, so a
// dedicated cluster intermediate cannot be resolved.
var ErrClusterIssuerUnsupported = errors.New("handlers: cluster CA issuance configured but CA does not support identity issuers")

// clusterIssuerOverride resolves the dedicated cluster intermediate that
// enroll-01 (TCG-CSR-IDEVID) issuance should chain to. It returns the external
// signer and issuer certificate to place on the CertificateRequest, or
// (nil, nil, nil) when no cluster CA CN is configured (default issuance). A
// configured CN that cannot be resolved returns an error so issuance fails
// closed rather than silently using the default issuer.
func (s *RestService) clusterIssuerOverride(ctx context.Context) (crypto.Signer, *x509.Certificate, error) {
	if s.clusterCACN == "" {
		return nil, nil, nil
	}
	issuer, ok := s.ca.(ca.IdentityIssuer)
	if !ok {
		return nil, nil, ErrClusterIssuerUnsupported
	}
	return issuer.IssuerForIdentity(ctx, s.clusterCACN)
}
