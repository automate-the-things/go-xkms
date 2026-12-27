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
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"sort"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// sealingAEAD is the AEAD a key-based backend seals stored secrets with
// (each backend's sealer builds AES-256-GCM). A TPM 2.0 backend seals a
// keyed-hash object of its own and uses no AEAD of the policy.
const sealingAEAD = cryptoagility.Name(types.AEADAES256GCM)

// refuseCryptoPolicyLockout refuses a policy write under which a key the
// service depends on could no longer be used (docs/plans/3211.md, Risks):
// the CA key, which must keep a signed-document signature the policies
// allow and the certificate-issuer signature it issues with, the issuer of
// every tenant, whose certificate-issuer signature the operator policy
// must still allow (tenantIssuersPermitted, looked up only when that
// policy restricts the use: restrictsIssuerSignature), the sealing key of
// every backend that seals, whose AEAD the stored-secret use must still
// allow, and the same CA key as the transparency log's head signer, whose
// head signature the log use must still allow (logSignerPermitted).
// operator and tenant are the operator policy and the system tenant's own
// policy as they would stand after the write: the service's system
// callers are judged by both. The error names the key.
func (s *XKMSService) refuseCryptoPolicyLockout(ctx context.Context, operator, tenant *cryptoagility.Policy) error {
	if ca := s.ca.load(); ca != nil && ca.IsInitialized() {
		cert, err := ca.CACertificate()
		if err != nil {
			return fmt.Errorf("check the CA key against the crypto policy: %w", err)
		}
		if err := caKeyPermitted(cert, operator, tenant); err != nil {
			return err
		}
		if err := logSignerPermitted(cert, operator, tenant); err != nil {
			return err
		}
	}
	if restrictsIssuerSignature(operator) {
		// Only a policy that limits the certificate-issuer use can lock
		// out a tenant issuer; any other write needs no issuer lookup, so
		// an unavailable tenant issuer cannot block it.
		if err := s.tenantIssuersPermitted(ctx, operator); err != nil {
			return err
		}
	}
	for _, name := range s.sealingBackendNames() {
		allowed, err := cryptoagility.Allowed(cryptoagility.UseStoredSecret,
			cryptoagility.Set{sealingAEAD: {}}, operator, tenant, nil)
		if err != nil {
			return err
		}
		if len(allowed) == 0 {
			return fmt.Errorf("%w: the sealing key of backend %q seals with %s, which use %s would no longer allow",
				ErrInvalidCryptoPolicy, name, sealingAEAD, cryptoagility.UseStoredSecret)
		}
	}
	return nil
}

// sealingBackendNames returns, sorted, the backends whose sealing key
// seals with sealingAEAD.
func (s *XKMSService) sealingBackendNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var names []string
	for name, b := range s.backends {
		if b != nil && b.CanSeal() && !isTPM2Backend(b) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// caKeyPermitted refuses the operator and tenant policies when no
// signed-document signature the CA key can make is allowed by both, when
// either refuses the key's RSA modulus, or when the certificate-issuer use
// refuses the signature the CA issues with.
// A key of a type with no signature of the contract is refused too: the
// check cannot show the CA would keep working.
func caKeyPermitted(cert *x509.Certificate, operator, tenant *cryptoagility.Policy) error {
	if cert == nil {
		return nil
	}
	key := fmt.Sprintf("CA key of %q", cert.Subject.CommonName)
	var names []types.SignatureAlgorithmName
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		names = []types.SignatureAlgorithmName{types.SigECDSAWithSHA256, types.SigECDSAWithSHA384, types.SigECDSAWithSHA512}
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		ok, err := cryptoagility.RSAModulusPermitted(cryptoagility.UseSignedDocument, bits, operator, tenant)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: the %s is a %d-bit RSA key, below the minimum modulus of use %s",
				ErrInvalidCryptoPolicy, key, bits, cryptoagility.UseSignedDocument)
		}
		names = []types.SignatureAlgorithmName{
			types.SigSHA256WithRSA, types.SigSHA384WithRSA, types.SigSHA512WithRSA,
			types.SigSHA256WithRSAPSS, types.SigSHA384WithRSAPSS, types.SigSHA512WithRSAPSS,
		}
	case ed25519.PublicKey:
		names = []types.SignatureAlgorithmName{types.SigEd25519}
	default:
		return fmt.Errorf("%w: the %s is of type %T, which no signature of use %s names",
			ErrInvalidCryptoPolicy, key, cert.PublicKey, cryptoagility.UseSignedDocument)
	}
	supported := make(cryptoagility.Set, len(names))
	for _, n := range names {
		supported[cryptoagility.Name(n)] = struct{}{}
	}
	// The CA's own key, so the policy's minimums judge its real modulus
	// or curve and not the smallest one go-xkms accepts.
	caKey, err := cryptoagility.KeyFromPublic(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: the %s: %w", ErrInvalidCryptoPolicy, key, err)
	}
	allowed, err := cryptoagility.Allowed(cryptoagility.UseSignedDocument, supported, operator, tenant, caKey)
	if err != nil {
		if errors.Is(err, cryptoagility.ErrInvalidKey) {
			return fmt.Errorf("%w: the %s: %w", ErrInvalidCryptoPolicy, key, err)
		}
		return err
	}
	if len(allowed) == 0 {
		return fmt.Errorf("%w: the %s (%s) could sign with no signature use %s would allow",
			ErrInvalidCryptoPolicy, key, cert.PublicKeyAlgorithm, cryptoagility.UseSignedDocument)
	}
	return issuerPermitted(cert, key, operator, tenant)
}

// logSignerPermitted refuses the operator and tenant policies when the
// transparency-log use either judges would not allow the head signature the CA key of cert signs: the log's heads
// are signed by the service-wide CA key (pkg/ca/tlog), with Ed25519 under
// an Ed25519 key and ECDSA with SHA-256 under a P-256 key. A key of
// another type signs no head, so no log runs under it and the policy
// retires nothing the log uses.
func logSignerPermitted(cert *x509.Certificate, operator, tenant *cryptoagility.Policy) error {
	if cert == nil {
		return nil
	}
	var head types.SignatureAlgorithmName
	switch pub := cert.PublicKey.(type) {
	case ed25519.PublicKey:
		head = types.SigEd25519
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return nil
		}
		head = types.SigECDSAWithSHA256
	default:
		return nil
	}
	key := fmt.Sprintf("transparency-log signer, the CA key of %q,", cert.Subject.CommonName)
	logKey, err := cryptoagility.KeyFromPublic(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: the %s: %w", ErrInvalidCryptoPolicy, key, err)
	}
	allowed, err := cryptoagility.Allowed(cryptoagility.UseTransparencyLogSignature,
		cryptoagility.NewSet(cryptoagility.Name(head)), operator, tenant, logKey)
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return fmt.Errorf("%w: the %s signs log heads with %s, which use %s would no longer allow",
			ErrInvalidCryptoPolicy, key, head, cryptoagility.UseTransparencyLogSignature)
	}
	return nil
}

// issuerSignatures are the signatures a CA issues certificates with, one
// of which pkg/ca selects for the CA's key (cryptoagility's
// issuerSignature).
var issuerSignatures = cryptoagility.NewSet(
	cryptoagility.Name(types.SigSHA256WithRSA), cryptoagility.Name(types.SigECDSAWithSHA256),
	cryptoagility.Name(types.SigECDSAWithSHA384), cryptoagility.Name(types.SigECDSAWithSHA512),
	cryptoagility.Name(types.SigEd25519),
)

// issuerPermitted refuses the operator and tenant policies when the
// certificate-issuer use either judges would not allow the one signature pkg/ca selects for the key of the CA cert, which
// what names in errors.
func issuerPermitted(cert *x509.Certificate, what string, operator, tenant *cryptoagility.Policy) error {
	caKey, err := cryptoagility.KeyFromPublic(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: the %s: %w", ErrInvalidCryptoPolicy, what, err)
	}
	issuer, err := cryptoagility.Allowed(cryptoagility.UseCertificateIssuerSignature, issuerSignatures, operator, tenant, caKey)
	if err != nil {
		if errors.Is(err, cryptoagility.ErrInvalidKey) {
			return fmt.Errorf("%w: the %s: %w", ErrInvalidCryptoPolicy, what, err)
		}
		return err
	}
	if len(issuer) == 0 {
		return fmt.Errorf("%w: the %s (%s) issues certificates with a signature use %s would not allow",
			ErrInvalidCryptoPolicy, what, cert.PublicKeyAlgorithm, cryptoagility.UseCertificateIssuerSignature)
	}
	return nil
}

// restrictsIssuerSignature reports whether policy limits the
// certificate-issuer use at all: an allow-list, a minimum, a class or a
// retirement. A policy that does not can exclude no issuer signature.
// Every entry for the use is read, not only the first: a policy that lists
// the use twice (which Validate refuses) restricts it when any entry does.
func restrictsIssuerSignature(policy *cryptoagility.Policy) bool {
	if policy == nil {
		return false
	}
	for _, up := range policy.Uses {
		if up.Use != cryptoagility.UseCertificateIssuerSignature {
			continue
		}
		if len(up.Allowed) > 0 || up.MinStrength > 0 || up.MinRSAModulus > 0 ||
			up.MinHashOutput > 0 || up.RequiredClass != cryptoagility.ClassNone || len(up.Retired) > 0 {
			return true
		}
	}
	return false
}

// tenantIssuersPermitted refuses policy when the certificate-issuer use
// would not allow the signature of a tenant's own issuer: the CA that
// signs each listed tenant's certificates, resolved as algorithm
// discovery resolves it (tenantIssuerCertificates), which may differ from
// the service-wide CA. A tenant whose issuer is positively absent (an
// error wrapping ErrCertNotFound) issues nothing the policy could lock
// out; any other lookup failure, and a lookup that answers neither a
// certificate nor its absence, refuses the policy, since the issuer it
// hides could be locked out. Without tenant records that resolve issuers,
// every certificate is signed by the service-wide CA, checked by
// caKeyPermitted; with them but no tenant service to enumerate the
// tenants, the tenants' issuers cannot be checked and the policy is
// refused.
func (s *XKMSService) tenantIssuersPermitted(ctx context.Context, policy *cryptoagility.Policy) error {
	if err := s.tenantRecordsAwaited(); err != nil {
		// The tenant issuers are not known yet: none can be checked.
		return fmt.Errorf("check the tenant issuers against the crypto policy: %w", err)
	}
	records, ok := s.tenantRecords.load().(tenantIssuerCertificates)
	if !ok {
		return nil
	}
	if s.tenantService == nil {
		return fmt.Errorf("%w: check the tenant issuers against the crypto policy: tenant records resolve issuers but no tenant service lists the tenants",
			ErrNotConfigured)
	}
	infos, err := s.tenantService.ListTenants(ctx)
	if err != nil {
		return fmt.Errorf("check the tenant issuers against the crypto policy: %w", err)
	}
	for i := range infos {
		cert, err := records.TenantIssuerCertificate(ctx, infos[i].ID)
		switch {
		case errors.Is(err, ErrCertNotFound), errors.Is(err, ErrNotConfigured):
			// No issuer, or no record of one: the service-wide CA
			// signs, which caKeyPermitted checks.
			continue
		case err != nil:
			return fmt.Errorf("check the issuer of tenant %q against the crypto policy: %w", infos[i].ID, err)
		case cert == nil:
			return fmt.Errorf("%w: check the issuer of tenant %q against the crypto policy: the lookup answered no certificate and no absence",
				ErrNotConfigured, infos[i].ID)
		}
		what := fmt.Sprintf("issuer %q of tenant %q", cert.Subject.CommonName, infos[i].ID)
		if err := issuerPermitted(cert, what, policy, nil); err != nil {
			return err
		}
	}
	return nil
}
