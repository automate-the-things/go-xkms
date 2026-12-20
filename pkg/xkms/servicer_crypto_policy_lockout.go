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
	"crypto/ecdsa"
	"crypto/ed25519"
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

// refuseCryptoPolicyLockout refuses an operator policy under which a key
// the service depends on could no longer be used (docs/plans/3211.md,
// Risks): the CA key, which must keep a signed-document signature the
// policy allows, and the sealing key of every backend that seals, whose
// AEAD the stored-secret use must still allow. The error names the key.
func (s *XKMSService) refuseCryptoPolicyLockout(policy *cryptoagility.Policy) error {
	if ca := s.ca.load(); ca != nil && ca.IsInitialized() {
		cert, err := ca.CACertificate()
		if err != nil {
			return fmt.Errorf("check the CA key against the crypto policy: %w", err)
		}
		if err := caKeyPermitted(cert, policy); err != nil {
			return err
		}
	}
	for _, name := range s.sealingBackendNames() {
		allowed, err := cryptoagility.Allowed(cryptoagility.UseStoredSecret,
			cryptoagility.Set{sealingAEAD: {}}, policy, nil, nil)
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

// caKeyPermitted refuses policy when no signed-document signature the CA
// key can make is allowed by it, when it refuses the key's RSA modulus, or
// when the certificate-issuer use refuses the signature the CA issues with.
// A key of a type with no signature of the contract is refused too: the
// check cannot show the CA would keep working.
func caKeyPermitted(cert *x509.Certificate, policy *cryptoagility.Policy) error {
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
		ok, err := cryptoagility.RSAModulusPermitted(cryptoagility.UseSignedDocument, bits, policy, nil)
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
	allowed, err := cryptoagility.Allowed(cryptoagility.UseSignedDocument, supported, policy, nil, caKey)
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
	// The CA issues certificates with the one signature pkg/ca selects
	// for its key, which the certificate-issuer use must still allow.
	issuer, err := cryptoagility.Allowed(cryptoagility.UseCertificateIssuerSignature, supported, policy, nil, caKey)
	if err != nil {
		return err
	}
	if len(issuer) == 0 {
		return fmt.Errorf("%w: the %s (%s) issues certificates with a signature use %s would not allow",
			ErrInvalidCryptoPolicy, key, cert.PublicKeyAlgorithm, cryptoagility.UseCertificateIssuerSignature)
	}
	return nil
}
