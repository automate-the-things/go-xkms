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

// Package ca defines CA operations that supplement the core ca.go: public
// Signer/PrivateKey/PubKey accessors, certificate retrieval helpers, blob
// helpers, CAConfig accessors, CA-key attribute selection, and the extended
// RevokeCert / CABundleFiltered methods that preserve wrapper semantics.
package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// =============================================================================
// Signing Identity Accessors
// =============================================================================

// Signer returns a crypto.Signer for the CA's issuing identity. This is the
// public counterpart to the private getSigner() helper.
//
// Returns ErrNotInitialized if the CA has not been initialized, and
// ErrInvalidConfig when no issuing identity has been configured.
//
// Thread-safe: Yes
func (ca *CA) Signer(ctx context.Context) (crypto.Signer, error) {
	// A waiting replica adopts a hierarchy another node completed
	// (#3403, #3405): the cluster signer is ready at its first request.
	if err := ca.resumeAwaiting(ctx, true); err != nil {
		return nil, err
	}
	return ca.getSigner(ctx)
}

// PrivateKey retrieves a key handle from the CA's keystore.
//
// Because not every KeyStore backend can surface raw private-key material
// (TPM- and HSM-backed keys cannot), callers should treat the returned
// crypto.PrivateKey as opaque and use it via a crypto.Signer assertion when
// cryptographic operations are required.
//
// Returns an error if attrs is nil or the keystore cannot locate the key.
//
// Thread-safe: Yes
func (ca *CA) PrivateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: ErrInvalidConfig, Detail: "key attributes required"}
	}
	key, err := ca.keyStore.GetKey(ctx, attrs)
	if err != nil {
		return nil, &errs.Detail{Err: ErrKeyNotFound, Detail: fmt.Sprintf("failed to retrieve key: %v", err)}
	}
	return key, nil
}

// PubKey returns the public half of the key identified by attrs. Hardware-
// bound keys are handled correctly because keystore signers implement
// crypto.Signer.Public().
//
// Thread-safe: Yes
func (ca *CA) PubKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: ErrInvalidConfig, Detail: "key attributes required"}
	}
	key, err := ca.keyStore.GetKey(ctx, attrs)
	if err != nil {
		return nil, &errs.Detail{Err: ErrKeyNotFound, Detail: fmt.Sprintf("failed to retrieve key: %v", err)}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, &errs.Detail{Err: ErrKeyNotFound, Detail: "key does not implement crypto.Signer"}
	}
	return signer.Public(), nil
}

// SignedBlob computes a signature over arbitrary data using the CA's signing
// key. The hash function is derived from the CA's current key type (SHA-256
// for RSA/ECDSA, unhashed for Ed25519).
//
// Thread-safe: Yes
func (ca *CA) SignedBlob(ctx context.Context, data []byte) ([]byte, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	signer, err := ca.getSigner(ctx)
	if err != nil {
		return nil, &errs.Detail{Err: ErrSigningFailed, Detail: fmt.Sprintf("%v", err)}
	}

	hashFunc := ca.getSigningHashFunc()
	var digest []byte
	if hashFunc == 0 {
		// Ed25519 signs the message directly.
		digest = data
	} else {
		h := hashFunc.New()
		_, _ = h.Write(data)
		digest = h.Sum(nil)
	}
	sig, err := signer.Sign(nil, digest, hashFunc)
	if err != nil {
		return nil, &errs.Detail{Err: ErrSigningFailed, Detail: fmt.Sprintf("%v", err)}
	}
	return sig, nil
}

// =============================================================================
// Certificate Existence & Retrieval
// =============================================================================

// Exists reports whether a certificate for cn exists and matches the given
// public-key algorithm. Returns (false, nil) when no certificate is found or
// when the algorithm does not match.
//
// Thread-safe: Yes
func (ca *CA) Exists(ctx context.Context, cn string, algo x509.PublicKeyAlgorithm) (bool, error) {
	if cn == "" {
		return false, &errs.Detail{Err: ErrInvalidCertificate, Detail: "common name required"}
	}

	var cert *x509.Certificate
	var err error
	if ca.certStore != nil {
		cert, err = ca.certStore.GetCertificate(cn)
	}
	if cert == nil && ca.keyStore != nil {
		cert, err = ca.keyStore.GetCert(ctx, cn)
	}
	if cert == nil || err != nil {
		return false, nil
	}
	return cert.PublicKeyAlgorithm == algo, nil
}

// Certificate retrieves a certificate using KeyAttributes. It first checks
// the cached CA certificates, then the keystore, and finally the certStore.
//
// ErrCertificateNotFound means that every store answered and none holds the
// certificate. A store that could not be read does not hide a certificate the
// other one holds; without one its error is returned, wrapped.
//
// Thread-safe: Yes
func (ca *CA) Certificate(ctx context.Context, attrs *types.KeyAttributes) (*x509.Certificate, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: ErrInvalidCertificate, Detail: "key attributes required"}
	}

	ca.mu.RLock()
	rootCert := ca.rootCert
	intermediateCert := ca.intermediateCert
	ca.mu.RUnlock()

	if rootCert != nil && rootCert.Subject.CommonName == attrs.CN {
		return rootCert, nil
	}
	if intermediateCert != nil && intermediateCert.Subject.CommonName == attrs.CN {
		return intermediateCert, nil
	}

	var failed error
	if ca.keyStore != nil {
		cert, err := ca.keyStore.GetCert(ctx, attrs.CN)
		if err == nil && cert != nil {
			return cert, nil
		}
		if err != nil && !certificateAbsent(err) {
			failed = &errs.Wrapped{Msg: "ca: read certificate from the keystore", Err: err}
		}
	}
	if ca.certStore != nil {
		cert, err := ca.certStore.GetCertificate(attrs.CN)
		if err == nil && cert != nil {
			return cert, nil
		}
		if err != nil && !certificateAbsent(err) {
			failed = errors.Join(failed, &errs.Wrapped{Msg: "ca: read certificate from the certificate store", Err: err})
		}
	}
	if failed != nil {
		return nil, failed
	}
	return nil, &errs.Detail{Err: ErrCertificateNotFound, Detail: attrs.CN}
}

// certificateAbsent reports whether err is how the keystore or the certStore
// says that it holds no certificate under a name, rather than that it could
// not look.
func certificateAbsent(err error) bool {
	return errors.Is(err, storage.ErrNotFound) ||
		errors.Is(err, xkms.ErrCertNotFound) ||
		errors.Is(err, certstore.ErrCertNotFound)
}

// CertificatePEM returns the certificate identified by cn in PEM form.
//
// Thread-safe: Yes
func (ca *CA) CertificatePEM(ctx context.Context, cn string) ([]byte, error) {
	cert, err := ca.Certificate(ctx, &types.KeyAttributes{CN: cn})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}), nil
}

// ImportCertificate persists a certificate to the CA's stores. Both the
// keystore and the certStore receive a copy so subsequent lookups via either
// storage surface succeed. The certStore write is authoritative and always
// attempted; the keystore write is attempted first because some backends
// (e.g. hardware-bound keystores) are read-only for certs and would
// otherwise short-circuit the authoritative write. Either write's failure
// is now returned (joined when both fail) rather than discarded: a
// keystore save failure used to be silently swallowed, leaving the
// keystore's copy of a newly imported certificate missing with no signal
// to the caller.
//
// Thread-safe: Yes
func (ca *CA) ImportCertificate(ctx context.Context, cert *x509.Certificate) error {
	if cert == nil {
		return ErrInvalidCertificate
	}
	cn := cert.Subject.CommonName
	if cn == "" {
		return &errs.Detail{Err: ErrInvalidCertificate, Detail: "certificate has empty common name"}
	}
	ctx, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(certstore.CertificateKey(cert)))
	if err != nil {
		return err
	}
	defer unlock()

	var keyStoreErr error
	if ca.keyStore != nil {
		if err := ca.keyStore.SaveCert(ctx, cn, cert); err != nil {
			keyStoreErr = &errs.Wrapped{Msg: "ca: keystore save cert failed", Err: err}
		}
	}
	if ca.certStore == nil {
		return errors.Join(keyStoreErr, ErrCertStoreRequired)
	}
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return errors.Join(keyStoreErr, &errs.Wrapped{Msg: "ca: certstore store certificate failed", Err: err})
	}
	return keyStoreErr
}

// ImportCertificatePEM parses a PEM-encoded certificate and stores it under
// cn (overriding the certificate's own Subject.CommonName when they differ).
//
// Thread-safe: Yes
func (ca *CA) ImportCertificatePEM(ctx context.Context, cn string, pemBytes []byte) error {
	if cn == "" {
		return &errs.Detail{Err: ErrInvalidCertificate, Detail: "common name required"}
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return &errs.Detail{Err: ErrInvalidPEM, Detail: "no PEM block found"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return &errs.Detail{Err: ErrInvalidCertificate, Detail: fmt.Sprintf("%v", err)}
	}
	ctx, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(certstore.CertificateKey(cert)))
	if err != nil {
		return err
	}
	defer unlock()

	var keyStoreErr error
	if ca.keyStore != nil {
		if err := ca.keyStore.SaveCert(ctx, cn, cert); err != nil {
			keyStoreErr = &errs.Wrapped{Msg: "ca: keystore save cert failed", Err: err}
		}
	}
	if ca.certStore == nil {
		return errors.Join(keyStoreErr, ErrCertStoreRequired)
	}
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return errors.Join(keyStoreErr, &errs.Wrapped{Msg: "ca: certstore store certificate failed", Err: err})
	}
	return keyStoreErr
}

// PEM is an alias for CertificatePEM that takes KeyAttributes instead of a
// bare common name, matching the wrapper's method signature.
//
// Thread-safe: Yes
func (ca *CA) PEM(ctx context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: ErrInvalidCertificate, Detail: "key attributes required"}
	}
	return ca.CertificatePEM(ctx, attrs.CN)
}

// =============================================================================
// Object Store Blob Helpers
// =============================================================================

// Blob returns a raw blob stored in the object store under key.
//
// Thread-safe: Yes
func (ca *CA) Blob(key []byte) ([]byte, error) {
	if ca.objectStore == nil {
		return nil, ErrObjectStoreRequired
	}
	return ca.getObject(string(key))
}

// ImportBlob stores raw blob data in the object store under key.
//
// Thread-safe: Yes
func (ca *CA) ImportBlob(key, data []byte) error {
	if ca.objectStore == nil {
		return ErrObjectStoreRequired
	}
	return ca.putObject(string(key), data)
}

// =============================================================================
// Configuration & Metadata
// =============================================================================

// builtinProfiles is the registry a CA falls back to when it was constructed
// without one. Issuance requires a profile for every certificate, so a CA that
// cannot resolve one is unusable; falling back to the built-ins keeps a
// minimally constructed CA working instead of failing at signing time.
var builtinProfiles = sync.OnceValue(NewDefaultProfileRegistry)

// Profiles returns the certificate profile registry this CA issues with.
//
// Composing services read the profile they need from here rather than
// constructing one, so that a profile registered against this CA reaches every
// certificate the deployment issues — including the per-tenant CAs the ACME
// admin service creates — and not only the ones pkg/ca issues directly.
//
// Thread-safe: Yes
func (ca *CA) Profiles() ProfileRegistry {
	if ca.profiles == nil {
		return builtinProfiles()
	}
	return ca.profiles
}

// DefaultKeyAlgorithm returns the public-key algorithm associated with the
// CA's issuing identity. Useful for profile-aware clients that want to
// generate a matching key for a CSR.
//
// Thread-safe: Yes
func (ca *CA) DefaultKeyAlgorithm() x509.PublicKeyAlgorithm {
	issuing := ca.config.IssuingIdentity()
	if issuing == nil || len(issuing.Keys) == 0 || issuing.Keys[0] == nil {
		return x509.UnknownPublicKeyAlgorithm
	}
	switch issuing.Keys[0].KeyAlgorithm {
	case types.AlgorithmRSA:
		return x509.RSA
	case types.AlgorithmECDSA:
		return x509.ECDSA
	case types.AlgorithmEd25519:
		return x509.Ed25519
	default:
		return x509.UnknownPublicKeyAlgorithm
	}
}

// DefaultSignatureAlgorithm returns the signature algorithm associated with
// the CA's issuing identity.
//
// Thread-safe: Yes
func (ca *CA) DefaultSignatureAlgorithm() x509.SignatureAlgorithm {
	issuing := ca.config.IssuingIdentity()
	if issuing == nil {
		return x509.UnknownSignatureAlgorithm
	}
	algo, err := issuing.GetSignatureAlgorithm()
	if err != nil {
		return x509.UnknownSignatureAlgorithm
	}
	return algo
}

// DefaultValidityPeriod returns the default number of days that issued
// certificates are valid for.
//
// Thread-safe: Yes
func (ca *CA) DefaultValidityPeriod() int {
	if ca.caConfig != nil && ca.caConfig.DefaultCertValidityDays > 0 {
		return ca.caConfig.DefaultCertValidityDays
	}
	return ca.config.GetDefaultValidityDays()
}

// Hash returns the hash function used by the CA for signing. Ed25519
// identities return crypto.Hash(0) because Ed25519 signs unhashed messages.
//
// Thread-safe: Yes
func (ca *CA) Hash() crypto.Hash {
	return ca.getSigningHashFunc()
}

// IssuingIdentity returns the Identity this CA is currently configured to
// issue certificates from — the intermediate identity if one is configured,
// otherwise the root identity. Returns a zero-value Identity when no
// identity is configured so callers can safely access its fields.
//
// When the CA was constructed via NewParentCA / NewIntermediateCA / NewCA
// the original Identity is preserved verbatim so the full Keys slice and
// any other identity-only fields survive the round trip through the flat
// CAConfig representation. When constructed via the bare New(*Params)
// constructor the Identity is reconstructed from the internal
// MultiIdentityCAConfig which carries a single KeyConfig derived from the
// caller-supplied KeyAttributes.
//
// Unlike Config() which returns a *Identity, this returns a value copy; the
// caller cannot mutate the running CA's configuration through the result.
//
// Thread-safe: Yes
func (ca *CA) IssuingIdentity() Identity {
	if ca.inputIdentity != nil {
		return *ca.inputIdentity
	}
	issuing := ca.config.IssuingIdentity()
	if issuing == nil {
		return Identity{}
	}
	return *issuing
}

// IsAutoImportingIssuerCAs returns whether automatic import of issuing CAs
// from AIA extensions has been enabled for this CA.
//
// Thread-safe: Yes
func (ca *CA) IsAutoImportingIssuerCAs() bool {
	if ca.caConfig == nil {
		return false
	}
	return ca.caConfig.AutoImportIssuingCA
}

// CAKeyAttributes returns the KeyAttributes for the CA's signing key in the
// specified store type. The requested store type must match the identity's
// configured store type (GetStoreType, derived from Keys[0].StoreType).
//
// Thread-safe: Yes
func (ca *CA) CAKeyAttributes(storeType types.StoreType) (*types.KeyAttributes, error) {
	issuing := ca.config.IssuingIdentity()
	if issuing == nil {
		return nil, ErrInvalidConfig
	}
	configured := issuing.GetStoreType()
	if storeType != "" && configured != storeType {
		return nil, &errs.Detail{Err: ErrInvalidStoreType, Detail: fmt.Sprintf("requested store type %s does not match configured %s", storeType, configured)}
	}
	attrs, err := ca.getCAKeyAttributes(context.Background(), issuing)
	if err != nil {
		return nil, err
	}
	return attrs, nil
}

// CASigner returns a crypto.Signer for the CA's signing key constrained to
// the specified store type and public-key algorithm. Useful for callers that
// want to confirm they are signing with the expected backend/algorithm
// combination before delegating.
//
// Thread-safe: Yes
func (ca *CA) CASigner(ctx context.Context, storeType types.StoreType, algo x509.PublicKeyAlgorithm) (crypto.Signer, error) {
	issuing := ca.config.IssuingIdentity()
	if issuing == nil {
		return nil, ErrInvalidConfig
	}
	configured := issuing.GetStoreType()
	if storeType != "" && configured != storeType {
		return nil, &errs.Detail{Err: ErrInvalidStoreType, Detail: fmt.Sprintf("requested store type %s does not match configured %s", storeType, configured)}
	}
	// The lookup allocates the key passwords; like getSigner, clear the
	// ones it owns on every error path and scope them per Sign on success,
	// so no CA-owned locked password outlives the call.
	attrs, owned, err := ca.openCAKeyAttributes(ctx, issuing)
	if err != nil {
		return nil, err
	}
	if algo != x509.UnknownPublicKeyAlgorithm && attrs.KeyAlgorithm != algo {
		owned.clear()
		return nil, &errs.Detail{Err: ErrInvalidKeyAlgorithm, Detail: fmt.Sprintf("CA key algorithm %v does not match requested %v", attrs.KeyAlgorithm, algo)}
	}
	signer, err := ca.keyStore.Signer(ctx, attrs)
	if err != nil {
		owned.clear()
		return nil, err
	}
	return ca.passwordScoped(ctx, issuing, owned, signer), nil
}

// IdentityIssuer is implemented by CA instances that can issue from a
// specific configured identity by common name. It is deliberately a small
// standalone interface (rather than a TrustedCA method) so existing
// TrustedCA implementations and mocks remain source-compatible; consumers
// that need per-identity issuance type-assert to it.
type IdentityIssuer interface {
	IssuerForIdentity(ctx context.Context, cn string) (crypto.Signer, *x509.Certificate, error)
}

// Compile-time check: the concrete CA supports per-identity issuance.
var _ IdentityIssuer = (*CA)(nil)

// IssuerForIdentity returns the signer and certificate for the configured CA
// identity with the given common name, enabling issuance from a specific —
// possibly non-selected — identity. A dedicated cluster intermediate can sign
// Raft transport certificates this way while SelectedCA continues to issue
// workload certificates.
//
// The identity is resolved from the CA configuration by Subject.CommonName,
// its certificate is fetched from the certificate store, and its private key
// from the identity's configured keystore backend. Returns ErrIdentityNotFound
// when no configured identity matches.
//
// Thread-safe: Yes
func (ca *CA) IssuerForIdentity(ctx context.Context, cn string) (crypto.Signer, *x509.Certificate, error) {
	// The named issuer's own chain decides its expiry (#3413).
	if err := ca.resumeAwaitingFor(ctx, true, cn); err != nil {
		return nil, nil, err
	}

	var identity *Identity
	for i := range ca.config.Identity {
		if ca.config.Identity[i].Subject.CommonName == cn {
			identity = &ca.config.Identity[i]
			break
		}
	}
	if identity == nil {
		return nil, nil, &ErrIdentityNotFound{CommonName: cn}
	}

	cert, err := ca.certStore.GetCertificate(cn)
	if err != nil {
		return nil, nil, &errs.Detail{Err: ErrCertificateNotFound, Detail: fmt.Sprintf("identity %q certificate: %v", cn, err)}
	}

	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		owned.clear()
		return nil, nil, err
	}
	signer, err := backend.Signer(ctx, attrs)
	if err != nil {
		owned.clear()
		return nil, nil, &errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("identity %q key: %v", cn, err)}
	}
	return ca.passwordScoped(ctx, identity, owned, signer), cert, nil
}

// =============================================================================
// Filtered CA Bundle & Extended Revocation
// =============================================================================

// CABundleFiltered returns a PEM bundle containing the CA certificates in the
// issuing chain, filtered by the provided store type and key algorithm. Pass
// the zero value for either filter to disable it.
//
// Thread-safe: Yes
func (ca *CA) CABundleFiltered(storeType types.StoreType, keyAlgorithm x509.PublicKeyAlgorithm) ([]byte, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	// When no filters are supplied the behaviour is equivalent to the
	// unfiltered CABundle.
	if storeType == "" && keyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return ca.CABundle()
	}

	ca.mu.RLock()
	rootCert := ca.rootCert
	chain := ca.issuerChain()
	ca.mu.RUnlock()

	var buf bytes.Buffer
	var encodeErr error
	appendFiltered := func(cert *x509.Certificate) {
		if cert == nil {
			return
		}
		if keyAlgorithm != x509.UnknownPublicKeyAlgorithm && cert.PublicKeyAlgorithm != keyAlgorithm {
			return
		}
		// storeType filtering: when a storeType is specified, restrict the
		// bundle to CAs whose configured store type (GetStoreType) matches.
		// We resolve via the issuing identity (rootIdentity for root,
		// intermediateIdentity for intermediate).
		if storeType != "" {
			matched := false
			for _, id := range ca.config.Identity {
				if id.Subject.CommonName == cert.Subject.CommonName &&
					id.GetStoreType() == storeType {
					matched = true
					break
				}
			}
			if !matched {
				return
			}
		}
		if err := pem.Encode(&buf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}); err != nil {
			encodeErr = errors.Join(encodeErr, err)
		}
	}

	for _, cert := range chain {
		appendFiltered(cert)
	}
	appendFiltered(rootCert)
	if encodeErr != nil {
		return nil, &errs.Detail{Err: ErrCertificateEncoding, Detail: fmt.Sprintf("%v", encodeErr)}
	}

	if buf.Len() == 0 {
		return nil, &errs.Detail{Err: ErrInvalidCertificateChain, Detail: "no certificates match filter"}
	}
	return buf.Bytes(), nil
}

// RevokeCert is the extended revocation entry point used by the ACME and TCG
// workflows. Unlike Revoke(serial, reason), it accepts the certificate
// itself and a RevokeOptions struct so callers can request key deletion in
// the same call.
//
// When an object store is configured, the revocation record is persisted so
// that the revocation survives process restarts. On startup, Load() reads
// the persisted revocations back into the in-memory map. Without an object
// store the revocation is held in memory only and a warning is logged.
//
// Thread-safe: Yes
func (ca *CA) RevokeCert(ctx context.Context, cert *x509.Certificate, opts RevokeOptions) error {
	if cert == nil {
		return ErrInvalidCertificate
	}
	if !ca.initialized.Load() {
		return ErrNotInitialized
	}
	// An unassigned reason is refused before the first storage operation,
	// so a refused request leaves no revocation or cleanup state behind.
	if !IsValidRevocationReason(opts.Reason) {
		return &errs.Detail{Err: ErrInvalidRequest, Detail: fmt.Sprintf("unassigned revocation reason %d", opts.Reason)}
	}

	if err := ca.recordRevocation(ctx, cert.SerialNumber, opts.Reason, opts.DeleteKeys); err != nil {
		return err
	}

	if !opts.DeleteKeys {
		return nil
	}

	// The certificate is already revoked at this point: recordRevocation
	// above succeeded, and that record -- not the cleanup below -- is what
	// makes the certificate invalid. Every cleanup target is still
	// attempted even if an earlier one fails, and their errors are joined
	// into the return rather than discarded (go-xkms#687), so a real
	// storage failure is never silently swallowed.
	var cleanupErrs []error

	// Resolve the exact KeyAttributes the CA generated or resolved for this
	// certificate's key at issuance (go-xkms#751): the certificate alone
	// carries only its CN and public key algorithm, which is not enough to
	// satisfy types.KeyAttributes.Validate (StoreType, KeyType are also
	// required) or to name the same key ID generation stored it under. A
	// certificate signed from a caller-supplied CSR (SignCSR) -- or one
	// issued before this recording existed -- has no such record: the CA
	// never held that key, so deletion is correctly a no-op rather than a
	// failure.
	//
	// Hold the name and the key across the whole cleanup, the locks issuance
	// and import take: an issuance under the same name or key either
	// finishes (published and recorded) before the cleanup looks, or waits
	// until it is done.
	// The certificate store indexes a certificate under its CertificateKey:
	// the common name, or the SPKI thumbprint of one without.
	name := certstore.CertificateKey(cert)
	ctx, rec, unlock, recErr, err := ca.lockRevokedCertificate(ctx, cert.SerialNumber, name)
	if err != nil {
		// No lock is held: nothing may be read for or deleted by the
		// cleanup.
		return err
	}
	defer unlock()

	// The certificate currently stored under the revoked certificate's
	// common name decides what the cleanup may touch: it may be a
	// replacement issued under the same name after the revoked one. When the
	// store cannot be read, nothing tells the cleanup whether a replacement
	// uses the key, so it deletes neither key nor certificate.
	stored, err := ca.storedCertificate(name)
	if err != nil {
		return err
	}

	switch {
	case recErr != nil:
		cleanupErrs = append(cleanupErrs, &errs.Wrapped{Msg: "ca: resolve issued key attributes failed", Err: recErr})
	case rec == nil:
		slog.Info("ca: revoke delete-keys: no CA-held key recorded for certificate; skipping key deletion",
			"serial", cert.SerialNumber.Text(10), "cn", cert.Subject.CommonName)
	case rec.CallerManaged:
		// A bound CSR's key is the caller's: the revoked certificate
		// stops being a user of it, and the key stays.
		slog.Info("ca: revoke delete-keys: the certificate certifies a caller-managed key; keeping it",
			"serial", cert.SerialNumber.Text(10), "cn", cert.Subject.CommonName)
		if err := ca.deleteIssuedKeyRecord(ctx, cert.SerialNumber); err != nil {
			cleanupErrs = append(cleanupErrs, &errs.Wrapped{Msg: "ca: delete issued key record failed", Err: err})
		}
	case ca.keyStore == nil:
		cleanupErrs = append(cleanupErrs, ErrKeyStoreRequired)
	default:
		attrs, err := rec.keyAttributes()
		if err != nil {
			cleanupErrs = append(cleanupErrs, &errs.Wrapped{Msg: "ca: resolve issued key attributes failed", Err: err})
		} else if err := ca.deleteRevokedKey(ctx, cert, attrs); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		} else if err := ca.deleteIssuedKeyRecord(ctx, cert.SerialNumber); err != nil {
			cleanupErrs = append(cleanupErrs, &errs.Wrapped{Msg: "ca: delete issued key record failed", Err: err})
		}
	}

	// certStore is the authoritative certificate store for every issuance
	// and import path (both IssueCertificateWithProfile/signCSR and
	// ImportCertificate/ImportCertificatePEM call StoreCertificate on it).
	// The keystore's own certificate side, by contrast, is never populated
	// for issued certificates -- only ImportCertificate/ImportCertificatePEM
	// call keyStore.SaveCert, and only best-effort -- so there is no
	// keyStore certificate copy to delete here.
	//
	// The certificate stored under the common name is deleted only while it
	// is the revoked one, byte for byte: a replacement issued under the same
	// name since, or another issuer's certificate that happens to share the
	// serial, stays. The delete itself compares and deletes in one store step, so
	// a certificate stored under the name by any other path between the
	// read and the delete stays too.
	var deleteErr error
	if stored != nil && bytes.Equal(stored.Raw, cert.Raw) {
		deleteErr = ca.deleteStoredCertificate(cert)
	}
	// An AK certificate's claim on its name ends with the certificate; it
	// stays while the certificate may still be stored.
	if deleteErr == nil {
		deleteErr = ca.releaseAKName(ctx, name, cert.SerialNumber)
	}
	if deleteErr != nil {
		cleanupErrs = append(cleanupErrs, deleteErr)
	}

	if len(cleanupErrs) > 0 {
		return errors.Join(cleanupErrs...)
	}
	return nil
}

// deleteStoredCertificate removes cert from the certificate store, which
// keeps one certificate per CertificateKey (the common name, or the SPKI
// thumbprint of a certificate with none), only when the certificate stored
// under that key is cert itself, compared and deleted in one store step
// (DeleteCertificateIfStored). A certificate the store never held (a
// Kubernetes certificate, whose name is scoped to its cluster) leaves the
// store as it is, and so does another certificate stored under the key,
// before or during the revocation: revoking one certificate never deletes
// another.
func (ca *CA) deleteStoredCertificate(cert *x509.Certificate) error {
	deleted, err := ca.certStore.DeleteCertificateIfStored(cert)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: certstore delete certificate failed", Err: err}
	}
	if !deleted {
		slog.Info("ca: revoke delete-keys: the certificate store does not hold this certificate under its key; leaving the store as it is",
			"serial", cert.SerialNumber.Text(10), "key", certstore.CertificateKey(cert))
	}
	return nil
}

// lockRevokedCertificate takes the issuance locks of the certificate-store
// name name and of the key the issued-key record of serial names, and reads
// that record under them. The record is written by the issuance that holds
// the name until it is written, so it is read again once the locks are
// held; when it then names a key whose lock is not held, the locks are
// released and taken again with that key's, keeping the fixed lock order.
// It returns the locked context, the record (nil when there is none), the
// release function, the error reading the record and, last, the error
// taking the locks, when none is held and the release function does
// nothing. The record is returned whole, so whether its key is
// caller-managed and which key it names come from one read: a record
// removed since by another cleanup is never read as a CA-held key.
func (ca *CA) lockRevokedCertificate(ctx context.Context, serial *big.Int, name string) (context.Context, *persistedIssuedKey, func(), error, error) {
	// The read before the locks only picks the key lock to take first; its
	// error is not reported, since the read under the locks decides.
	rec, _ := ca.readIssuedKeyRecord(ctx, serial)
	for {
		lockedCN := ""
		if rec != nil {
			lockedCN = rec.CN
		}
		lockedCtx, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(name), keyLockKey(lockedCN))
		if err != nil {
			return ctx, nil, func() {}, nil, err
		}
		var recErr error
		rec, recErr = ca.readIssuedKeyRecord(lockedCtx, serial)
		if recErr != nil || rec == nil || rec.CN == lockedCN {
			return lockedCtx, rec, unlock, recErr, nil
		}
		unlock()
	}
}

// storeCertificateLocked publishes cert in the certificate store under the
// issuance lock of the name it is stored under, so a revocation of an older
// certificate with that name never runs between the publication and its own
// cleanup.
func (ca *CA) storeCertificateLocked(ctx context.Context, cert *x509.Certificate) error {
	_, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(certstore.CertificateKey(cert)))
	if err != nil {
		return err
	}
	defer unlock()
	return ca.certStore.StoreCertificate(cert)
}

// storeAKCertificateLocked is storeCertificateLocked for an AK certificate of
// tenantID. The common name the certificate is stored under does not name the
// tenant, so a certificate of another tenant stored under it is kept and
// cert is refused with ErrCertificateAlreadyExists. So is one whose tenant the
// CA did not record. A certificate of the same tenant is replaced.
//
// The issuance lock is this process's own, and the certificate store has no
// conditional write. The tenant therefore claims the name in the shared
// revocation store first (claimAKName): of two CA processes storing for two
// tenants only one gets the claim, and only the holder writes. The stored
// certificate is judged before the claim, so a refused request leaves none,
// and again after it, for one stored in between.
func (ca *CA) storeAKCertificateLocked(ctx context.Context, cert *x509.Certificate, tenantID string) error {
	name := certstore.CertificateKey(cert)
	ctx, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(name))
	if err != nil {
		return err
	}
	defer unlock()
	replaces, err := ca.checkStoredAKOwner(ctx, name, tenantID)
	if err != nil {
		return err
	}
	if err := ca.claimAKName(ctx, name, cert.SerialNumber, replaces, tenantID); err != nil {
		return err
	}
	if _, err := ca.checkStoredAKOwner(ctx, name, tenantID); err != nil {
		return errors.Join(err, ca.releaseAKName(ctx, name, cert.SerialNumber))
	}
	// A failed write may still have stored the certificate, so the claim
	// stays: the tenant's next certificate takes it over.
	return ca.certStore.StoreCertificate(cert)
}

// checkStoredAKOwner refuses the certificate-store name name to tenantID
// while the certificate stored under it is another tenant's, or its tenant is
// not recorded or cannot be read. It returns the serial of the tenant's own
// certificate stored there, or nil when there is none.
func (ca *CA) checkStoredAKOwner(ctx context.Context, name, tenantID string) (*big.Int, error) {
	stored, err := ca.storedCertificate(name)
	if err != nil || stored == nil {
		return nil, err
	}
	owner, recorded, err := ca.storedCertificateOwner(ctx, name, stored)
	if err != nil {
		return nil, err
	}
	if !recorded || owner != tenantID {
		return nil, akNameInUseError()
	}
	return stored.SerialNumber, nil
}

// storedCertificateOwner returns the tenant of cert, stored under name, as
// this CA recorded it: at its issuance or, for an AK certificate signed with a
// caller's signer, which has no such record, in the claim on its name. It
// reports false when neither names the certificate (an imported one, one of
// the CA hierarchy, one older than the records). The subject is not asked:
// whoever made the certificate chose it.
func (ca *CA) storedCertificateOwner(ctx context.Context, name string, cert *x509.Certificate) (string, bool, error) {
	if ca.revocationStore == nil {
		return "", false, nil
	}
	rec, err := ca.certTenantRecord(ctx, cert.SerialNumber)
	if err != nil {
		return "", false, err
	}
	if rec != nil {
		return rec.TenantID, true, nil
	}
	_, claim, err := ca.akNameClaim(ctx, akNameStorageKey(name))
	if err != nil || claim == nil || !claim.names(cert.SerialNumber) {
		return "", false, err
	}
	return claim.TenantID, true, nil
}

// storedCertificate returns the certificate the certificate store holds
// under name (a certstore.CertificateKey), or nil when it holds none (or
// there is no certificate store).
func (ca *CA) storedCertificate(name string) (*x509.Certificate, error) {
	if ca.certStore == nil {
		return nil, nil
	}
	stored, err := ca.certStore.GetCertificate(name)
	if err != nil {
		if errors.Is(err, certstore.ErrCertNotFound) {
			return nil, nil
		}
		return nil, &errs.Wrapped{Msg: "ca: certstore read certificate failed", Err: err}
	}
	return stored, nil
}

// deleteRevokedKey deletes the key stored under attrs unless another
// certificate uses the key: any other unrevoked certificate the issued-key
// records or the certificate store name with the same key. A replacement
// under the revoked certificate's name that certifies another key is no
// user of this one. A key generated since under the same attributes was issued a
// certificate of its own, which those records name, so it is kept too.
//
// The key stored under attrs is deleted only while it is provably the key
// the revoked certificate certifies: its public key is read and compared
// with the certificate's. A key replaced under the same attributes since
// (rotated before any certificate for the new key exists), or a key of a
// backend with versions whose current version is not the one the
// certificate certifies, cannot be shown to be the certificate's: it is
// kept and reported (ErrKeyCertMismatch), and the record that names it
// stays. So is a key that cannot be opened to read its public
// key (a password-protected one, whose password the issued-key record does
// not keep): cleanup never deletes a key it cannot show is the revoked
// certificate's. Such a key is reported (ErrKeyRetrievalFailed) and the
// record that names it stays. A key already gone,
// or confirmed destroyed by its backend, is not an error; any other failure
// to read the key is returned, and the key is kept.
func (ca *CA) deleteRevokedKey(ctx context.Context, cert *x509.Certificate, attrs *types.KeyAttributes) error {
	used, err := ca.keyUsedByLiveCertificate(ctx, attrs, cert)
	if err != nil {
		return err
	}
	if used {
		slog.Info("ca: revoke delete-keys: another unrevoked certificate uses the key; keeping it",
			"serial", cert.SerialNumber.Text(10), "cn", cert.Subject.CommonName)
		return nil
	}
	signer, err := ca.keyStore.Signer(ctx, attrs)
	if err != nil {
		// A key already gone, or confirmed destroyed by its backend, is
		// cleaned up. Vault reports a key not found when only its local
		// metadata is missing, before Transit is asked, so that is no proof
		// the remote key is gone: the key's record stays.
		if errors.Is(err, backendpkg.ErrKeyNotFound) && attrs.StoreType == types.StoreVault {
			return &errs.Wrapped{Msg: "ca: keystore read key failed: Vault cannot confirm the key is gone", Err: err}
		}
		if errors.Is(err, backendpkg.ErrKeyNotFound) || errors.Is(err, backenderr.ErrKeyDestroyed) {
			return nil
		}
		if errors.Is(err, pkcs8.ErrKeyDecodingFailed) || errors.Is(err, pkcs8.ErrInvalidPassword) {
			// The key is kept, since it cannot be shown to be the
			// certificate's; the cleanup is not done, and the record
			// that names the key stays.
			slog.Info("ca: revoke delete-keys: the stored key cannot be opened to match it to the certificate; keeping it",
				"serial", cert.SerialNumber.Text(10), "cn", cert.Subject.CommonName, "err", err)
			return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("the key of serial %s cannot be opened to match it to the certificate; it is kept: %v", cert.SerialNumber.Text(10), err)}
		}
		// The key service failed: the cleanup reports it rather than
		// finishing with the key still stored.
		return &errs.Wrapped{Msg: "ca: keystore read key failed", Err: err}
	}
	if !samePublicKey(signer.Public(), cert.PublicKey) {
		// The key, or the version a backend resolves, is not the one the
		// certificate certifies; nothing shows the certificate's key is
		// gone, so the cleanup is not done and the record stays.
		slog.Info("ca: revoke delete-keys: the stored key is not the certificate's key; keeping it",
			"serial", cert.SerialNumber.Text(10), "cn", cert.Subject.CommonName)
		return &errs.Detail{Err: ErrKeyCertMismatch, Detail: fmt.Sprintf("the key stored for serial %s is not the key the certificate certifies; it is kept", cert.SerialNumber.Text(10))}
	}
	if err := ca.keyStore.DeleteKey(ctx, attrs); err != nil {
		if errors.Is(err, backendpkg.ErrKeyNotFound) || errors.Is(err, backenderr.ErrKeyDestroyed) {
			return nil
		}
		return &errs.Wrapped{Msg: "ca: keystore delete key failed", Err: err}
	}
	return nil
}

// keyUsedByLiveCertificate reports whether a certificate other than cert is
// recorded as issued with the key attrs names, for the public key cert
// certifies, and is not revoked. Certificates of different subjects share a key when issued with
// the same explicit KeyAttributes, so the certificate stored under one name
// does not show every user of a key; the issued-key records, written for
// every certificate whose key the CA holds, do, and the stored certificates
// show a user issued without a record. Keys are matched by their
// common name (keyLockKey), which never misses a user of the key.
func (ca *CA) keyUsedByLiveCertificate(ctx context.Context, attrs *types.KeyAttributes, cert *x509.Certificate) (bool, error) {
	serial := cert.SerialNumber
	publicKey := spkiFingerprint(cert.RawSubjectPublicKeyInfo)
	var users []*big.Int
	pending := map[string]bool{}
	err := ca.revocationStore.Scan(ctx, issuedKeyPrefix, func(_ string, value []byte) error {
		var rec persistedIssuedKey
		if err := json.Unmarshal(value, &rec); err != nil {
			return &errs.Wrapped{Msg: "ca: unmarshal issued key", Err: err}
		}
		if rec.CN != attrs.CN {
			return nil
		}
		// One common name may name several keys (another partition,
		// algorithm, key type or backend): only a record of this same key
		// is a user of it.
		recAttrs, err := rec.keyAttributes()
		if err != nil {
			return err
		}
		if !sameBackendKey(recAttrs, attrs) {
			return nil
		}
		// A software key is one generation: a certificate of another
		// public key certifies a key rotated since, no user of this one.
		// Any other backend deletes the logical key with every version
		// (GCP KMS destroys them all), so a certificate of any version of
		// it is a user.
		software := recAttrs.StoreType == types.StoreSoftware && attrs.StoreType == types.StoreSoftware
		if software && rec.PublicKey != "" && rec.PublicKey != publicKey {
			return nil
		}
		other, ok := new(big.Int).SetString(rec.Serial, 10)
		if !ok {
			return &errs.Message{Msg: "ca: issued key record has an invalid serial"}
		}
		if other.Cmp(serial) == 0 {
			return nil
		}
		if rec.Pending {
			pending[other.String()] = true
			return nil
		}
		users = append(users, other)
		return nil
	})
	if err != nil {
		return false, &errs.Wrapped{Msg: "ca: list issued keys failed", Err: err}
	}
	published, err := ca.storedSerials(pending)
	if err != nil {
		return false, err
	}
	users = append(users, published...)
	for _, other := range users {
		revoked, err := ca.lookupRevocation(ctx, other)
		if err != nil {
			return false, &errs.Wrapped{Msg: "ca: read revocation failed", Err: err}
		}
		if revoked == nil {
			return true, nil
		}
	}
	return ca.storedCertificateUsesKey(ctx, cert)
}

// storedSerials returns the serials of pending that name a certificate in
// the certificate store: the publication of a pending record that reached
// the store, though the record was never cleared.
func (ca *CA) storedSerials(pending map[string]bool) ([]*big.Int, error) {
	if len(pending) == 0 || ca.certStore == nil {
		return nil, nil
	}
	stored, err := ca.certStore.ListCertificates()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "ca: certstore list certificates failed", Err: err}
	}
	var serials []*big.Int
	for _, other := range stored {
		if pending[other.SerialNumber.String()] {
			serials = append(serials, other.SerialNumber)
		}
	}
	return serials, nil
}

// storedCertificateUsesKey reports whether the certificate store holds an
// unrevoked certificate other than cert that certifies cert's public key.
// A certificate issued without an issued-key record (a bound CSR signed
// before those records were written, or a CSR whose public key is the
// keystore key's) uses the key without any record naming it; the stored
// certificates show it.
func (ca *CA) storedCertificateUsesKey(ctx context.Context, cert *x509.Certificate) (bool, error) {
	if ca.certStore == nil {
		return false, nil
	}
	stored, err := ca.certStore.ListCertificates()
	if err != nil {
		return false, &errs.Wrapped{Msg: "ca: certstore list certificates failed", Err: err}
	}
	for _, other := range stored {
		if bytes.Equal(other.Raw, cert.Raw) || !bytes.Equal(other.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
			continue
		}
		// This CA's revocation store holds the revocations of the
		// certificates it issued, as the revoked one was: it says nothing
		// about a certificate of another issuer, whose serial may be one
		// revoked here, so that certificate is a live user of the key.
		if !bytes.Equal(other.RawIssuer, cert.RawIssuer) || !bytes.Equal(other.AuthorityKeyId, cert.AuthorityKeyId) {
			return true, nil
		}
		revoked, err := ca.lookupRevocation(ctx, other.SerialNumber)
		if err != nil {
			return false, &errs.Wrapped{Msg: "ca: read revocation failed", Err: err}
		}
		if revoked == nil {
			return true, nil
		}
	}
	return false, nil
}

// samePublicKey reports whether a and b are the same public key.
func samePublicKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// sameBackendKey reports whether a and b may name one keystore key, by the
// identity the backend addresses the key with. The software store addresses
// a key by its full key identifier (tenant, partition, store type, key type,
// common name and algorithm), which leaves out the backend name: attributes
// that leave the backend empty and attributes that name it open one key, so
// two software keys differ only when that identifier does. Every other backend
// but AWS KMS (tenant and common name) is taken to address a key by its
// common name alone, as the GCP KMS backend
// does within its key ring (Signer, Delete and RotateKey all resolve
// attrs.CN): two such records with one common name are the same key, whatever
// their partition, key type or algorithm. A record pair of different stores
// is compared the same way, so a user of the key is never missed.
func sameBackendKey(a, b *types.KeyAttributes) bool {
	if a.StoreType == types.StoreSoftware && b.StoreType == types.StoreSoftware {
		return a.ID() == b.ID()
	}
	// AWS KMS addresses a key by its tenant and common name: one common
	// name in two tenants names two keys.
	if a.StoreType == types.StoreAWSKMS && b.StoreType == types.StoreAWSKMS && a.TenantID != b.TenantID {
		return false
	}
	return a.CN == b.CN
}

// =============================================================================
// Revocation Persistence Helpers
// =============================================================================

// revocationKeyPrefix is the object-store key prefix used for revocation
// records. Each record lives at "revocations/<serial-decimal>.json".
const revocationKeyPrefix = "revocations/"

// persistedRevocation is the on-disk form of a revocation record. Keeping it
// separate from RevocationInfo lets us serialise stable JSON regardless of
// future additions to the in-memory type.
type persistedRevocation struct {
	Serial      string    `json:"serial"`
	Reason      int       `json:"reason"`
	RevokedAt   time.Time `json:"revoked_at"`
	DeletedKeys bool      `json:"deleted_keys"`
	// LogPending marks a revocation whose transparency-log append has not completed.
	LogPending bool `json:"log_pending,omitempty"`
	// LogClaim names the completer that holds the pending log append until LogClaimUntil.
	LogClaim string `json:"log_claim,omitempty"`
	// LogClaimUntil is when LogClaim lapses and another completer may take the append over.
	LogClaimUntil time.Time `json:"log_claim_until,omitzero"`
}

// revocationKey returns the object-store key for a given serial number.
func revocationKey(serial *big.Int) string {
	return revocationKeyPrefix + serial.Text(10)
}

// recordRevocation captures a revocation in the datastore-backed revocation
// store and, once that write actually lands, in the in-memory map. It is
// shared by Revoke (serial-based) and RevokeCert (certificate-based) to keep
// behaviour consistent.
//
// Ordering matters (go-xkms#1131). The duplicate check reads through
// lookupRevocation -- the map, then the replicated store -- instead of the
// map alone, so a serial another cluster node already revoked is caught here
// rather than silently overwritten with this call's reason and time. The
// write itself goes to the store via putRevocationBlobIfAbsent before the map
// is touched: a store failure returns a typed error with the map left
// exactly as it was, so a caller can retry once the store recovers instead of
// a retry being rejected with ErrAlreadyRevoked for a record that was never
// actually persisted. Only a write that lands -- ours or, if we lost a race
// to another node between the duplicate check and the write, the one that
// beat us -- updates the map, via cacheRevocation.
//
// The store write uses PutIfAbsent, the one guarded primitive
// storage.Backend declares unconditionally (compare-and-swap and
// compare-and-delete are optional capabilities; create-if-absent is not).
// For a replicated backend (go-qrdb, in every configuration this package
// runs against) PutIfAbsent is a linearizable cross-node compare-and-swap
// keyed on "the record has never been written" -- see
// pkg/storage/qrdb/backend_putifabsent.go -- so two nodes racing to revoke
// the same serial can still both attempt the write, but only one of them
// stores it; the loser observes stored=false and reports ErrAlreadyRevoked
// with the winner's record rather than corrupting it. This closes the race
// the duplicate check alone cannot: the duplicate check and the write are
// two separate store operations, and PutIfAbsent -- not an extra check --
// is what makes the second one refuse when the first already landed
// elsewhere.
func (ca *CA) recordRevocation(ctx context.Context, serial *big.Int, reason int, deletedKeys bool) error {
	if serial == nil {
		return ErrInvalidCertificate
	}
	// RFC 5280 §5.3.1 leaves 7 and anything outside 0-10 unassigned: refuse
	// such a reason before anything is read or written, so a corrected retry
	// can still revoke.
	if !IsValidRevocationReason(reason) {
		return &errs.Detail{Err: ErrInvalidRequest, Detail: fmt.Sprintf("unassigned revocation reason %d", reason)}
	}

	key := serial.Text(10)

	// Fail-closed duplicate check: a store read fault here must abort the
	// revocation attempt, never be treated as "not yet revoked".
	existing, err := ca.lookupRevocation(ctx, serial)
	if err != nil {
		return err
	}
	if existing != nil {
		// A revocation whose log append failed earlier is appended now.
		if ca.transparencyLog != nil {
			completed, err := ca.completeRevocationLog(ctx, serial)
			if err != nil {
				return err
			}
			// Completing the earlier revocation's log entry answers a retry of
			// that revocation only: a different reason is not what was stored.
			if completed && existing.Reason == reason {
				return nil
			}
		}
		return alreadyRevokedError(existing)
	}

	now := time.Now()
	payload := persistedRevocation{
		Serial:      key,
		Reason:      reason,
		RevokedAt:   now,
		DeletedKeys: deletedKeys,
		LogPending:  ca.transparencyLog != nil,
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("marshal revocation: %v", err)}
	}

	stored, err := ca.putRevocationBlobIfAbsent(ctx, serial, buf)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "persist revocation", Cause: err}
	}
	if !stored {
		// Another writer's record for this serial landed between our
		// duplicate check and our write. Report ErrAlreadyRevoked with
		// whatever the store now holds; fall back to the bare sentinel if
		// even that read cannot complete, since the write's own stored=false
		// already proves a record exists.
		winner, lookupErr := ca.lookupRevocation(ctx, serial)
		if lookupErr == nil && winner != nil {
			return alreadyRevokedError(winner)
		}
		return ErrAlreadyRevoked
	}

	ca.cacheRevocation(&RevocationInfo{
		SerialNumber:   serial,
		RevocationTime: now,
		Reason:         reason,
	})

	// Refresh the published CRL so it reflects this revocation without
	// waiting for its NextUpdate to lapse. Best-effort: the revocation
	// state above (what enforcement/IsRevoked/OCSP read) is already
	// durable, and a CRL refresh failure here self-heals on the next read
	// past NextUpdate (see CRL in crl_persistence.go) or the next
	// successful revocation.
	if _, err := ca.generateAndPersistCRL(ctx); err != nil {
		slog.Warn("ca: failed to refresh crl after revocation", "serial", key, "err", err)
	}

	// Every revocation is appended to the revocation transparency log
	// (docs/SPEC.md, transparency-log) once it is durable; an
	// already-revoked serial returned above and appends nothing. The record
	// stays LogPending until the append succeeds, so a retry completes it.
	if ca.transparencyLog == nil {
		return nil
	}
	_, err = ca.completeRevocationLog(ctx, serial)
	return err
}

// completeRevocationLog appends the revoked entry of a LogPending revocation
// record and clears the flag; completed is false when nothing was pending.
//
// A completer first claims the record with a compare-and-swap, so of several
// completers (on one node or many) only the claimer appends. The claim is a
// lease: a live claim held by another completer is left alone, a lapsed one is
// taken over and appended again, and a failed append releases it. A claim this
// CA already appended under is only cleared, so a retry after a failed clear
// appends nothing a second time.
func (ca *CA) completeRevocationLog(ctx context.Context, serial *big.Int) (completed bool, err error) {
	ca.revocationLogMu.Lock()
	defer ca.revocationLogMu.Unlock()

	data, err := ca.getRevocationBlob(ctx, serial)
	if err != nil {
		return false, err
	}
	rec, err := decodeRevocation(serial, data)
	if err != nil {
		return false, err
	}
	if !rec.LogPending {
		return false, nil
	}
	now := ca.now()
	if rec.LogClaim != "" {
		if _, appended := ca.revocationLogAppended[rec.LogClaim]; appended {
			// This CA appended under the claim; only clearing the flags is left.
			if err := ca.clearRevocationLogPending(ctx, serial, data, rec); err != nil {
				return false, err
			}
			delete(ca.revocationLogAppended, rec.LogClaim)
			return true, nil
		}
		if now.Before(rec.LogClaimUntil) {
			// A live claim belongs to a completer that is still appending.
			return false, &errs.Detail{Err: ErrRevocationLogPending, Detail: "serial " + serial.Text(10) + " claimed by another completer"}
		}
	}

	claimID, err := newRevocationLogClaimID()
	if err != nil {
		return false, err
	}
	claimed := rec
	claimed.LogClaim, claimed.LogClaimUntil = claimID, now.Add(revocationLogClaimLease)
	claimedData, err := json.Marshal(claimed)
	if err != nil {
		return false, &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("marshal revocation: %v", err)}
	}
	swapped, err := ca.swapRevocation(ctx, serial, data, claimedData)
	if err != nil {
		return false, err
	}
	if !swapped {
		// Another completer changed the record first; only a cleared flag is a completed append.
		return ca.revocationLogSettled(ctx, serial)
	}

	// The claim is renewed while the append runs, so a slow append keeps it
	// and no other completer takes it over and appends the entry again.
	renewal := ca.renewRevocationLogClaim(ctx, serial, claimed, claimedData)
	appendErr := tlog.AppendEntry(renewal.ctx, ca.transparencyLog, tlog.Revoked{
		Serial: serial.Text(16),
		Reason: RevocationReasonName(rec.Reason),
	})
	claimed, claimedData, lost := renewal.stop()
	if lost && appendErr != nil {
		// Another completer holds the record now; it appends the entry.
		return false, errors.Join(appendErr, &errs.Detail{Err: ErrRevocationLogPending, Detail: "serial " + serial.Text(10) + " claim lost while appending"})
	}
	if err := appendErr; err != nil {
		// Release the claim so a retry appends at once; an unreleased claim lapses at LogClaimUntil.
		released := rec
		released.LogClaim, released.LogClaimUntil = "", time.Time{}
		releasedData, marshalErr := json.Marshal(released)
		if marshalErr != nil {
			return false, errors.Join(err, marshalErr)
		}
		if _, releaseErr := ca.swapRevocation(ctx, serial, claimedData, releasedData); releaseErr != nil {
			return false, errors.Join(err, releaseErr)
		}
		return false, err
	}
	if ca.revocationLogAppended == nil {
		ca.revocationLogAppended = make(map[string]struct{})
	}
	ca.revocationLogAppended[claimID] = struct{}{}
	if err := ca.clearRevocationLogPending(ctx, serial, claimedData, claimed); err != nil {
		return false, err
	}
	delete(ca.revocationLogAppended, claimID)
	return true, nil
}

// FlushPendingRevocations appends the revoked entry of every stored revocation
// whose entry is not in the log yet, oldest first, so a revocation recorded
// just before a stop or while the log was down is logged without waiting for
// a second Revoke. Any error means entries may be left: call it again. It
// goes on past a record it cannot complete, one another completer holds
// (ErrRevocationLogPending) included, and stops at the first entry the log
// refuses, because the log would refuse the rest too.
func (ca *CA) FlushPendingRevocations(ctx context.Context) error {
	if ca.transparencyLog == nil || ca.revocationStore == nil {
		return nil
	}
	blobs, err := ca.listRevocationBlobs(ctx)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "list revocations", Cause: err}
	}
	var failed []error
	var pending []*RevocationInfo
	for key, data := range blobs {
		info, err := decodeRevocationRecord(key, data)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		rec, err := decodeRevocation(info.SerialNumber, data)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if rec.LogPending {
			pending = append(pending, info)
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		a, b := pending[i], pending[j]
		if !a.RevocationTime.Equal(b.RevocationTime) {
			return a.RevocationTime.Before(b.RevocationTime)
		}
		return a.SerialNumber.Cmp(b.SerialNumber) < 0
	})
	for _, info := range pending {
		if err := ctx.Err(); err != nil {
			failed = append(failed, err)
			break
		}
		if _, err := ca.completeRevocationLog(ctx, info.SerialNumber); err != nil {
			failed = append(failed, err)
			var refused *tlog.AppendError
			if errors.As(err, &refused) {
				break
			}
		}
	}
	return errors.Join(failed...)
}

// revocationLogSettled reports completed when the stored record's log append is
// durably done, else ErrRevocationLogPending so the caller retries.
func (ca *CA) revocationLogSettled(ctx context.Context, serial *big.Int) (bool, error) {
	data, err := ca.getRevocationBlob(ctx, serial)
	if err != nil {
		return false, err
	}
	rec, err := decodeRevocation(serial, data)
	if err != nil {
		return false, err
	}
	if rec.LogPending {
		return false, &errs.Detail{Err: ErrRevocationLogPending, Detail: "serial " + serial.Text(10) + " changed by another completer"}
	}
	return true, nil
}

// revocationLogClaimLease bounds how long a claimed revocation-log append
// blocks other completers once its claimer stops renewing it; a var so tests
// can shorten it.
var revocationLogClaimLease = 5 * time.Minute

// revocationLogClaimRenewal renews a revocation-log claim while its append
// runs. ctx ends when the claim is lost, so the append stops.
type revocationLogClaimRenewal struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	rec    persistedRevocation
	data   []byte
	lost   bool
}

// renewRevocationLogClaim extends the claim in rec (stored as data) by a
// lease every third of a lease until stop is called. A renewal that finds
// the record changed by someone else marks the claim lost and ends ctx; a
// renewal that cannot reach the store is retried at the next tick.
func (ca *CA) renewRevocationLogClaim(ctx context.Context, serial *big.Int, rec persistedRevocation, data []byte) *revocationLogClaimRenewal {
	r := &revocationLogClaimRenewal{rec: rec, data: data, done: make(chan struct{})}
	r.ctx, r.cancel = context.WithCancel(ctx)
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(revocationLogClaimLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
			}
			r.mu.Lock()
			next := r.rec
			next.LogClaimUntil = ca.now().Add(revocationLogClaimLease)
			nextData, err := json.Marshal(next)
			if err == nil {
				var swapped bool
				swapped, err = ca.swapRevocation(r.ctx, serial, r.data, nextData)
				switch {
				case err == nil && swapped:
					r.rec, r.data = next, nextData
				case err == nil:
					r.lost = true
				}
			}
			lost := r.lost
			r.mu.Unlock()
			if lost {
				r.cancel()
				return
			}
		}
	}()
	return r
}

// stop ends the renewals and returns the claimed record as last stored and
// whether the claim was lost.
func (r *revocationLogClaimRenewal) stop() (persistedRevocation, []byte, bool) {
	r.cancel()
	<-r.done
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rec, r.data, r.lost
}

// newRevocationLogClaimID returns a random identifier for one revocation-log claim.
func newRevocationLogClaimID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("revocation-log claim id: %v", err)}
	}
	return hex.EncodeToString(buf), nil
}

// decodeRevocation parses a stored revocation record.
func decodeRevocation(serial *big.Int, data []byte) (persistedRevocation, error) {
	var rec persistedRevocation
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, &errs.Detail{Err: ErrRevocationRecordCorrupt, Detail: fmt.Sprintf("serial %s: %v", serial.Text(10), err)}
	}
	return rec, nil
}

// clearRevocationLogPending swaps the stored record data for rec with its log
// flags cleared; a record another completer already changed is left as it is.
func (ca *CA) clearRevocationLogPending(ctx context.Context, serial *big.Int, data []byte, rec persistedRevocation) error {
	rec.LogPending, rec.LogClaim, rec.LogClaimUntil = false, "", time.Time{}
	buf, err := json.Marshal(rec)
	if err != nil {
		return &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("marshal revocation: %v", err)}
	}
	_, err = ca.swapRevocation(ctx, serial, data, buf)
	return err
}

// swapRevocation replaces the serial's stored record with next only when it
// still holds expected: a guarded write when the store offers one, else a
// read-compare-write under revocationLogMu.
func (ca *CA) swapRevocation(ctx context.Context, serial *big.Int, expected, next []byte) (bool, error) {
	key := revocationKey(serial) + ".json"
	if cas, ok := ca.revocationStore.(storage.CompareAndSwapper); ok {
		swapped, _, err := cas.CompareAndSwap(ctx, key, expected, next)
		if err != nil {
			return false, &errs.Joined{Lead: ErrStorageError, Detail: "swap revocation", Cause: err}
		}
		return swapped, nil
	}
	current, err := ca.getRevocationBlob(ctx, serial)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(current, expected) {
		return false, nil
	}
	if err := ca.revocationStore.Put(ctx, key, next); err != nil {
		return false, &errs.Joined{Lead: ErrStorageError, Detail: "swap revocation", Cause: err}
	}
	return true, nil
}

// alreadyRevokedError renders ErrAlreadyRevoked carrying info's original
// revocation time and reason, so a caller that loses a revocation race --
// either at recordRevocation's duplicate check or at its guarded write --
// learns what is already on record rather than only that it lost.
func alreadyRevokedError(info *RevocationInfo) error {
	return &errs.Detail{
		Err: ErrAlreadyRevoked,
		Detail: fmt.Sprintf("serial %s revoked at %s with reason %d",
			info.SerialNumber.Text(10), info.RevocationTime.Format(time.RFC3339), info.Reason),
	}
}

// putRevocationBlobIfAbsent persists a serialized revocation record to the
// datastore-backed revocation store via the guarded PutIfAbsent write,
// storage.Backend's create-if-absent primitive, the one guarded write every
// Backend implementation -- not just those that opt into CompareAndSwapper --
// must provide. It reports stored=false, not an error, when a record for
// this serial already exists: that is the guard doing its job, and
// recordRevocation reads it as "another writer already recorded this
// serial", never as a fault.
func (ca *CA) putRevocationBlobIfAbsent(ctx context.Context, serial *big.Int, buf []byte) (bool, error) {
	return ca.revocationStore.PutIfAbsent(ctx, revocationKey(serial)+".json", buf)
}

// getRevocationBlob reads a single persisted revocation record from the
// datastore-backed revocation store. Returns ErrCRLNotFound when no record
// exists for serial; lookupRevocation relies on that distinction to report
// "not revoked" only for a definite miss, never for a store fault.
func (ca *CA) getRevocationBlob(ctx context.Context, serial *big.Int) ([]byte, error) {
	data, err := ca.revocationStore.Get(ctx, revocationKey(serial)+".json")
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrCRLNotFound
		}
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "get revocation", Cause: err}
	}
	return data, nil
}

// listRevocationBlobs reads all persisted revocation records (key -> JSON
// payload) from the datastore-backed revocation store.
func (ca *CA) listRevocationBlobs(ctx context.Context) (map[string][]byte, error) {
	out := make(map[string][]byte)
	err := ca.revocationStore.Scan(ctx, revocationKeyPrefix, func(k string, v []byte) error {
		out[k] = append([]byte(nil), v...)
		return nil
	})
	return out, err
}

// decodeRevocationRecord decodes the persisted revocation record stored
// under key. It fails with ErrRevocationRecordCorrupt, naming key, when the
// payload is not a valid record or names a serial other than the one key
// was written for (revocationKey(serial)+".json"). Every reader of
// revocation state -- Load, IsRevoked, OCSP and CRL generation -- goes
// through here, so none of them can treat an unreadable record as "not
// revoked".
func decodeRevocationRecord(key string, data []byte) (*RevocationInfo, error) {
	var rec persistedRevocation
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, &errs.Detail{Err: ErrRevocationRecordCorrupt, Detail: fmt.Sprintf("key %q: %v", key, err)}
	}
	serial, ok := new(big.Int).SetString(rec.Serial, 10)
	if !ok {
		return nil, &errs.Detail{Err: ErrRevocationRecordCorrupt, Detail: fmt.Sprintf("key %q: invalid serial %q", key, rec.Serial)}
	}
	if revocationKey(serial)+".json" != key {
		return nil, &errs.Detail{Err: ErrRevocationRecordCorrupt, Detail: fmt.Sprintf("key %q: record names serial %s", key, rec.Serial)}
	}
	return &RevocationInfo{
		SerialNumber:   serial,
		RevocationTime: rec.RevokedAt,
		Reason:         rec.Reason,
	}, nil
}

// cacheRevocation records info in the in-memory revocations map unless an
// entry for the serial is already present, and returns the entry the map
// holds afterwards. Caching is safe without invalidation because revocation
// is permanent: this CA has no un-revoke or hold-release path, so a serial
// that is revoked in the store stays revoked. Only positive results are
// ever cached -- a miss is always re-read from the store, because another
// instance may revoke the serial at any time.
func (ca *CA) cacheRevocation(info *RevocationInfo) *RevocationInfo {
	key := info.SerialNumber.Text(10)
	ca.revocationsMutex.Lock()
	defer ca.revocationsMutex.Unlock()
	if existing, ok := ca.revocations[key]; ok {
		return existing
	}
	ca.revocations[key] = info
	return info
}

// lookupRevocation reports the revocation of serial, or nil when serial is
// not revoked. It is the one read path for a single serial, shared by
// IsRevoked (and so Verify and VerifyPeerCertificate) and the OCSP
// responder.
//
// The in-memory map is consulted first. On a miss the replicated
// revocationStore is read, so a revocation written by another instance in
// the cluster -- which never passes through this instance's map -- is
// still seen. A hit from the store is cached (see cacheRevocation).
//
// Only a definite storage.ErrNotFound means "not revoked". Any other store
// fault is returned wrapped in ErrStorageError and a record that cannot be
// decoded in ErrRevocationRecordCorrupt; neither is ever reported as "not
// revoked".
func (ca *CA) lookupRevocation(ctx context.Context, serial *big.Int) (*RevocationInfo, error) {
	ca.revocationsMutex.RLock()
	info, ok := ca.revocations[serial.Text(10)]
	ca.revocationsMutex.RUnlock()
	if ok {
		return info, nil
	}

	data, err := ca.getRevocationBlob(ctx, serial)
	if err != nil {
		if errors.Is(err, ErrCRLNotFound) {
			return nil, nil
		}
		return nil, err
	}
	info, err = decodeRevocationRecord(revocationKey(serial)+".json", data)
	if err != nil {
		return nil, err
	}
	return ca.cacheRevocation(info), nil
}

// RevokedAt reports whether cert is revoked, and since when: the time Revoke
// recorded, whichever instance in the cluster recorded it. It lets a
// verifier of signatures, such as pkg/image's, tell a signature made before
// the revocation from a later one.
//
// It knows the revocations of the certificates this CA issued, by serial. A
// certificate of another CA is not in its store and reads as not revoked, so
// a caller asks it only about certificates that chain to this CA.
//
// It fails closed: the bool is false with a nil error only when the store
// definitively has no record for the certificate. Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidCertificate if cert is nil or has no serial number
//   - ErrStorageError if the revocation store cannot be read
//   - ErrRevocationRecordCorrupt if the certificate's record cannot be decoded
//
// Thread-safe: Yes
func (ca *CA) RevokedAt(ctx context.Context, cert *x509.Certificate) (time.Time, bool, error) {
	if err := ca.resumeAwaiting(ctx, false); err != nil {
		return time.Time{}, false, err
	}
	if cert == nil || cert.SerialNumber == nil {
		return time.Time{}, false, ErrInvalidCertificate
	}
	info, err := ca.lookupRevocation(ctx, cert.SerialNumber)
	if err != nil {
		return time.Time{}, false, err
	}
	if info == nil {
		return time.Time{}, false, nil
	}
	return info.RevocationTime, true, nil
}

// loadPersistedRevocations reads every revocation record from the
// replicated revocationStore and merges it into the in-memory revocations
// map. Load() calls it before marking the CA initialised, and
// generateAndPersistCRL calls it before building a CRL so the CRL includes
// revocations recorded by every instance in the cluster, not only this one.
//
// It fails closed: a listing error is returned wrapped in ErrStorageError,
// and a record that cannot be decoded aborts with
// ErrRevocationRecordCorrupt naming its key. Skipping a corrupt record
// would silently un-revoke the certificate it describes.
func (ca *CA) loadPersistedRevocations(ctx context.Context) error {
	blobs, err := ca.listRevocationBlobs(ctx)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "list revocations", Cause: err}
	}
	for k, data := range blobs {
		info, err := decodeRevocationRecord(k, data)
		if err != nil {
			return err
		}
		ca.cacheRevocation(info)
	}
	return nil
}

// =============================================================================
// Issued-Key Persistence Helpers
// =============================================================================

// issuedKeyPrefix is the object-store key prefix for persisted issuance-time
// key attributes, a sibling of revocationKeyPrefix and crlKeyPrefix in the
// same store (ca.revocationStore): key state lives under
// "issued-keys/<serial-decimal>.json" instead of
// "revocations/<serial-decimal>.json" or "crl/<issuer-ski-hex>".
const issuedKeyPrefix = "issued-keys/"

// persistedIssuedKey is the on-disk form of the KeyAttributes IssueCertificate
// / IssueCertificateWithProfile captured when the CA itself generated or
// resolved a certificate's private key through ca.keyStore. It carries only
// the fields types.KeyAttributes.Validate and KeyAttributes.ID actually need
// to name and delete the same key later, not the full KeyAttributes type --
// kept separate so serialisation stays stable regardless of future additions
// to that type (mirrors persistedRevocation above).
type persistedIssuedKey struct {
	Serial       string                  `json:"serial"`
	CN           string                  `json:"cn"`
	TenantID     string                  `json:"tenant_id,omitempty"`
	Partition    string                  `json:"partition,omitempty"`
	Backend      string                  `json:"backend,omitempty"`
	StoreType    string                  `json:"store_type"`
	KeyType      types.KeyType           `json:"key_type"`
	KeyAlgorithm x509.PublicKeyAlgorithm `json:"key_algorithm"`
	ECCCurve     string                  `json:"ecc_curve,omitempty"`
	RSAKeySize   int                     `json:"rsa_key_size,omitempty"`
	// CallerManaged marks the key of a certificate signed for a bound CSR
	// (SignOptions.BoundKey): the certificate is a user of the key, which
	// keeps the key from another certificate's cleanup, but the key is the
	// caller's, so revoking the certificate never deletes it.
	CallerManaged bool `json:"caller_managed,omitempty"`
	// PublicKey is the hex SHA-256 of the SubjectPublicKeyInfo the
	// certificate certifies, telling apart the generations of a key rotated
	// under the same attributes. A record written without it is taken to
	// certify every generation.
	PublicKey string `json:"public_key,omitempty"`
	// Pending marks a record written before its certificate is stored
	// under its name; the publication clears it once the certificate is
	// stored. A pending record counts as a user of the key only while its
	// certificate is in the certificate store, so a publication that was
	// interrupted or failed leaves no user of the key behind.
	Pending bool `json:"pending,omitempty"`
}

// issuedKeyStorageKey returns the object-store key for a given serial
// number's issued-key record.
func issuedKeyStorageKey(serial *big.Int) string {
	return issuedKeyPrefix + serial.Text(10) + ".json"
}

// recordIssuedKey persists the exact KeyAttributes a server-side key
// generation or resolution used for the certificate identified by serial, so
// RevokeCert's DeleteKeys option can resolve and delete precisely that key
// later instead of reconstructing incomplete attributes from the certificate
// alone (go-xkms#751). Callers must invoke this only when the CA itself holds
// the key (request.Signer == nil on the originating CertificateRequest); a
// CSR-signed certificate must never call this, because the CA never held the
// requester's key.
//
// attrs must be non-nil; a nil attrs is a caller error and returns
// ErrInvalidKeyAttributes rather than silently doing nothing.
func (ca *CA) recordIssuedKey(ctx context.Context, serial *big.Int, attrs *types.KeyAttributes) error {
	return ca.writeIssuedKeyRecord(ctx, serial, attrs, false, false, nil)
}

// writeIssuedKeyRecord persists the issued-key record of serial for attrs,
// marked caller-managed when callerManaged is set (the caller-managed
// keystore key a bound CSR certifies, which revocation never deletes), with
// the fingerprint of spki, the SubjectPublicKeyInfo the certificate
// certifies, when spki is set.
func (ca *CA) writeIssuedKeyRecord(ctx context.Context, serial *big.Int, attrs *types.KeyAttributes, callerManaged, pending bool, spki []byte) error {
	if attrs == nil {
		return ErrInvalidKeyAttributes
	}

	rec := persistedIssuedKey{
		Serial:        serial.Text(10),
		CN:            attrs.CN,
		TenantID:      attrs.TenantID,
		Partition:     string(attrs.Partition),
		Backend:       attrs.Backend,
		StoreType:     string(attrs.StoreType),
		KeyType:       attrs.KeyType,
		KeyAlgorithm:  attrs.KeyAlgorithm,
		CallerManaged: callerManaged,
		Pending:       pending,
	}
	if spki != nil {
		rec.PublicKey = spkiFingerprint(spki)
	}
	if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
		rec.ECCCurve = types.CurveName(attrs.ECCAttributes.Curve)
	}
	if attrs.RSAAttributes != nil {
		rec.RSAKeySize = attrs.RSAAttributes.KeySize
	}

	buf, err := json.Marshal(rec)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: marshal issued key", Err: err}
	}
	if err := ca.revocationStore.Put(ctx, issuedKeyStorageKey(serial), buf); err != nil {
		return &errs.Wrapped{Msg: "ca: persist issued key", Err: err}
	}
	return nil
}

// resolveIssuedKeyAttributes reconstructs the KeyAttributes a server-side key
// generation or resolution used for the certificate with the given serial,
// from the record recordIssuedKey wrote at issuance.
//
// Returns (nil, nil) -- not an error -- when no record exists: that is the
// CSR-signed case (or a certificate issued before this recording existed),
// where the CA never held the requester's key, and RevokeCert's DeleteKeys
// must treat it as a no-op rather than a failure.
func (ca *CA) resolveIssuedKeyAttributes(ctx context.Context, serial *big.Int) (*types.KeyAttributes, error) {
	rec, err := ca.readIssuedKeyRecord(ctx, serial)
	if err != nil || rec == nil {
		return nil, err
	}
	return rec.keyAttributes()
}

// readIssuedKeyRecord reads serial's issued-key record, nil when there is
// none.
func (ca *CA) readIssuedKeyRecord(ctx context.Context, serial *big.Int) (*persistedIssuedKey, error) {
	data, err := ca.revocationStore.Get(ctx, issuedKeyStorageKey(serial))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil
		}
		return nil, &errs.Wrapped{Msg: "ca: get issued key", Err: err}
	}

	var rec persistedIssuedKey
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, &errs.Wrapped{Msg: "ca: unmarshal issued key", Err: err}
	}
	return &rec, nil
}

// keyAttributes rebuilds the KeyAttributes the record was written from.
func (rec *persistedIssuedKey) keyAttributes() (*types.KeyAttributes, error) {
	attrs := &types.KeyAttributes{
		CN:           rec.CN,
		TenantID:     rec.TenantID,
		Partition:    types.Partition(rec.Partition),
		Backend:      rec.Backend,
		StoreType:    types.StoreType(rec.StoreType),
		KeyType:      rec.KeyType,
		KeyAlgorithm: rec.KeyAlgorithm,
	}
	switch rec.KeyAlgorithm {
	case x509.RSA:
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: rec.RSAKeySize}
	case x509.ECDSA:
		curve, err := types.ParseCurve(rec.ECCCurve)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "ca: issued key curve", Err: err}
		}
		attrs.ECCAttributes = &types.ECCAttributes{Curve: curve}
	}
	return attrs, nil
}

// deleteIssuedKeyRecord removes the issued-key bookkeeping record for serial
// once RevokeCert has successfully deleted the key itself. A record that is
// already absent is not an error: it means either the key was already
// cleaned up by a previous revocation attempt, or none was ever written.
func (ca *CA) deleteIssuedKeyRecord(ctx context.Context, serial *big.Int) error {
	if err := ca.revocationStore.Delete(ctx, issuedKeyStorageKey(serial)); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil
		}
		return &errs.Wrapped{Msg: "ca: delete issued key record", Err: err}
	}
	return nil
}

// spkiFingerprint is the hex SHA-256 of spki, a DER SubjectPublicKeyInfo.
func spkiFingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// =============================================================================
// Certificate Tenant Persistence Helpers
// =============================================================================

// certTenantPrefix is the object-store key prefix for the tenant recorded
// against a certificate at issuance, a sibling of revocationKeyPrefix and
// issuedKeyPrefix in the same store (ca.revocationStore): key state lives
// under "cert-tenant/<serial-decimal>.json".
const certTenantPrefix = "cert-tenant/"

// persistedCertTenant is the on-disk form of a certificate's issuing-tenant
// record. Kept separate from any in-memory type for the same reason as
// persistedRevocation and persistedIssuedKey: stable JSON regardless of
// future additions elsewhere.
type persistedCertTenant struct {
	Serial   string `json:"serial"`
	TenantID string `json:"tenant_id,omitempty"`
}

// certTenantStorageKey returns the object-store key for a given serial
// number's issuing-tenant record.
func certTenantStorageKey(serial *big.Int) string {
	return certTenantPrefix + serial.Text(10) + ".json"
}

// recordCertTenant persists tenantID (empty for the system/platform scope)
// as the issuing tenant of the certificate identified by serial. signCSR
// calls this for every certificate it issues -- both direct CSR signing
// (SignCSR/SignCSRWithSPIFFE) and keypair issuance
// (IssueCertificate/IssueCertificateWithProfile, which routes through
// signCSR) -- so every certificate this CA issues through its end-entity
// path has an owning tenant on record before it is handed to the caller.
// RevokeCertificate (pkg/xkms/servicer_ca.go) reads the record back via
// CertificateTenant to refuse a revoke request from a caller bound to a
// different tenant (go-xkms#1229).
//
// TCG device-identity certificates (EK, AK, IAK, IDevID, LAK) this CA signs
// record the request's tenant through issueTCGCertificate. The CA's own
// root/intermediate certificates, and TCG certificates signed with a
// caller-supplied Signer, carry no record; CertificateTenant reports the
// system/platform scope for them, which only a system-tenant caller may
// address.
func (ca *CA) recordCertTenant(ctx context.Context, serial *big.Int, tenantID string) error {
	if serial == nil {
		return ErrInvalidCertificate
	}
	rec := persistedCertTenant{
		Serial:   serial.Text(10),
		TenantID: tenantID,
	}
	buf, err := json.Marshal(rec)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: marshal cert tenant", Err: err}
	}
	if err := ca.revocationStore.Put(ctx, certTenantStorageKey(serial), buf); err != nil {
		return &errs.Wrapped{Msg: "ca: persist cert tenant", Err: err}
	}
	return nil
}

// deleteCertTenant removes the issuing-tenant record of serial, written by
// an issuance whose publication then failed. A record already absent is not
// an error.
func (ca *CA) deleteCertTenant(ctx context.Context, serial *big.Int) error {
	if err := ca.revocationStore.Delete(ctx, certTenantStorageKey(serial)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return &errs.Wrapped{Msg: "ca: delete cert tenant", Err: err}
	}
	return nil
}

// CertificateTenant returns the tenant recorded at issuance for the
// certificate identified by serial, or the system/platform scope ("") when
// no record exists -- either because the certificate was issued through a
// path that does not record one (CA hierarchy, caller-signed TCG
// certificates) or
// because it predates this recording. Either way, only a cross-tenant caller
// may then act on it; see recordCertTenant.
//
// Thread-safe: Yes
func (ca *CA) CertificateTenant(ctx context.Context, serial *big.Int) (string, error) {
	rec, err := ca.certTenantRecord(ctx, serial)
	if err != nil || rec == nil {
		return "", err
	}
	return rec.TenantID, nil
}

// certTenantRecord returns the issuing-tenant record of serial, or nil when
// there is none. Unlike CertificateTenant it tells a missing record from one
// of the system/platform scope.
func (ca *CA) certTenantRecord(ctx context.Context, serial *big.Int) (*persistedCertTenant, error) {
	if serial == nil {
		return nil, ErrInvalidCertificate
	}
	data, err := ca.revocationStore.Get(ctx, certTenantStorageKey(serial))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil
		}
		return nil, &errs.Wrapped{Msg: "ca: get cert tenant", Err: err}
	}
	rec := new(persistedCertTenant)
	if err := json.Unmarshal(data, rec); err != nil {
		return nil, &errs.Wrapped{Msg: "ca: unmarshal cert tenant", Err: err}
	}
	return rec, nil
}
