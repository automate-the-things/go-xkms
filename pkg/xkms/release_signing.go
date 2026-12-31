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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/veraison/go-cose"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// SignReleaseCoRIMRequest and SignReleaseCoRIMResponse are the appraisal
// types, which carry the JSON tags every transport shares.
type (
	SignReleaseCoRIMRequest  = appraisal.SignReleaseCoRIMRequest
	SignReleaseCoRIMResponse = appraisal.SignReleaseCoRIMResponse
)

// SignReleaseCoRIM signs an unsigned CoRIM with the signing key of one of
// the caller's tenant's repositories: the release key
// (appraisal.ReleaseSigningKeyID) unless a binding names another. The key is
// looked up in the caller's tenant only and signs through its backend's
// crypto.Signer, so the private key never leaves the backend. The caller
// needs attestation_signing_keys:sign.
func (s *XKMSService) SignReleaseCoRIM(ctx context.Context, req *SignReleaseCoRIMRequest) (*SignReleaseCoRIMResponse, error) {
	if req == nil {
		return nil, appraisal.ErrNilRequest
	}
	signer, resolution, err := s.resolveRepositorySigner(ctx, req.Repository)
	if err != nil {
		return nil, err
	}
	alg, err := releaseAlgorithm(signer)
	if err != nil {
		return nil, err
	}
	// The signer is named by the repository whose key signs, never by
	// the caller.
	signed, err := refvalue.Sign(ctx, req.CoRIM, signer, alg, req.Repository)
	if err != nil {
		return nil, err
	}
	// The response names the backend that signed, also when the resolution
	// left it to the default backend.
	backendName := resolution.Backend
	if o, ok := signer.(opaqueSigner); ok && o.backend != "" {
		backendName = o.backend
	}
	return &SignReleaseCoRIMResponse{SignedCoRIM: signed, KeyID: resolution.KeyID, Backend: backendName}, nil
}

// RepositorySigner returns the signer of the caller tenant's key for a
// repository: the tenant's release key unless the tenant named another key
// for the repository (owner ruling 134). It is the default signer of the
// tenant's images (image.NewRepositorySigner) and CoRIMs
// (SignReleaseCoRIM). The caller needs the signing-key sign permission; the
// private key stays in its backend, the signer only signs through it.
func (s *XKMSService) RepositorySigner(ctx context.Context, repository string) (crypto.Signer, error) {
	signer, _, err := s.resolveRepositorySigner(ctx, repository)
	return signer, err
}

// resolveRepositorySigner authorizes a sign, resolves the caller tenant's
// key for repository and returns its signer with the resolution.
func (s *XKMSService) resolveRepositorySigner(ctx context.Context, repository string) (crypto.Signer, *appraisal.SigningKeyResolution, error) {
	appraiser, tenant, err := s.attestationAppraiser(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := s.authorizeSigningKeys(ctx, auth.ActionSign); err != nil {
		return nil, nil, err
	}
	req := &appraisal.ResolveSigningKeyRequest{Repository: repository}
	resolution, err := appraiser.ResolveSigningKey(ctx, tenant, req)
	if err != nil {
		return nil, nil, err
	}
	signer, err := s.resolutionSigner(ctx, tenant, resolution)
	if err != nil {
		return nil, nil, err
	}
	// Each Sign reauthorizes the caller and refuses a rebinding or unbinding.
	o, ok := signer.(opaqueSigner)
	if !ok {
		return signer, resolution, nil
	}
	signCtx := context.WithoutCancel(ctx)
	inner := o.Sign
	o.sign = func(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
		if err := s.authorizeSigningKeys(signCtx, auth.ActionSign); err != nil {
			return nil, err
		}
		// The binding store is the service's current one, not the one
		// captured above: a replaced or cleared store is followed.
		current, _, err := s.attestationAppraiser(signCtx)
		if err != nil {
			return nil, err
		}
		now, err := current.ResolveSigningKey(signCtx, tenant, req)
		if err != nil {
			return nil, err
		}
		if now.KeyID != resolution.KeyID || now.Backend != resolution.Backend {
			return nil, &RepositorySigningKeyChangedError{Repository: repository, KeyID: resolution.KeyID, Now: now.KeyID}
		}
		return inner(rand, digest, opts)
	}
	return o, resolution, nil
}

// RepositorySigningKeyChangedError reports a retained repository signer used
// after the repository was bound to another key or unbound.
type RepositorySigningKeyChangedError struct {
	Repository string
	KeyID      string
	Now        string
}

// Error implements the error interface.
func (e *RepositorySigningKeyChangedError) Error() string {
	return fmt.Sprintf("keystore: repository %q now signs with key %q, not %q", e.Repository, e.Now, e.KeyID)
}

// resolutionSigner returns the backend signer of a resolved repository key,
// restricted to the tenant's own keys like SigningPublicKey.
func (s *XKMSService) resolutionSigner(ctx context.Context, tenant string, key *appraisal.SigningKeyResolution) (crypto.Signer, error) {
	b, backendName, err := s.resolveTenantBackendWithName(key.Backend, tenant)
	if err != nil {
		return nil, err
	}
	owner := recordTenant(tenant)
	k, err := s.resolveKeyOf(ctx, b, backendName, key.KeyID, owner)
	if err != nil {
		return nil, err
	}
	// A disabled, revoked or policy-denied key yields no signer. The
	// refusal is decided here, so it is recorded here, once, as a denied
	// use; an admitted signer is charged and audited per Sign.
	if err := s.checkKeyPolicy(ctx, k, keypolicy.OpSign); err != nil {
		if outcome, reason, decided := keyUseDecision(err); decided {
			if aerr := s.auditKeyUse(ctx, k, keypolicy.OpSign, keyUseVersions(k, []keyUse{{}}), outcome, reason); aerr != nil {
				return nil, aerr
			}
		}
		return nil, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, err
	}
	signer, err := k.backend.Signer(ctx, cur.attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "sign with repository signing key", KeyID: key.KeyID, Err: err}
	}
	// Only a copy of the public key is kept: the backend signer may be the
	// private key itself, and a new one is obtained for every Sign.
	pinned, err := copyPublicKey(signer.Public())
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "pin repository signing key", KeyID: key.KeyID, Err: err}
	}
	// Each Sign is admitted like XKMSService.Sign, under the tenant, key and
	// caller captured here: a retained signer stops when the key is disabled,
	// revoked or its policy expires, and every use is charged to the key.
	// The signer stays paired with the version resolved here, the one Public
	// returns: when admission follows the usage counters to a newer version,
	// the Sign is refused rather than made under a key the caller never saw.
	//
	// The key is resolved again on every Sign, so a version disabled or
	// retired, or a key deleted, since the signer was obtained is refused
	// even without a key policy store (admitKey alone reloads nothing then),
	// and the signature comes from the backend key the version holds now,
	// checked to be the key Public returns.
	signCtx := context.WithoutCancel(ctx)
	version := k.record.Current
	keyStore := b.Type()
	sign := func(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
		// The backend is looked up again too: a retained signer never keeps
		// using a backend that was removed or replaced since it was obtained.
		cb, cbName, err := s.resolveTenantBackendWithName(key.Backend, tenant)
		if err != nil {
			return nil, err
		}
		// A backend registered again under the name must be the same kind of
		// store: the signer's KeyStore never names a store it does not use.
		if cbName != backendName || cb.Type() != keyStore {
			return nil, &KeyVersionMissingError{KeyID: k.keyID, Version: version}
		}
		use, err := s.resolveKeyOf(signCtx, cb, cbName, k.keyID, owner)
		if err != nil {
			return nil, err
		}
		if use.record.Current != version {
			return nil, &KeyVersionMissingError{KeyID: k.keyID, Version: version}
		}
		v, err := use.use(version)
		if err != nil {
			return nil, err
		}
		// The key material is checked against the pinned public key before
		// the use is charged: a key deleted and recreated under the same ID
		// and version is another key, and a stale signer must not spend its
		// uses. The charged material is the material that signs.
		backendSigner, err := use.backend.Signer(signCtx, v.attrs)
		if err != nil {
			return nil, &ErrKeyOperation{Operation: "sign with repository signing key", KeyID: key.KeyID, Err: err}
		}
		pub, ok := backendSigner.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !pub.Equal(pinned) {
			return nil, &KeyVersionMissingError{KeyID: k.keyID, Version: version}
		}
		// The digest is held to XKMSService.Sign's rules before the use is
		// charged: a weak named digest is refused unless the policy admits
		// it, and a raw PKCS#1 v1.5 RSA signature is refused under FIPS
		// 140-only mode with the typed error.
		if err := checkRepositorySignDigest(backendSigner, digest, opts); err != nil {
			return nil, err
		}
		if err := s.admitKeyAt(signCtx, use, keypolicy.OpSign, version); err != nil {
			return nil, err
		}
		if use.record.Current != version {
			return nil, &KeyVersionMissingError{KeyID: k.keyID, Version: version}
		}
		// A backend may load its key material again at Sign (a TPM signer
		// reopens its key blobs): material replaced since the public-key
		// check above would sign under a key the caller never saw. Only a
		// signature that verifies under the pinned public key is returned.
		sig, err := backendSigner.Sign(rand, digest, opts)
		if err != nil {
			return nil, err
		}
		if !signatureFromKey(pinned, digest, sig, opts) {
			if signedUnderAnotherRSAScheme(pinned, digest, sig, opts) {
				return nil, &ErrValidation{Sentinel: ErrInvalidSignatureScheme, Detail: "the repository signing key signs with another RSA padding or PSS salt length than requested"}
			}
			return nil, &KeyVersionMissingError{KeyID: k.keyID, Version: version}
		}
		return sig, nil
	}
	return opaqueSigner{pub: pinned, sigAlg: cur.attrs.SignatureAlgorithm, store: cur.attrs.StoreType, backend: backendName, keyStore: keyStore, sign: sign}, nil
}

// checkRepositorySignDigest refuses the digests XKMSService.Sign refuses: a
// weak named digest while the weak-hash policy is off, a digest whose length
// its named hash does not produce, an unnamed ECDSA digest of no SHA-2
// length, and a PKCS#1 v1.5 RSA
// signature with no named digest under FIPS 140-only mode.
func checkRepositorySignDigest(signer crypto.Signer, digest []byte, opts crypto.SignerOpts) error {
	h := crypto.Hash(0)
	if opts != nil {
		h = opts.HashFunc()
	}
	if types.IsWeakHash(h) && !types.AllowWeakHashes() {
		return &ErrValidation{Sentinel: ErrInvalidHashFunction, Detail: "weak hash algorithm refused: " + h.String()}
	}
	// A Signer is always given a digest: one of a named hash must be that
	// hash's length, and an unnamed ECDSA digest a SHA-2 length.
	if err := checkSuppliedDigestLength(true, h, digest); err != nil {
		return err
	}
	if _, isECDSA := signer.Public().(*ecdsa.PublicKey); isECDSA && h == 0 {
		if _, ok := ecdsaDigestHashes[len(digest)]; !ok {
			return &ErrValidation{Sentinel: ErrInvalidHashFunction, Detail: "an ECDSA digest signed under no named hash must be 28, 32, 48 or 64 bytes (SHA-224/256/384/512)"}
		}
	}
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil
	}
	if err := types.CheckRawPKCS1v15(signer, h); err != nil {
		return wrapOperationError(ErrSigningFailed, "", err)
	}
	return nil
}

// opaqueSigner exposes only Public and Sign of a backend signer. A software
// backend's signer is the private key itself (*ecdsa.PrivateKey and the
// like), which a caller of RepositorySigner could otherwise type-assert to
// and read. When sign is set, every Sign goes through it: the repository
// signer admits the key under key policy on each use (resolutionSigner).
type opaqueSigner struct {
	// pub is a private copy of the key's public half. The signer holds no
	// backend signer: a PKCS#8 backend's signer is the private key itself,
	// and formatting this struct must print no key material.
	pub    crypto.PublicKey
	sigAlg x509.SignatureAlgorithm
	// store is the backend kind the key lives in; it decides whether an
	// RSA key with no recorded signature algorithm can sign PSS.
	store types.StoreType
	// backend is the registered name of the backend that holds the key,
	// resolved from the binding or the default backend.
	backend string
	// keyStore is the store type the backend that holds the key reports
	// (Backend.Type), not a label in the key's attributes: KeyStore hands
	// it to pkg/image, which signs only with a KMS store's key.
	keyStore types.StoreType
	sign     func(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}

// errOpaqueSignerUnbound is returned by an opaqueSigner with no signing
// callback.
var errOpaqueSignerUnbound = errors.New("xkms: repository signer has no signing callback")

// copyPublicKey returns a copy of pub that shares no memory with it, so a
// caller cannot change the key a signer reports. A key x509 cannot encode
// is an error: returning it as is would pin the backend's own value.
func copyPublicKey(pub crypto.PublicKey) (crypto.PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}

// Public returns the backend key's public half.
// The pinned key was itself made by copyPublicKey, so copying it again
// cannot fail; a signer with no pinned key reports none.
func (o opaqueSigner) Public() crypto.PublicKey {
	pub, err := copyPublicKey(o.pub)
	if err != nil {
		return nil
	}
	return pub
}

// Sign signs digest through the backend.
func (o opaqueSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if o.sign != nil {
		return o.sign(rand, digest, opts)
	}
	return nil, errOpaqueSignerUnbound
}

// KeyStore returns the store type the backend holding the key reports, so
// pkg/image (image.KMSSigner) refuses a repository key the software backend
// holds and signs only with a TPM, PKCS#11 or cloud KMS key.
func (o opaqueSigner) KeyStore() types.StoreType {
	return o.keyStore
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (o opaqueSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(o.KeyStore(), o)
}

// SignsPKCS1v15 reports whether an RSA key signs PKCS#1 v1.5 when given bare
// hash options: a backend that honours the options does, a fixed-padding one
// only when its key is recorded as PKCS#1 v1.5. Non-RSA keys report true.
func (o opaqueSigner) SignsPKCS1v15() bool {
	if _, isRSA := o.pub.(*rsa.PublicKey); !isRSA {
		return true
	}
	// A TPM key's listed scheme is fixed in its public area: a PSS key
	// cannot sign PKCS#1 v1.5 whatever its caller asks for.
	if o.store == types.StoreTPM2 {
		switch o.sigAlg {
		case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
			return false
		}
	}
	if honoursPSSOptions(o.store) {
		return true
	}
	switch o.sigAlg {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA:
		return true
	}
	return false
}

// checkKeyPolicy refuses a key its policy does not admit for op, without
// charging a use: a signer is obtained once and charged per Sign.
func (s *XKMSService) checkKeyPolicy(ctx context.Context, k *versionedKey, op keypolicy.Operation) error {
	store := s.keyPolicies.load()
	if store == nil {
		return nil
	}
	rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
	if err != nil {
		return err
	}
	now := time.Now()
	if found {
		// Judge the record as the meter will (meterKeyUseChecked): counters
		// a rotation moved to k's version, which keyRotated did not
		// reconcile, move its schedule on, so a key already rotated is not
		// refused as overdue. The copy is judged, never saved.
		rec = rec.Clone()
		counted := rec.Usage.Version
		if rec.Material(k.record.Current) && rec.Usage.Version != counted && (counted != 0 || rec.Usage.Version > 1) {
			rotationReconciled(rec, rec.Usage.Version, versionCreatedAt(k, now))
		}
	}
	return rec.Check(callerSubject(ctx), op, 0, now)
}

// coseAlgorithm picks the COSE algorithm a public key signs a CoRIM with.
func coseAlgorithm(pub crypto.PublicKey, sigAlg x509.SignatureAlgorithm) (cose.Algorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return cose.AlgorithmES256, nil
		case elliptic.P384():
			return cose.AlgorithmES384, nil
		case elliptic.P521():
			return cose.AlgorithmES512, nil
		}
	case ed25519.PublicKey:
		return cose.AlgorithmEdDSA, nil
	case *rsa.PublicKey:
		// The padding is the backend's, not ours: a PKCS#1 v1.5 key (GCP KMS
		// RSA_SIGN_PKCS1_*) signs v1.5 whatever options it is given, so only
		// a key recorded as RSASSA-PSS may carry a PS* label.
		switch sigAlg {
		case x509.SHA256WithRSAPSS:
			return cose.AlgorithmPS256, nil
		case x509.SHA384WithRSAPSS:
			return cose.AlgorithmPS384, nil
		case x509.SHA512WithRSAPSS:
			return cose.AlgorithmPS512, nil
		}
		return 0, &errs.Detail{Err: refvalue.ErrUnsupportedKey,
			Detail: "RSA release signing needs an RSASSA-PSS key, got signature algorithm " + sigAlg.String()}
	}
	return 0, refvalue.ErrUnsupportedKey
}

// signatureFromKey reports whether sig over digest verifies under pub with
// the scheme opts asks for: an RSA signature under RSASSA-PSS with the
// requested hash and salt length when opts is *rsa.PSSOptions, under PKCS#1
// v1.5 otherwise; a key type it cannot check is refused.
func signatureFromKey(pub crypto.PublicKey, digest, sig []byte, opts crypto.SignerOpts) bool {
	var hash crypto.Hash
	if opts != nil {
		hash = opts.HashFunc()
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, sig)
	case ed25519.PublicKey:
		if o, ok := opts.(*ed25519.Options); ok && o != nil {
			return ed25519.VerifyWithOptions(k, digest, sig, o) == nil
		}
		return ed25519.Verify(k, digest, sig)
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok && pss != nil {
			if hash == 0 {
				return false
			}
			return rsa.VerifyPSS(k, hash, digest, sig, &rsa.PSSOptions{SaltLength: pss.SaltLength, Hash: hash}) == nil
		}
		return rsa.VerifyPKCS1v15(k, hash, digest, sig) == nil
	}
	return false
}

// signedUnderAnotherRSAScheme reports whether sig over digest is an RSA
// signature of pub under a padding or PSS salt length other than the one
// opts asked for: the backend key fixes its own scheme and cannot give the
// requested one.
func signedUnderAnotherRSAScheme(pub crypto.PublicKey, digest, sig []byte, opts crypto.SignerOpts) bool {
	k, ok := pub.(*rsa.PublicKey)
	if !ok || opts == nil || opts.HashFunc() == 0 {
		return false
	}
	hash := opts.HashFunc()
	return rsa.VerifyPKCS1v15(k, hash, digest, sig) == nil ||
		rsa.VerifyPSS(k, hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hash}) == nil
}

// releaseAlgorithm picks the COSE algorithm for a repository signer from its
// public key and, for a wrapped signer, the key's recorded signature
// algorithm.
func releaseAlgorithm(signer crypto.Signer) (cose.Algorithm, error) {
	sigAlg := x509.UnknownSignatureAlgorithm
	if o, ok := signer.(opaqueSigner); ok {
		sigAlg = o.sigAlg
		// An RSA key listed without a signature algorithm signs with the
		// padding the options name on these backends, so PS256 is what it
		// produces when go-cose asks for it. GCP KMS fixes the padding in
		// the key, and an unknown backend is not trusted to honour PSS.
		if _, isRSA := signer.Public().(*rsa.PublicKey); isRSA &&
			sigAlg == x509.UnknownSignatureAlgorithm && honoursPSSOptions(o.store) {
			sigAlg = x509.SHA256WithRSAPSS
		}
	}
	return coseAlgorithm(signer.Public(), sigAlg)
}

// SignsPKCS1v15With reports whether an RSA key signs PKCS#1 v1.5 over a
// digest made with h. A backend that honours the signer options takes the
// hash per operation; one that fixes the key's algorithm fixes its hash too,
// so the recorded algorithm must name h. Non-RSA keys report true.
func (o opaqueSigner) SignsPKCS1v15With(h crypto.Hash) bool {
	if !o.SignsPKCS1v15() {
		return false
	}
	if _, isRSA := o.pub.(*rsa.PublicKey); !isRSA {
		return true
	}
	// A TPM key with a fixed scheme fixes its hash in the public area too;
	// one without a recorded scheme takes the hash per operation.
	fixedTPM := o.store == types.StoreTPM2 && o.sigAlg != x509.UnknownSignatureAlgorithm
	if honoursPSSOptions(o.store) && !fixedTPM {
		return true
	}
	switch o.sigAlg {
	case x509.SHA256WithRSA:
		return h == crypto.SHA256
	case x509.SHA384WithRSA:
		return h == crypto.SHA384
	case x509.SHA512WithRSA:
		return h == crypto.SHA512
	}
	return false
}

// SignsPSSWith reports whether an RSA key signs RSASSA-PSS over a digest made
// with h, by the same rules as SignsPKCS1v15With: a key whose backend fixes
// its algorithm must be recorded as RSASSA-PSS with h. Non-RSA keys report
// true.
func (o opaqueSigner) SignsPSSWith(h crypto.Hash) bool {
	if _, isRSA := o.pub.(*rsa.PublicKey); !isRSA {
		return true
	}
	fixedTPM := o.store == types.StoreTPM2 && o.sigAlg != x509.UnknownSignatureAlgorithm
	if honoursPSSOptions(o.store) && !fixedTPM {
		return true
	}
	switch o.sigAlg {
	case x509.SHA256WithRSAPSS:
		return h == crypto.SHA256
	case x509.SHA384WithRSAPSS:
		return h == crypto.SHA384
	case x509.SHA512WithRSAPSS:
		return h == crypto.SHA512
	}
	return false
}

// honoursPSSOptions reports whether an RSA key of the store signs RSASSA-PSS
// when its Sign is given *rsa.PSSOptions, whatever padding its listing
// records.
func honoursPSSOptions(store types.StoreType) bool {
	switch store {
	case types.StoreSoftware, types.StorePKCS11, types.StoreAWSKMS, types.StoreAzureKV, types.StoreTPM2:
		return true
	}
	return false
}
