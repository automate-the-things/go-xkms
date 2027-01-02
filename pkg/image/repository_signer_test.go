package image

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// fakeRepositorySigners hands out one signer per repository, like a
// tenant's signing-key service over its release key and bindings.
type fakeRepositorySigners struct {
	signers map[string]crypto.Signer
	err     error
	asked   []string
}

func (f *fakeRepositorySigners) RepositorySigner(_ context.Context, repository string) (crypto.Signer, error) {
	f.asked = append(f.asked, repository)
	if f.err != nil {
		return nil, f.err
	}
	return f.signers[repository], nil
}

func TestNewRepositorySigner_DefaultsToTheRepositoryKey(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	release := kms(newECDSAKey(t))
	source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"acme/app": release}}

	signer, err := NewRepositorySigner(t.Context(), source, "acme/app", &SignerConfig{
		Certificate: f.pki.codeSigning(t, release.Public()),
		Registry:    f.client,
		Log:         &tlogRecorder{},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"acme/app"}, source.asked)
	assert.Equal(t, release, signer.signer, "the repository's resolved key signs")
}

// A repository signer signs and pushes only images of its own repository.
func TestNewRepositorySigner_RefusesAnotherRepository(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	other, _ := f.registry.seedImage(t, "acme/other", "v1")
	release := kms(newECDSAKey(t))
	source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"acme/app": release}}

	signer, err := NewRepositorySigner(t.Context(), source, "acme/app", &SignerConfig{
		Certificate: f.pki.codeSigning(t, release.Public()),
		Chain:       []*x509.Certificate{f.pki.certificate},
		Registry:    f.client,
		Log:         &tlogRecorder{},
	})
	require.NoError(t, err)
	_, err = signer.SignImage(t.Context(), other, nil)
	require.ErrorIs(t, err, ErrRepositoryMismatch)
}

func TestNewRepositorySigner_CallerSignerWins(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	own := kms(newECDSAKey(t))
	source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"acme/app": kms(newECDSAKey(t))}}
	cfg := &SignerConfig{Signer: own, Certificate: f.pki.codeSigning(t, own.Public()), Registry: f.client, Log: &tlogRecorder{}}

	signer, err := NewRepositorySigner(t.Context(), source, "acme/app", cfg)
	require.NoError(t, err)
	assert.Empty(t, source.asked, "a signer the caller set is never replaced")
	assert.Equal(t, own, signer.signer)
}

func TestNewRepositorySigner_Refusals(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	key := newECDSAKey(t)
	cfg := &SignerConfig{Certificate: f.pki.codeSigning(t, key.Public()), Registry: f.client, Log: &tlogRecorder{}}

	_, err := NewRepositorySigner(t.Context(), nil, "acme/app", cfg)
	require.ErrorIs(t, err, ErrSignerRequired, "no source and no signer")

	_, err = NewRepositorySigner(t.Context(), &fakeRepositorySigners{}, "acme/app", nil)
	require.ErrorIs(t, err, ErrSignerRequired, "nil config")

	_, err = NewRepositorySigner(t.Context(), &fakeRepositorySigners{}, "", cfg)
	require.ErrorIs(t, err, ErrRepositoryRequired)

	denied := errors.New("denied")
	_, err = NewRepositorySigner(t.Context(), &fakeRepositorySigners{err: denied}, "acme/app", cfg)
	require.ErrorIs(t, err, denied, "the source's error is returned")

	_, err = NewRepositorySigner(t.Context(), &fakeRepositorySigners{}, "acme/app", cfg)
	require.ErrorIs(t, err, ErrSignerRequired, "a source that names no signer")

	other := &fakeRepositorySigners{signers: map[string]crypto.Signer{"acme/app": kms(newECDSAKey(t))}}
	_, err = NewRepositorySigner(t.Context(), other, "acme/app", cfg)
	require.ErrorIs(t, err, ErrKeyMismatch, "the certificate must certify the resolved key")
	assert.Nil(t, cfg.Signer, "the caller's config is not modified")

	software := &fakeRepositorySigners{signers: map[string]crypto.Signer{"acme/app": key}}
	_, err = NewRepositorySigner(t.Context(), software, "acme/app", cfg)
	require.ErrorIs(t, err, ErrSoftwareKey, "a repository key resolved to a software key is refused")

	own := &SignerConfig{Signer: key, Certificate: cfg.Certificate, Registry: f.client, Log: &tlogRecorder{}}
	_, err = NewRepositorySigner(t.Context(), &fakeRepositorySigners{}, "acme/app", own)
	require.ErrorIs(t, err, ErrSoftwareKey, "a caller's software key is refused")
}

// TestNewRepositorySigner_RefusesASoftwareBackedServiceKey checks the row's
// KMS-only clause through the real boundary: XKMSService.RepositorySigner
// resolves the tenant's release key held by the software backend, and its
// opaque signer, which no concrete-type check can see through, names the
// software store, so NewRepositorySigner refuses it. pkg/signing's wrapper
// of that signer names no store and is refused too.
func TestNewRepositorySigner_RefusesASoftwareBackedServiceKey(t *testing.T) {
	fx := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission)
	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	f := newSignerFixture(t, registryConfig{})

	resolved, err := fx.Service.RepositorySigner(ctx, releasesigningtest.Repository)
	require.NoError(t, err)
	held, ok := resolved.(KMSSigner)
	require.True(t, ok, "the service's repository signer names the store of the backend holding its key")
	assert.Equal(t, types.StoreSoftware, held.KMSKey().Store())
	certificate := f.pki.codeSigning(t, resolved.Public())

	signer, err := NewRepositorySigner(ctx, fx.Service, releasesigningtest.Repository, &SignerConfig{Certificate: certificate, Registry: f.client, Log: &tlogRecorder{}})
	require.ErrorIs(t, err, ErrSoftwareKey, "a repository key the software backend holds is refused")
	assert.Nil(t, signer)

	wrapped, err := signing.NewSigner(resolved)
	require.NoError(t, err)
	signer, err = NewSigner(&SignerConfig{Signer: wrapped, Certificate: certificate, Registry: f.client, Log: &tlogRecorder{}})
	require.ErrorIs(t, err, ErrSoftwareKey, "a wrapper that names no store is refused")
	assert.Nil(t, signer)
}

// strictCurveSigner mirrors Azure Key Vault, which signs a P-384 key only
// as ES384 over a SHA-384 digest (and likewise per curve for P-256/P-521).
type strictCurveSigner struct {
	key  *ecdsa.PrivateKey
	seen crypto.Hash
}

func (s *strictCurveSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s *strictCurveSigner) KeyStore() types.StoreType { return types.StoreAzureKV }

func (s *strictCurveSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.seen = opts.HashFunc()
	want := map[elliptic.Curve]crypto.Hash{
		elliptic.P256(): crypto.SHA256,
		elliptic.P384(): crypto.SHA384,
		elliptic.P521(): crypto.SHA512,
	}[s.key.Curve]
	if opts.HashFunc() != want || len(digest) != want.Size() {
		return nil, fmt.Errorf("strict %s signer: refuses %v over a %d-byte digest", s.key.Curve.Params().Name, opts.HashFunc(), len(digest))
	}
	return s.key.Sign(random, digest, opts)
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *strictCurveSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

func TestNewRepositorySigner_SignsImagesWithAStrictP384Key(t *testing.T) {
	tests := map[string]struct {
		curve elliptic.Curve
		hash  crypto.Hash
	}{
		"P-256": {curve: elliptic.P256(), hash: crypto.SHA256},
		"P-384": {curve: elliptic.P384(), hash: crypto.SHA384},
		"P-521": {curve: elliptic.P521(), hash: crypto.SHA512},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{referrers: true})
			key, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			require.NoError(t, err)
			strict := &strictCurveSigner{key: key}
			source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"team/app": strict}}

			signer, err := NewRepositorySigner(t.Context(), source, "team/app", &SignerConfig{
				Certificate: f.pki.codeSigning(t, strict.Public()),
				Chain:       []*x509.Certificate{f.pki.certificate},
				Registry:    f.client,
				Log:         &tlogRecorder{},
			})
			require.NoError(t, err)
			_, err = signer.SignImage(t.Context(), f.ref, nil)
			require.NoError(t, err)
			assert.Equal(t, tt.hash, strict.seen, "the DSSE digest follows the curve")

			verified, err := f.verifier(t, VerifierConfig[purpose]{}).VerifyImage(t.Context(), f.ref)
			require.NoError(t, err)
			assert.Equal(t, f.digest, verified.Digest)
		})
	}
}

// A P-224 key keeps signing: its envelopes are signed over SHA-256, the
// digest verification has always checked for that curve.
func TestNewSigner_SignsImagesWithAP224Key(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)

	signer, err := NewSigner(&SignerConfig{
		Signer:      kms(key),
		Certificate: f.pki.codeSigning(t, key.Public()),
		Chain:       []*x509.Certificate{f.pki.certificate},
		Registry:    f.client,
		Log:         &tlogRecorder{},
	})
	require.NoError(t, err)
	_, err = signer.SignImage(t.Context(), f.ref, nil)
	require.NoError(t, err)

	verified, err := f.verifier(t, VerifierConfig[purpose]{}).VerifyImage(t.Context(), f.ref)
	require.NoError(t, err)
	assert.Equal(t, f.digest, verified.Digest)
}

// fixedPSSSigner is an RSA key whose backend signs RSASSA-PSS whatever
// options it is given, like a GCP KMS RSA_SIGN_PSS_* key.
type fixedPSSSigner struct{ key *rsa.PrivateKey }

func (s *fixedPSSSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (s *fixedPSSSigner) Sign(r io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return rsa.SignPSS(r, s.key, crypto.SHA256, digest, nil)
}

func (s *fixedPSSSigner) SignsPKCS1v15() bool { return false }

// fixedHashSigner is an RSA key that signs PKCS#1 v1.5 only over one hash,
// as a Cloud KMS RSA_SIGN_PKCS1_4096_SHA512 key does.
type fixedHashSigner struct {
	key  *rsa.PrivateKey
	hash crypto.Hash
}

func (s *fixedHashSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (s *fixedHashSigner) KeyStore() types.StoreType { return types.StoreGCPKMS }

func (s *fixedHashSigner) Sign(r io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return rsa.SignPKCS1v15(r, s.key, s.hash, digest)
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *fixedHashSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

func (s *fixedHashSigner) SignsPKCS1v15() bool { return true }

func (s *fixedHashSigner) SignsPKCS1v15With(h crypto.Hash) bool { return h == s.hash }

// TestNewRepositorySigner_SignsWithAFixedSchemeKey signs an image with a key
// whose backend fixes a padding or a hash, and verifies it: the repository
// signer picks the algorithm the key signs, within the crypto policies.
func TestNewRepositorySigner_SignsWithAFixedSchemeKey(t *testing.T) {
	key := newRSAKey(t)
	tests := map[string]struct {
		key    crypto.Signer
		policy *cryptoagility.Policy
		want   cryptoagility.Name
	}{
		"PKCS#1 v1.5 with SHA-256":  {key: &fixedHashSigner{key: key, hash: crypto.SHA256}, want: nameRSA256},
		"PKCS#1 v1.5 with SHA-512":  {key: &fixedHashSigner{key: key, hash: crypto.SHA512}, want: nameRSA512},
		"RSA-PSS with SHA-256":      {key: &fixedPSSKMSSigner{fixedPSSSigner{key: key}}, want: namePSS256},
		"policy permits SHA384-RSA": {key: kms(key), policy: allows(nameRSA384), want: nameRSA384},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{referrers: true})
			source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"team/app": tt.key}}
			signer, err := NewRepositorySigner(t.Context(), source, "team/app", &SignerConfig{
				Certificate:  f.pki.codeSigning(t, tt.key.Public()),
				Chain:        []*x509.Certificate{f.pki.certificate},
				Registry:     f.client,
				Log:          &tlogRecorder{},
				TenantPolicy: tt.policy,
			})
			require.NoError(t, err)
			result, err := signer.SignImage(t.Context(), f.ref, nil)
			require.NoError(t, err)
			env, err := dsse.Parse(result.Envelope, dsse.PayloadTypeInToto)
			require.NoError(t, err)
			statement, err := dsse.ParseStatement(env.Payload)
			require.NoError(t, err)
			assert.Equal(t, tt.want, statement.SignatureAlgorithm)

			verified, err := f.verifier(t, VerifierConfig[purpose]{TenantPolicy: tt.policy}).VerifyImage(t.Context(), f.ref)
			require.NoError(t, err)
			assert.Equal(t, f.digest, verified.Digest)
		})
	}
}

// TestNewRepositorySigner_RefusesAKeyNothingFits checks a key that makes
// none of the signatures an envelope may have, and one whose only signature
// a crypto policy does not permit.
func TestNewRepositorySigner_RefusesAKeyNothingFits(t *testing.T) {
	key := newRSAKey(t)
	tests := map[string]struct {
		key    crypto.Signer
		policy *cryptoagility.Policy
		want   []error
	}{
		"fixed to SHA-224": {key: &fixedHashSigner{key: key, hash: crypto.SHA224}, want: []error{ErrUnsupportedKey, dsse.ErrAlgorithm}},
		"fixed outside the policy": {
			key: &fixedHashSigner{key: key, hash: crypto.SHA512}, policy: allows(nameRSA256),
			want: []error{ErrUnsupportedKey, cryptoagility.ErrNoAllowedAlgorithm},
		},
		"policy permits no RSA": {key: kms(key), policy: allows(nameEd25519), want: []error{cryptoagility.ErrNoAllowedAlgorithm}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{referrers: true})
			source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"team/app": tt.key}}
			_, err := NewRepositorySigner(t.Context(), source, "team/app", &SignerConfig{
				Certificate:    f.pki.codeSigning(t, tt.key.Public()),
				Chain:          []*x509.Certificate{f.pki.certificate},
				Registry:       f.client,
				Log:            &tlogRecorder{},
				OperatorPolicy: tt.policy,
			})
			for _, want := range tt.want {
				require.ErrorIs(t, err, want)
			}
		})
	}
}
