package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func samePublicKey(t *testing.T, want crypto.PublicKey, signer crypto.Signer) bool {
	t.Helper()
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	require.True(t, ok, "the signer's public key has no Equal")
	return pub.Equal(want)
}

func TestRepositorySigner_ReleaseKeyUnlessTheTenantNamedAnother(t *testing.T) {
	svc, appraiser, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	release := generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	app := generateSigningKey(t, svc, "tenant-a", "app-release")

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	assert.True(t, samePublicKey(t, release, signer), "an unbound repository signs with the release key")

	_, err = appraiser.SetSigningKeyBinding(ctx, "tenant-a", &appraisal.SetSigningKeyBindingRequest{Repository: "acme/app", KeyID: "app-release", Backend: "software"})
	require.NoError(t, err)
	signer, err = svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	assert.True(t, samePublicKey(t, app, signer), "a bound repository signs with its named key")

	signer, err = svc.RepositorySigner(ctx, "acme/other")
	require.NoError(t, err)
	assert.True(t, samePublicKey(t, release, signer), "the binding is per repository")
}

// signsUnder reports whether a signature by signer verifies under pub.
func signsUnder(t *testing.T, signer crypto.Signer, pub crypto.PublicKey) bool {
	t.Helper()
	digest := sha256.Sum256([]byte("release artefact"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	key, ok := pub.(*ecdsa.PublicKey)
	require.True(t, ok, "the test keys are ECDSA")
	return ecdsa.VerifyASN1(key, digest[:], sig)
}

func TestRepositorySigner_DefaultsToReleaseKey(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	release := generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	app := generateSigningKey(t, svc, "tenant-a", "app-release")

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	assert.True(t, signsUnder(t, signer, release), "an unbound repository's image signature verifies under the release key")
	assert.False(t, signsUnder(t, signer, app), "and not under another key of the tenant")
}

func TestRepositorySigner_BindingOverridesReleaseKey(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign", "attestation_signing_keys:bind")
	release := generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	app := generateSigningKey(t, svc, "tenant-a", "app-release")
	payload := unsignedCoRIM(t)

	_, err := svc.SetSigningKeyBinding(ctx, &appraisal.SetSigningKeyBindingRequest{Repository: "acme/app", KeyID: "app-release"})
	require.NoError(t, err)
	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	assert.True(t, signsUnder(t, signer, app), "a bound repository's images are signed by the named key")
	assert.False(t, signsUnder(t, signer, release), "and no longer verify under the release key")
	resp, err := svc.SignReleaseCoRIM(ctx, &SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: payload})
	require.NoError(t, err)
	assert.Equal(t, "app-release", resp.KeyID)
	_, err = refvalue.VerifySigned(resp.SignedCoRIM, refvalue.VerifyOptions{PublicKey: app})
	require.NoError(t, err)
	_, err = refvalue.VerifySigned(resp.SignedCoRIM, refvalue.VerifyOptions{PublicKey: release})
	require.ErrorIs(t, err, refvalue.ErrSignature)

	require.NoError(t, svc.DeleteSigningKeyBinding(ctx, &appraisal.DeleteSigningKeyBindingRequest{Repository: "acme/app"}))
	signer, err = svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	assert.True(t, signsUnder(t, signer, release), "after the binding is deleted the release key signs images again")
	resp, err = svc.SignReleaseCoRIM(ctx, &SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: payload})
	require.NoError(t, err)
	assert.Equal(t, appraisal.ReleaseSigningKeyID, resp.KeyID)
	_, err = refvalue.VerifySigned(resp.SignedCoRIM, refvalue.VerifyOptions{PublicKey: release})
	require.NoError(t, err)
}

func TestRepositorySigner_RetainedSignerRefusesARebinding(t *testing.T) {
	svc, appraiser, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	generateSigningKey(t, svc, "tenant-a", "app-a")
	generateSigningKey(t, svc, "tenant-a", "app-b")
	bind := func(keyID string) {
		t.Helper()
		_, err := appraiser.SetSigningKeyBinding(ctx, "tenant-a", &appraisal.SetSigningKeyBindingRequest{Repository: "acme/app", KeyID: keyID, Backend: "software"})
		require.NoError(t, err)
	}
	digest := sha256.Sum256([]byte("image"))

	bind("app-a")
	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "sign while the binding holds")

	bind("app-b")
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	var changed *RepositorySigningKeyChangedError
	require.ErrorAs(t, err, &changed, "a retained signer refuses after the repository is bound to another key")

	bind("app-a")
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "binding the original key again restores the signer")

	require.NoError(t, appraiser.DeleteSigningKeyBinding(ctx, "tenant-a", &appraisal.DeleteSigningKeyBindingRequest{Repository: "acme/app"}))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.ErrorAs(t, err, &changed, "a retained signer refuses after the repository binding is deleted")
}

// A retained signer reaches its key through the backend registered under the
// binding's name at each Sign: once that backend is removed it signs nothing,
// and a backend registered in its place without the key does not sign either.
func TestRepositorySigner_RetainedSignerFollowsTheRegisteredBackend(t *testing.T) {
	svc, appraiser, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", "app-a")
	_, err := appraiser.SetSigningKeyBinding(ctx, "tenant-a", &appraisal.SetSigningKeyBindingRequest{Repository: "acme/app", KeyID: "app-a", Backend: "software"})
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("image"))

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	original, err := svc.lookupBackend("software")
	require.NoError(t, err)
	UnregisterBackend("software")
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.ErrorIs(t, err, ErrBackendNotFound, "a removed backend signs nothing")

	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	replacement, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, RegisterServiceBackend("software", replacement))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.Error(t, err, "a replacement backend without the key does not sign")

	require.NoError(t, RegisterServiceBackend("software", original))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "the original backend registered again signs")
}

// relabelledBackend is a registered backend whose Type names another store.
type relabelledBackend struct {
	Backend
	store types.StoreType
}

func (b relabelledBackend) Type() types.StoreType { return b.store }

// TestRepositorySigner_NamesTheStoreOfItsBackend checks the provenance
// pkg/image signs on (image.KMSSigner): the signer's KeyStore is the store
// type the backend holding the key reports, and a retained signer refuses
// to sign once a backend of another store is registered under the name, so
// KeyStore never names a store the signature did not come from.
func TestRepositorySigner_NamesTheStoreOfItsBackend(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	digest := sha256.Sum256([]byte("image"))

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	held, ok := signer.(interface{ KeyStore() types.StoreType })
	require.True(t, ok, "the repository signer names its key store")
	assert.Equal(t, types.StoreSoftware, held.KeyStore(), "the software backend holds the key")
	proven, ok := signer.(interface{ KMSKey() kmsprovenance.Key })
	require.True(t, ok, "the repository signer carries its backend's proof of the key store")
	assert.Equal(t, types.StoreSoftware, proven.KMSKey().Store(), "the proof names the software store")

	original, err := svc.lookupBackend("software")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, RegisterServiceBackend("software", original)) })
	require.NoError(t, RegisterServiceBackend("software", relabelledBackend{Backend: original, store: types.StoreTPM2}))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	var missing *KeyVersionMissingError
	require.ErrorAs(t, err, &missing, "a backend of another store under the name signs nothing")

	require.NoError(t, RegisterServiceBackend("software", original))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "the original backend registered again signs")
}

func TestRepositorySigner_RetainedSignerRefusesARevokedGrant(t *testing.T) {
	svc, appraiser, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	generateSigningKey(t, svc, "tenant-a", "app-a")
	_, err := appraiser.SetSigningKeyBinding(ctx, "tenant-a", &appraisal.SetSigningKeyBindingRequest{Repository: "acme/app", KeyID: "app-a", Backend: "software"})
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("image"))

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "sign while the grant holds")

	svc.SetAuthorizer(auth.NewAuthorizer(grantedRBAC{recordingRBAC: &recordingRBAC{}, grants: map[string]bool{}}))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	var denied *SigningKeyPermissionError
	require.ErrorAs(t, err, &denied, "a retained signer refuses after the sign grant is revoked")
}

func TestOpaqueSigner_SignsPKCS1v15(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tests := map[string]struct {
		signer crypto.Signer
		sigAlg x509.SignatureAlgorithm
		store  types.StoreType
		want   bool
	}{
		"fixed-PSS GCP key":         {signer: rsaKey, sigAlg: x509.SHA256WithRSAPSS, store: types.StoreGCPKMS, want: false},
		"PKCS#1 v1.5 GCP key":       {signer: rsaKey, sigAlg: x509.SHA256WithRSA, store: types.StoreGCPKMS, want: true},
		"GCP key of unknown alg":    {signer: rsaKey, store: types.StoreGCPKMS, want: false},
		"software key follows opts": {signer: rsaKey, sigAlg: x509.SHA256WithRSAPSS, store: types.StoreSoftware, want: true},
		"ECDSA key":                 {signer: ecKey, store: types.StoreGCPKMS, want: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := opaqueSigner{pub: tt.signer.Public(), sigAlg: tt.sigAlg, store: tt.store}
			assert.Equal(t, tt.want, o.SignsPKCS1v15())
		})
	}
}

// A backend that fixes a key's algorithm fixes its hash too: a Cloud KMS
// RSA_SIGN_PKCS1_4096_SHA512 key signs PKCS#1 v1.5 only over SHA-512.
func TestOpaqueSigner_SignsPKCS1v15With(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tests := map[string]struct {
		pub    crypto.PublicKey
		sigAlg x509.SignatureAlgorithm
		store  types.StoreType
		hash   crypto.Hash
		want   bool
	}{
		"fixed SHA-512 asked SHA-256":    {rsaKey.Public(), x509.SHA512WithRSA, types.StoreGCPKMS, crypto.SHA256, false},
		"fixed SHA-512 asked SHA-512":    {rsaKey.Public(), x509.SHA512WithRSA, types.StoreGCPKMS, crypto.SHA512, true},
		"fixed SHA-256 asked SHA-256":    {rsaKey.Public(), x509.SHA256WithRSA, types.StoreGCPKMS, crypto.SHA256, true},
		"fixed PSS":                      {rsaKey.Public(), x509.SHA256WithRSAPSS, types.StoreGCPKMS, crypto.SHA256, false},
		"per-operation hash on software": {rsaKey.Public(), x509.SHA512WithRSA, types.StoreSoftware, crypto.SHA256, true},
		"per-operation hash on AWS KMS":  {rsaKey.Public(), x509.SHA384WithRSA, types.StoreAWSKMS, crypto.SHA256, true},
		"non-RSA key":                    {ecKey.Public(), x509.ECDSAWithSHA512, types.StoreGCPKMS, crypto.SHA256, true},
		// A TPM key's scheme, hash included, is fixed in its public area.
		"TPM fixed SHA-384 asked SHA-256": {rsaKey.Public(), x509.SHA384WithRSA, types.StoreTPM2, crypto.SHA256, false},
		"TPM fixed SHA-384 asked SHA-384": {rsaKey.Public(), x509.SHA384WithRSA, types.StoreTPM2, crypto.SHA384, true},
		"TPM without a fixed scheme":      {rsaKey.Public(), x509.UnknownSignatureAlgorithm, types.StoreTPM2, crypto.SHA256, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := opaqueSigner{pub: tt.pub, sigAlg: tt.sigAlg, store: tt.store}
			assert.Equal(t, tt.want, o.SignsPKCS1v15With(tt.hash))
		})
	}
}

// A key fixed to RSASSA-PSS says which hash, so an image envelope names the
// algorithm the key signs.
func TestOpaqueSigner_SignsPSSWith(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tests := map[string]struct {
		pub    crypto.PublicKey
		sigAlg x509.SignatureAlgorithm
		store  types.StoreType
		signs  []crypto.Hash
	}{
		"fixed PSS SHA-256":          {rsaKey.Public(), x509.SHA256WithRSAPSS, types.StoreGCPKMS, []crypto.Hash{crypto.SHA256}},
		"fixed PSS SHA-512":          {rsaKey.Public(), x509.SHA512WithRSAPSS, types.StoreGCPKMS, []crypto.Hash{crypto.SHA512}},
		"fixed PKCS#1 v1.5":          {rsaKey.Public(), x509.SHA256WithRSA, types.StoreGCPKMS, nil},
		"GCP key of unknown alg":     {rsaKey.Public(), x509.UnknownSignatureAlgorithm, types.StoreGCPKMS, nil},
		"software key follows opts":  {rsaKey.Public(), x509.SHA256WithRSA, types.StoreSoftware, []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}},
		"TPM fixed PSS SHA-384":      {rsaKey.Public(), x509.SHA384WithRSAPSS, types.StoreTPM2, []crypto.Hash{crypto.SHA384}},
		"TPM fixed PKCS#1 v1.5":      {rsaKey.Public(), x509.SHA256WithRSA, types.StoreTPM2, nil},
		"TPM without a fixed scheme": {rsaKey.Public(), x509.UnknownSignatureAlgorithm, types.StoreTPM2, []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}},
		"non-RSA key":                {ecKey.Public(), x509.ECDSAWithSHA256, types.StoreGCPKMS, []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := opaqueSigner{pub: tt.pub, sigAlg: tt.sigAlg, store: tt.store}
			var signs []crypto.Hash
			for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
				if o.SignsPSSWith(h) {
					signs = append(signs, h)
				}
			}
			assert.Equal(t, tt.signs, signs)
		})
	}
}

// TestRepositorySigner_IsOpaque checks that the signer exposes only Public
// and Sign: a caller cannot type-assert it back to the backend's private key
// (a software backend's signer is the *ecdsa.PrivateKey itself).
func TestRepositorySigner_IsOpaque(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	_, isKey := signer.(*ecdsa.PrivateKey)
	assert.False(t, isKey, "the signer must not be the backend's private key")
	_, isPrivate := signer.(interface{ Equal(crypto.PrivateKey) bool })
	assert.False(t, isPrivate, "the signer must expose only Public and Sign")
	_, isDecrypter := signer.(crypto.Decrypter)
	assert.False(t, isDecrypter)

	digest := sha256.Sum256([]byte("release"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig), "the opaque signer still signs through the backend")
}

func TestRepositorySigner_Refusals(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:get")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	_, err := svc.RepositorySigner(ctx, "acme/app")
	require.ErrorIs(t, err, ErrSigningKeyForbidden, "signing needs the sign permission")

	svc, _, ctx = releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-b", appraisal.ReleaseSigningKeyID)
	_, err = svc.RepositorySigner(ctx, "acme/app")
	require.ErrorIs(t, err, ErrKeyNotFound, "never another tenant's key")

	_, err = (&XKMSService{}).RepositorySigner(context.Background(), "acme/app")
	require.Error(t, err, "no appraiser configured")
}
