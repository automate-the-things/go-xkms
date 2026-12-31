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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestBackend_GenerateKey_PostQuantumRefusedTyped proves a backend that
// declares no post-quantum parameter set refuses to generate one with
// backend.ErrNotSupported, before anything is created in Cloud KMS. The case
// that also names a classical KeyAlgorithm is the one that matters: it must
// not yield the classical key in place of the post-quantum key asked for.
func TestBackend_GenerateKey_PostQuantumRefusedTyped(t *testing.T) {
	created := false
	client := &MockKMSClient{}
	client.CreateCryptoKeyFunc = func(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
		created = true
		return nil, assert.AnError
	}
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	caps := b.Capabilities()
	assert.False(t, caps.QuantumSigning)
	assert.False(t, caps.KeyEncapsulation)
	assert.Empty(t, caps.KeyAlgorithms.MLDSA)
	assert.Empty(t, caps.KeyAlgorithms.MLKEM)

	for _, algorithm := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44,
		types.QuantumAlgorithmMLDSA65,
		types.QuantumAlgorithmMLDSA87,
		types.QuantumAlgorithmMLKEM512,
		types.QuantumAlgorithmMLKEM768,
		types.QuantumAlgorithmMLKEM1024,
	} {
		for _, classical := range []x509.PublicKeyAlgorithm{x509.UnknownPublicKeyAlgorithm, x509.RSA, x509.ECDSA} {
			t.Run(string(algorithm)+"/"+classical.String(), func(t *testing.T) {
				created = false
				key, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
					CN:                "pq-refused",
					KeyType:           backend.KEY_TYPE_SIGNING,
					StoreType:         backend.STORE_GCPKMS,
					KeyAlgorithm:      classical,
					QuantumAttributes: &types.QuantumAttributes{Algorithm: algorithm},
				})
				require.ErrorIs(t, err, backend.ErrNotSupported)
				assert.Contains(t, err.Error(), string(algorithm))
				assert.Nil(t, key)
				assert.False(t, created, "a refused key must not be created in Cloud KMS")
			})
		}
	}
}

// mldsaTestConfig returns a valid configuration that names probeKeys.
func mldsaTestConfig(probeKeys ...string) *Config {
	return &Config{
		ProjectID:      "test-project",
		LocationID:     "us-central1",
		KeyRingID:      "test-keyring",
		MLDSAProbeKeys: probeKeys,
		KeyStorage:     storage.New(),
		CertStorage:    storage.New(),
	}
}

// addProbeKey creates a signing key in the fake Cloud KMS, as an operator does
// before configuring it, and returns the resource name of its version.
func addProbeKey(t *testing.T, client *MockKMSClient, id string, algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) string {
	t.Helper()
	key, err := client.CreateCryptoKey(context.Background(), &kmspb.CreateCryptoKeyRequest{
		Parent:      "projects/test-project/locations/us-central1/keyRings/probes",
		CryptoKeyId: id,
		CryptoKey: &kmspb.CryptoKey{
			Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: algorithm},
		},
	})
	require.NoError(t, err)
	return key.Name + "/cryptoKeyVersions/1"
}

func mldsaAttrs(cn string, algorithm types.QuantumAlgorithm) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                cn,
		KeyType:           backend.KEY_TYPE_SIGNING,
		StoreType:         backend.STORE_GCPKMS,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: algorithm},
	}
}

// TestBackend_MLDSA_DeclaredSetSignsAndVerifies proves a key of each declared
// parameter set is generated in Cloud KMS, signs a message there, and that the
// signature verifies through the backend and under the public key it reports.
func TestBackend_MLDSA_DeclaredSetSignsAndVerifies(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		set       types.QuantumAlgorithm
		version   kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		signature x509.SignatureAlgorithm
	}{
		{types.QuantumAlgorithmMLDSA44, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44, x509.MLDSA44},
		{types.QuantumAlgorithmMLDSA65, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, x509.MLDSA65},
		{types.QuantumAlgorithmMLDSA87, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87, x509.MLDSA87},
	} {
		t.Run(string(tt.set), func(t *testing.T) {
			client := &MockKMSClient{}
			cfg := mldsaTestConfig(addProbeKey(t, client, "probe", tt.version))
			b, err := NewBackendWithClient(cfg, client)
			require.NoError(t, err)

			// A classical KeyAlgorithm beside the set must not win over it.
			attrs := mldsaAttrs("signing", tt.set)
			attrs.KeyAlgorithm = x509.RSA
			key, err := b.GenerateKey(ctx, attrs)
			require.NoError(t, err)
			assert.Nil(t, key, "the private key stays in Cloud KMS")
			keyName := cfg.KeyRingName() + "/cryptoKeys/signing"
			assert.Equal(t, tt.version, client.keys[keyName].VersionTemplate.Algorithm)

			signer, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			pub, ok := signer.Public().(*mldsa.PublicKey)
			require.True(t, ok, "public key is a %T", signer.Public())
			assert.Equal(t, string(tt.set), pub.Parameters().String())

			message := []byte("a message longer than any digest this backend would send in its place")
			signature, err := signer.Sign(nil, message, crypto.Hash(0))
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(pub, message, signature, nil))
			require.NoError(t, b.Verify(attrs, message, signature))
			require.ErrorIs(t, b.Verify(attrs, []byte("another message"), signature), backend.ErrSignatureInvalid)

			signature, err = b.Sign(attrs, message, nil)
			require.NoError(t, err)
			require.NoError(t, b.Verify(attrs, message, signature))

			// A backend started later knows the key only from Cloud KMS.
			later, err := NewBackendWithClient(cfg, client)
			require.NoError(t, err)
			require.NoError(t, later.Verify(attrs, message, signature))

			client.ListCryptoKeysFunc = func(context.Context, *kmspb.ListCryptoKeysRequest, ...interface{}) ([]*kmspb.CryptoKey, error) {
				return []*kmspb.CryptoKey{client.keys[keyName]}, nil
			}
			listed, err := later.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			require.NotNil(t, listed[0].QuantumAttributes)
			assert.Equal(t, tt.set, listed[0].QuantumAttributes.Algorithm)
			assert.Equal(t, tt.signature, listed[0].SignatureAlgorithm)
			assert.Equal(t, x509.UnknownPublicKeyAlgorithm, listed[0].KeyAlgorithm)
		})
	}
}

// TestBackend_MLDSA_RotatedKeySignsWithItsNewVersion proves a rotated ML-DSA
// key signs with the new version, while a signer made before the rotation
// stays on the version whose public key it reported.
func TestBackend_MLDSA_RotatedKeySignsWithItsNewVersion(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{}
	b, err := NewBackendWithClient(mldsaTestConfig(addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65)), client)
	require.NoError(t, err)
	attrs := mldsaAttrs("signing", types.QuantumAlgorithmMLDSA65)
	_, err = b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	before, err := b.Signer(ctx, attrs)
	require.NoError(t, err)

	require.NoError(t, b.RotateKey(ctx, attrs))
	after, err := b.Signer(ctx, attrs)
	require.NoError(t, err)

	oldKey, newKey := before.Public().(*mldsa.PublicKey), after.Public().(*mldsa.PublicKey)
	require.False(t, oldKey.Equal(newKey))
	message := []byte("message")
	for signer, pub := range map[crypto.Signer]*mldsa.PublicKey{before: oldKey, after: newKey} {
		signature, err := signer.Sign(nil, message, nil)
		require.NoError(t, err)
		require.NoError(t, mldsa.Verify(pub, message, signature, nil))
	}
}

// TestBackend_MLDSA_RotationRefusesAnUndeclaredTemplate proves a key whose
// version template names an algorithm the backend cannot sign with, names none,
// or cannot be read, is not rotated: no version is created and the key still
// signs.
func TestBackend_MLDSA_RotationRefusesAnUndeclaredTemplate(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name       string
		template   kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		noTemplate bool
		readErr    error
		want       error
		detail     string
	}{
		{
			name:     "external mu of ML-DSA-44",
			template: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
			want:     backend.ErrNotSupported,
			detail:   "PQ_SIGN_ML_DSA_44_EXTERNAL_MU",
		},
		{
			name:     "external mu of ML-DSA-65, whose message-signing set has a probe key",
			template: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU,
			want:     backend.ErrNotSupported,
			detail:   "PQ_SIGN_ML_DSA_65_EXTERNAL_MU",
		},
		{
			name:     "external mu of ML-DSA-87",
			template: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU,
			want:     backend.ErrNotSupported,
			detail:   "PQ_SIGN_ML_DSA_87_EXTERNAL_MU",
		},
		{
			name:       "no template",
			noTemplate: true,
			want:       ErrKeyRetrievalFailed,
			detail:     "names no algorithm",
		},
		{
			name:   "template without an algorithm",
			want:   ErrKeyRetrievalFailed,
			detail: "names no algorithm",
		},
		{
			name:     "template of a set without a probe key",
			template: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87,
			want:     backend.ErrNotSupported,
			detail:   string(types.QuantumAlgorithmMLDSA87),
		},
		{
			name:     "template read denied",
			template: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			readErr:  status.Error(codes.PermissionDenied, "denied"),
			want:     ErrKeyRetrievalFailed,
			detail:   "denied",
		},
		{
			name:     "key not found",
			template: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			readErr:  status.Error(codes.NotFound, "no such key"),
			want:     backend.ErrKeyNotFound,
			detail:   "no such key",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &MockKMSClient{}
			cfg := mldsaTestConfig(addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65))
			b, err := NewBackendWithClient(cfg, client)
			require.NoError(t, err)
			attrs := mldsaAttrs("signing", types.QuantumAlgorithmMLDSA65)
			_, err = b.GenerateKey(ctx, attrs)
			require.NoError(t, err)
			key := client.keys[cfg.KeyRingName()+"/cryptoKeys/signing"]
			key.VersionTemplate = &kmspb.CryptoKeyVersionTemplate{Algorithm: tt.template}
			if tt.noTemplate {
				key.VersionTemplate = nil
			}
			if tt.readErr != nil {
				client.GetCryptoKeyFunc = func(context.Context, *kmspb.GetCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
					return nil, tt.readErr
				}
			}
			created := client.createCalls

			err = b.RotateKey(ctx, attrs)
			require.ErrorIs(t, err, tt.want)
			assert.Contains(t, err.Error(), tt.detail)
			if tt.readErr != nil {
				assert.ErrorIs(t, err, tt.readErr, "the cause must stay in the error chain")
			}
			assert.Equal(t, created, client.createCalls, "a refused rotation must not create a version")

			client.GetCryptoKeyFunc = nil
			message := []byte("message")
			for name, signs := range map[string]*Backend{"rotating backend": b, "later backend": newMLDSABackend(t, cfg, client)} {
				signature, err := signs.Sign(attrs, message, nil)
				require.NoError(t, err, name)
				require.NoError(t, signs.Verify(attrs, message, signature), name)
			}
		})
	}
}

// newMLDSABackend returns a backend that knows its keys only from client.
func newMLDSABackend(t *testing.T, cfg *Config, client *MockKMSClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClient(cfg, client)
	require.NoError(t, err)
	return b
}

// TestBackend_MLDSA_RotationSelectsNoVersionThatCannotSign proves a version
// Cloud KMS created with an algorithm the backend cannot sign with, because the
// template changed after it was read, is not selected: the error names the
// version, and the rotating backend and one that starts after the version is
// enabled both sign with version 1.
func TestBackend_MLDSA_RotationSelectsNoVersionThatCannotSign(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		detail    string
	}{
		{kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87, string(types.QuantumAlgorithmMLDSA87)},
		{kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, "PQ_SIGN_ML_DSA_44_EXTERNAL_MU"},
		{kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"},
		{kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU, "PQ_SIGN_ML_DSA_87_EXTERNAL_MU"},
	} {
		t.Run(tt.algorithm.String(), func(t *testing.T) {
			client := &MockKMSClient{}
			cfg := mldsaTestConfig(addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65))
			b := newMLDSABackend(t, cfg, client)
			attrs := mldsaAttrs("signing", types.QuantumAlgorithmMLDSA65)
			_, err := b.GenerateKey(ctx, attrs)
			require.NoError(t, err)
			keyName := cfg.KeyRingName() + "/cryptoKeys/signing"
			createdName := keyName + "/cryptoKeyVersions/2"
			client.CreateCryptoKeyVersionFunc = func(context.Context, *kmspb.CreateCryptoKeyVersionRequest, ...interface{}) (*kmspb.CryptoKeyVersion, error) {
				client.versions[keyName] = append(client.versions[keyName], &kmspb.CryptoKeyVersion{
					Name: createdName, State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: tt.algorithm,
				})
				return &kmspb.CryptoKeyVersion{
					Name: createdName, State: kmspb.CryptoKeyVersion_PENDING_GENERATION, Algorithm: tt.algorithm,
				}, nil
			}

			err = b.RotateKey(ctx, attrs)
			require.ErrorIs(t, err, backend.ErrNotSupported)
			assert.Contains(t, err.Error(), createdName)
			assert.Contains(t, err.Error(), "disable or destroy")
			assert.Contains(t, err.Error(), tt.detail)

			later := newMLDSABackend(t, cfg, client)
			var signedWith []string
			client.AsymmetricSignFunc = func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
				signedWith = append(signedWith, req.Name)
				return client.signMLDSA(client.mldsaKeys[req.Name], req)
			}
			message := []byte("message")
			for name, signs := range map[string]*Backend{"rotating backend": b, "later backend": later} {
				signature, err := signs.Sign(attrs, message, nil)
				require.NoError(t, err, name)
				require.NoError(t, signs.Verify(attrs, message, signature), name)
			}
			assert.Equal(t, []string{keyName + "/cryptoKeyVersions/1", keyName + "/cryptoKeyVersions/1"}, signedWith)
		})
	}
}

// TestBackend_MLDSA_VersionSelection proves a backend that knows a key only
// from Cloud KMS selects its newest enabled version that can sign, whatever the
// order of the list, and that a key with none is refused, before a signing
// request, with an error that names its newest enabled version.
func TestBackend_MLDSA_VersionSelection(t *testing.T) {
	const (
		set65    = kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65
		set87    = kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87
		enabled  = kmspb.CryptoKeyVersion_ENABLED
		disabled = kmspb.CryptoKeyVersion_DISABLED
	)
	type version struct {
		id        string
		algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		state     kmspb.CryptoKeyVersion_CryptoKeyVersionState
	}
	for _, tt := range []struct {
		name     string
		versions []version
		want     string
		refused  bool
	}{
		{name: "undeclared set is the newest", versions: []version{{"1", set65, enabled}, {"2", set65, enabled}, {"3", set87, enabled}}, want: "2"},
		{name: "listed newest first", versions: []version{{"3", set87, enabled}, {"2", set65, enabled}, {"1", set65, enabled}}, want: "2"},
		{name: "undeclared set between two that sign", versions: []version{{"1", set65, enabled}, {"2", set87, enabled}, {"3", set65, enabled}}, want: "3"},
		{name: "only an undeclared set", versions: []version{{"1", set87, enabled}}, want: "1", refused: true},
		{name: "two of an undeclared set", versions: []version{{"1", set87, enabled}, {"2", set87, enabled}}, want: "2", refused: true},
		{name: "the version that signs is disabled", versions: []version{{"1", set65, disabled}, {"2", set87, enabled}}, want: "2", refused: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &MockKMSClient{}
			cfg := mldsaTestConfig(addProbeKey(t, client, "probe", set65))
			keyName := cfg.KeyRingName() + "/cryptoKeys/signing"
			client.keys[keyName] = &kmspb.CryptoKey{
				Name:            keyName,
				Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
				VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: set65},
			}
			for _, v := range tt.versions {
				version := &kmspb.CryptoKeyVersion{Name: keyName + "/cryptoKeyVersions/" + v.id, State: v.state, Algorithm: v.algorithm}
				require.NoError(t, client.addMLDSAKey(version))
				client.versions[keyName] = append(client.versions[keyName], version)
			}
			b := newMLDSABackend(t, cfg, client)
			var signedWith []string
			client.AsymmetricSignFunc = func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
				signedWith = append(signedWith, req.Name)
				return client.signMLDSA(client.mldsaKeys[req.Name], req)
			}

			want := keyName + "/cryptoKeyVersions/" + tt.want
			_, err := b.Sign(mldsaAttrs("signing", types.QuantumAlgorithmMLDSA65), []byte("message"), nil)
			if tt.refused {
				require.ErrorIs(t, err, backend.ErrNotSupported)
				assert.Contains(t, err.Error(), want)
				assert.Empty(t, signedWith)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{want}, signedWith)
		})
	}
}

// TestBackend_RotateKey_SymmetricReadsNoTemplate proves the rotation of a
// symmetric key sends no request to read the key.
func TestBackend_RotateKey_SymmetricReadsNoTemplate(t *testing.T) {
	client := &MockKMSClient{}
	client.GetCryptoKeyFunc = func(context.Context, *kmspb.GetCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
		t.Error("the rotation of a symmetric key must not read the key")
		return nil, assert.AnError
	}
	b := newMLDSABackend(t, mldsaTestConfig(), client)
	require.NoError(t, b.RotateKey(context.Background(), &types.KeyAttributes{
		CN: "symmetric", StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM,
	}))
	assert.Equal(t, 1, client.createCalls)
}

// TestBackend_MLDSA_SignRefusesWhatCloudKMSCannotSign proves a digest, a
// context and a message over the service's limit are refused with a typed error
// before a signing request is sent, and a message of exactly the limit is signed.
func TestBackend_MLDSA_SignRefusesWhatCloudKMSCannotSign(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{}
	b, err := NewBackendWithClient(mldsaTestConfig(addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44)), client)
	require.NoError(t, err)
	attrs := mldsaAttrs("signing", types.QuantumAlgorithmMLDSA44)
	_, err = b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, attrs)
	require.NoError(t, err)

	longest := make([]byte, 64<<10)
	signature, err := signer.Sign(nil, longest, nil)
	require.NoError(t, err)
	require.NoError(t, b.Verify(attrs, longest, signature))

	client.AsymmetricSignFunc = func(context.Context, *kmspb.AsymmetricSignRequest, ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
		t.Error("a refused message must not reach Cloud KMS")
		return nil, assert.AnError
	}
	digest := sha256.Sum256(longest)
	_, err = signer.Sign(nil, digest[:], crypto.SHA256)
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
	_, err = signer.Sign(nil, longest, &mldsa.Options{Context: "purpose"})
	require.ErrorIs(t, err, backend.ErrNotSupported)
	_, err = signer.Sign(nil, append(longest, 0), nil)
	require.ErrorIs(t, err, backend.ErrNotSupported)
	_, err = b.Sign(attrs, append(longest, 0), nil)
	require.ErrorIs(t, err, backend.ErrNotSupported)
}

// TestBackend_MLDSA_RefusesAnswersThatFailTheirChecksum proves a public key or
// a signature that Cloud KMS returned with a checksum that does not match, and
// a signature over a message whose checksum it did not confirm, are refused.
// Only the checksum is wrong in each answer, so no other check refuses it.
func TestBackend_MLDSA_RefusesAnswersThatFailTheirChecksum(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{}
	probeKey := addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44)
	b, err := NewBackendWithClient(mldsaTestConfig(probeKey), client)
	require.NoError(t, err)
	attrs := mldsaAttrs("signing", types.QuantumAlgorithmMLDSA44)
	_, err = b.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, attrs)
	require.NoError(t, err)
	message := []byte("message")
	_, err = signer.Sign(nil, message, nil)
	require.NoError(t, err)

	for _, tt := range []struct {
		name  string
		alter func(resp *kmspb.AsymmetricSignResponse)
		want  string
	}{
		{"signature", func(resp *kmspb.AsymmetricSignResponse) { resp.SignatureCrc32C.Value++ }, "signature checksum mismatch"},
		{"message", func(resp *kmspb.AsymmetricSignResponse) { resp.VerifiedDataCrc32C = false }, "did not confirm the message checksum"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client.AsymmetricSignFunc = func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
				resp, err := client.signMLDSA(client.mldsaKeys[req.Name], req)
				if err == nil {
					tt.alter(resp)
				}
				return resp, err
			}
			t.Cleanup(func() { client.AsymmetricSignFunc = nil })

			signature, err := signer.Sign(nil, message, nil)
			require.ErrorContains(t, err, tt.want)
			assert.Nil(t, signature)
		})
	}

	t.Run("public key", func(t *testing.T) {
		pub, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: probeKey, PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		require.NoError(t, err)
		pub.PublicKey.Crc32CChecksum.Value++
		client.GetPublicKeyFunc = func(context.Context, *kmspb.GetPublicKeyRequest, ...interface{}) (*kmspb.PublicKey, error) {
			return pub, nil
		}
		t.Cleanup(func() { client.GetPublicKeyFunc = nil })

		altered, err := b.Signer(ctx, attrs)
		require.ErrorContains(t, err, "public key checksum mismatch")
		assert.Nil(t, altered)
	})
}

// TestBackend_MLDSA_NotOffered_DeclaresClassicalOnly proves a backend with no
// probe key, in a project Cloud KMS does not offer ML-DSA to, starts, declares
// classical algorithms only, refuses ML-DSA before any request, and still
// generates a classical key.
func TestBackend_MLDSA_NotOffered_DeclaresClassicalOnly(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{refuseMLDSA: true}
	b, err := NewBackendWithClient(mldsaTestConfig(), client)
	require.NoError(t, err)

	caps := b.Capabilities()
	assert.False(t, caps.QuantumSigning)
	assert.Empty(t, caps.KeyAlgorithms.MLDSA)
	assert.NotEmpty(t, caps.KeyAlgorithms.RSAKeySizes)
	assert.NotEmpty(t, caps.KeyAlgorithms.ECDSACurves)

	_, err = b.GenerateKey(ctx, mldsaAttrs("refused", types.QuantumAlgorithmMLDSA65))
	require.ErrorIs(t, err, backend.ErrNotSupported)
	assert.Zero(t, client.createCalls)

	_, err = b.GenerateKey(ctx, &types.KeyAttributes{
		CN: "classical", KeyType: backend.KEY_TYPE_SIGNING, StoreType: backend.STORE_GCPKMS, KeyAlgorithm: x509.RSA,
	})
	require.NoError(t, err)
}

// TestBackend_MLDSA_ProbeDeclaresOnlyTheSetsOfItsKeys proves the parameter
// sets declared are those of the named keys, whatever their order, and that a
// set without a key is refused.
func TestBackend_MLDSA_ProbeDeclaresOnlyTheSetsOfItsKeys(t *testing.T) {
	client := &MockKMSClient{}
	b, err := NewBackendWithClient(mldsaTestConfig(
		addProbeKey(t, client, "probe-87", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87),
		addProbeKey(t, client, "probe-44", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44),
	), client)
	require.NoError(t, err)

	caps := b.Capabilities()
	assert.True(t, caps.QuantumSigning)
	assert.False(t, caps.KeyEncapsulation)
	declared := []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA87}
	assert.Equal(t, declared, caps.KeyAlgorithms.MLDSA)
	assert.Empty(t, caps.KeyAlgorithms.MLKEM)

	caps.KeyAlgorithms.MLDSA[0] = types.QuantumAlgorithmMLDSA65
	assert.Equal(t, declared, b.Capabilities().KeyAlgorithms.MLDSA, "a caller must not change what is declared")

	created := client.createCalls
	_, err = b.GenerateKey(context.Background(), mldsaAttrs("refused", types.QuantumAlgorithmMLDSA65))
	require.ErrorIs(t, err, backend.ErrNotSupported)
	assert.Equal(t, created, client.createCalls)
}

// TestBackend_MLDSA_ExistingKeyOfAnUndeclaredSetDoesNotSign proves a key
// already in Cloud KMS is refused on both signing paths, before a signing
// request is sent, by a backend whose probe keys do not cover the key's
// parameter set, and still verifies there.
func TestBackend_MLDSA_ExistingKeyOfAnUndeclaredSetDoesNotSign(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{}
	probe44 := addProbeKey(t, client, "probe-44", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44)
	probe65 := addProbeKey(t, client, "probe-65", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65)
	first, err := NewBackendWithClient(mldsaTestConfig(probe65), client)
	require.NoError(t, err)
	attrs := mldsaAttrs("signing", types.QuantumAlgorithmMLDSA65)
	_, err = first.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	message := []byte("message")
	signature, err := first.Sign(attrs, message, nil)
	require.NoError(t, err)

	for _, tt := range []struct {
		name      string
		probeKeys []string
		signs     bool
	}{
		{name: "empty offer"},
		{name: "offer of another set", probeKeys: []string{probe44}},
		{name: "offer of the key's set", probeKeys: []string{probe65}, signs: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := NewBackendWithClient(mldsaTestConfig(tt.probeKeys...), client)
			require.NoError(t, err)
			requests := 0
			client.AsymmetricSignFunc = func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
				requests++
				return client.signMLDSA(client.mldsaKeys[req.Name], req)
			}
			defer func() { client.AsymmetricSignFunc = nil }()

			signer, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			_, signerErr := signer.Sign(nil, message, nil)
			_, backendErr := b.Sign(attrs, message, nil)
			if tt.signs {
				require.NoError(t, signerErr)
				require.NoError(t, backendErr)
				assert.Equal(t, 2, requests)
			} else {
				require.ErrorIs(t, signerErr, backend.ErrNotSupported)
				require.ErrorIs(t, backendErr, backend.ErrNotSupported)
				assert.Contains(t, backendErr.Error(), string(types.QuantumAlgorithmMLDSA65))
				assert.Zero(t, requests, "a refused message must not be sent to Cloud KMS")
			}
			require.NoError(t, b.Verify(attrs, message, signature))
		})
	}
}

// TestBackend_MLDSA_FirstSignSendsNoSigningRequest proves Backend.Sign, as the
// first call on a backend that has read nothing about the key, sends no
// AsymmetricSign for a parameter set without a probe key, nor when a read it
// needs to find the signing version fails: that read's error is returned.
func TestBackend_MLDSA_FirstSignSendsNoSigningRequest(t *testing.T) {
	for _, tt := range []struct {
		name     string
		keyErr   error
		listErr  error
		want     error
		detail   string
		wantRead []string
	}{
		{
			name:     "set without a probe key",
			want:     backend.ErrNotSupported,
			detail:   string(types.QuantumAlgorithmMLDSA65),
			wantRead: []string{"GetCryptoKey", "ListCryptoKeyVersions"},
		},
		{
			name:     "key read fails",
			keyErr:   status.Error(codes.Unavailable, "key read failed"),
			want:     ErrKeyRetrievalFailed,
			detail:   "key read failed",
			wantRead: []string{"GetCryptoKey"},
		},
		{
			name:     "version list fails",
			listErr:  status.Error(codes.PermissionDenied, "version list failed"),
			want:     ErrKeyRetrievalFailed,
			detail:   "version list failed",
			wantRead: []string{"GetCryptoKey", "ListCryptoKeyVersions"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &MockKMSClient{}
			cfg := mldsaTestConfig()
			key, err := client.CreateCryptoKey(context.Background(), &kmspb.CreateCryptoKeyRequest{
				Parent:      cfg.KeyRingName(),
				CryptoKeyId: "signing",
				CryptoKey: &kmspb.CryptoKey{
					Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
					VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65},
				},
			})
			require.NoError(t, err)
			var reads []string
			client.GetCryptoKeyFunc = func(context.Context, *kmspb.GetCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
				reads = append(reads, "GetCryptoKey")
				return key, tt.keyErr
			}
			client.ListCryptoKeyVersionsFunc = func(context.Context, *kmspb.ListCryptoKeyVersionsRequest, ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
				reads = append(reads, "ListCryptoKeyVersions")
				return client.versions[key.Name], tt.listErr
			}
			client.AsymmetricSignFunc = func(context.Context, *kmspb.AsymmetricSignRequest, ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
				t.Error("a refused message must not be sent to Cloud KMS")
				return nil, assert.AnError
			}
			b := newMLDSABackend(t, cfg, client)

			signature, err := b.Sign(mldsaAttrs("signing", types.QuantumAlgorithmMLDSA65), []byte("message"), nil)
			require.ErrorIs(t, err, tt.want)
			assert.Contains(t, err.Error(), tt.detail)
			assert.Nil(t, signature)
			assert.Equal(t, tt.wantRead, reads)
		})
	}
}

// TestBackend_MLDSA_ListKeysReportsTheSetOfThePinnedVersion proves a listed
// key names the parameter set of the version that signs, not that of the
// version template, which describes future versions only, and names none when
// that version's public key cannot be read.
func TestBackend_MLDSA_ListKeysReportsTheSetOfThePinnedVersion(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name      string
		version   kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		template  kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		readErr   error
		quantum   *types.QuantumAttributes
		signature x509.SignatureAlgorithm
	}{
		{
			name:      "template of another set",
			version:   kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			template:  kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87,
			quantum:   &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
			signature: x509.MLDSA65,
		},
		{
			name:      "ML-DSA template of a classical version",
			version:   kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
			template:  kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87,
			signature: x509.SHA256WithRSA,
		},
		{
			name:      "classical template of an ML-DSA version",
			version:   kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
			template:  kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
			quantum:   &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA44},
			signature: x509.MLDSA44,
		},
		{
			name:      "public key read denied",
			version:   kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			template:  kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			readErr:   status.Error(codes.PermissionDenied, "denied"),
			signature: types.UnsupportedSignatureAlgorithm,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &MockKMSClient{}
			cfg := mldsaTestConfig()
			key, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
				Parent:      cfg.KeyRingName(),
				CryptoKeyId: "signing",
				CryptoKey: &kmspb.CryptoKey{
					Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
					VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: tt.version},
				},
			})
			require.NoError(t, err)
			key.VersionTemplate = &kmspb.CryptoKeyVersionTemplate{Algorithm: tt.template}
			client.ListCryptoKeysFunc = func(context.Context, *kmspb.ListCryptoKeysRequest, ...interface{}) ([]*kmspb.CryptoKey, error) {
				return []*kmspb.CryptoKey{key}, nil
			}
			if tt.readErr != nil {
				client.GetPublicKeyFunc = func(context.Context, *kmspb.GetPublicKeyRequest, ...interface{}) (*kmspb.PublicKey, error) {
					return nil, tt.readErr
				}
			}
			b, err := NewBackendWithClient(cfg, client)
			require.NoError(t, err)

			listed, err := b.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			assert.Equal(t, "signing", listed[0].CN)
			assert.Equal(t, tt.quantum, listed[0].QuantumAttributes)
			assert.Equal(t, tt.signature, listed[0].SignatureAlgorithm)
		})
	}
}

// TestBackend_MLDSA_ProbeCreatesNoKey proves the probe signs with the named
// key and sends no request to create a key or a key version.
func TestBackend_MLDSA_ProbeCreatesNoKey(t *testing.T) {
	client := &MockKMSClient{}
	probeKey := addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65)
	var signedWith []string
	client.AsymmetricSignFunc = func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
		signedWith = append(signedWith, req.Name)
		return client.signMLDSA(client.mldsaKeys[req.Name], req)
	}
	client.createCalls = 0

	_, err := NewBackendWithClient(mldsaTestConfig(probeKey), client)
	require.NoError(t, err)
	assert.Equal(t, []string{probeKey}, signedWith)
	assert.Zero(t, client.createCalls)
}

// TestBackend_MLDSA_FailedProbeStopsTheStart proves a named key that does not
// pass stops the start with an error that names it, also when another key
// passes.
func TestBackend_MLDSA_FailedProbeStopsTheStart(t *testing.T) {
	for _, tt := range []struct {
		name      string
		algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		breakKey  func(client *MockKMSClient, probeKey string)
		want      error
	}{
		{
			name:      "cannot be read",
			algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			breakKey: func(client *MockKMSClient, probeKey string) {
				client.GetCryptoKeyVersionFunc = func(_ context.Context, req *kmspb.GetCryptoKeyVersionRequest, _ ...interface{}) (*kmspb.CryptoKeyVersion, error) {
					if req.Name == probeKey {
						return nil, status.Error(codes.PermissionDenied, "denied")
					}
					return &kmspb.CryptoKeyVersion{Name: req.Name, Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44}, nil
				}
			},
			want: ErrKeyRetrievalFailed,
		},
		{
			name:      "is no ML-DSA key",
			algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
			breakKey:  func(*MockKMSClient, string) {},
			want:      ErrUnsupportedKeyType,
		},
		{
			name:      "fails the round trip",
			algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
			breakKey: func(client *MockKMSClient, probeKey string) {
				client.AsymmetricSignFunc = func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
					resp, err := client.signMLDSA(client.mldsaKeys[req.Name], req)
					if err == nil && req.Name == probeKey {
						resp.Signature[0] ^= 1
						resp.SignatureCrc32C.Value = int64(crc32c(resp.Signature))
					}
					return resp, err
				}
			},
			want: ErrInvalidSignature,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &MockKMSClient{}
			passes := addProbeKey(t, client, "passes", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44)
			fails := addProbeKey(t, client, "fails", tt.algorithm)
			tt.breakKey(client, fails)

			b, err := NewBackendWithClient(mldsaTestConfig(passes, fails), client)
			assert.Nil(t, b)
			var probeErr *MLDSAProbeError
			require.ErrorAs(t, err, &probeErr)
			assert.Equal(t, fails, probeErr.Key)
			assert.Contains(t, err.Error(), fails)
			require.ErrorIs(t, err, tt.want)
		})
	}
}

// TestBackend_MLDSA_ProbeUsesOnlyTheCredentialSource proves the startup probe
// authenticates with Config.Credentials: a source that refuses stops the start
// with an error that names the probe key and the account.
func TestBackend_MLDSA_ProbeUsesOnlyTheCredentialSource(t *testing.T) {
	const probeKey = "projects/project/locations/global/keyRings/ring/cryptoKeys/probe/cryptoKeyVersions/1"
	cause := errors.New("the token exchange was denied")
	endpoint, _, trust := startKMSServer(t, true)
	cfg := sourceConfig(t, endpoint, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		return nil, &cloudidentity.AuthError{Provider: cloudidentity.ProviderGCP, Account: testAccount, Err: cause}
	}))
	cfg.MLDSAProbeKeys = []string{probeKey}

	b, err := newBackend(t.Context(), cfg, trust...)
	require.Error(t, err)
	assert.Nil(t, b)
	var failed *MLDSAProbeError
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, probeKey, failed.Key)
	require.ErrorIs(t, err, ErrKeyRetrievalFailed)
	var refused *cloudidentity.AuthError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, testAccount, refused.Account)
	require.ErrorIs(t, err, cause)
}

// TestBackend_MLDSA_ProbeKeepsCauseOfUnreadablePublicKey proves a probe key
// whose public key cannot be read stops the start with an error that names the
// key and carries the cause.
func TestBackend_MLDSA_ProbeKeepsCauseOfUnreadablePublicKey(t *testing.T) {
	cause := errors.New("the public key cannot be read")
	client := &MockKMSClient{}
	probeKey := addProbeKey(t, client, "unreadable", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65)
	client.GetPublicKeyFunc = func(context.Context, *kmspb.GetPublicKeyRequest, ...interface{}) (*kmspb.PublicKey, error) {
		return nil, cause
	}

	b, err := NewBackendWithClient(mldsaTestConfig(probeKey), client)
	assert.Nil(t, b)
	var failed *MLDSAProbeError
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, probeKey, failed.Key)
	require.ErrorIs(t, err, ErrKeyRetrievalFailed)
	require.ErrorIs(t, err, cause)
}

// TestBackend_MLDSA_ProbeOfAProjectWithoutTheOfferFails proves a named key does
// not pass where Cloud KMS refuses to sign with it.
func TestBackend_MLDSA_ProbeOfAProjectWithoutTheOfferFails(t *testing.T) {
	client := &MockKMSClient{}
	probeKey := addProbeKey(t, client, "probe", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65)
	client.refuseMLDSA = true

	_, err := NewBackendWithClient(mldsaTestConfig(probeKey), client)
	var probeErr *MLDSAProbeError
	require.ErrorAs(t, err, &probeErr)
	assert.Equal(t, probeKey, probeErr.Key)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

// TestConfig_Validate_MLDSAProbeKeys proves only the full resource name of a
// key version in the configured location is accepted.
func TestConfig_Validate_MLDSAProbeKeys(t *testing.T) {
	const key = "projects/test-project/locations/us-central1/keyRings/probes/cryptoKeys/probe"
	require.NoError(t, mldsaTestConfig(key+"/cryptoKeyVersions/1").Validate())

	for _, name := range []string{
		"",
		"probe",
		key,
		key + "/cryptoKeyVersions/",
		key + "/cryptoKeyVersions/0",
		key + "/cryptoKeyVersions/latest",
		key + "/cryptoKeyVersions/1/",
		"projects//locations/us-central1/keyRings/probes/cryptoKeys/probe/cryptoKeyVersions/1",
		"projects/test-project/locations/global/keyRings/probes/cryptoKeys/probe/cryptoKeyVersions/1",
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, mldsaTestConfig(name).Validate(), ErrInvalidConfig)
		})
	}
}
