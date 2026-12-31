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

package gcpkms_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// memoryRegistry holds one image and the attestations pushed for it.
type memoryRegistry struct{ attestations []*image.Attestation }

func (r *memoryRegistry) Resolve(context.Context, *image.Reference) (*image.Descriptor, error) {
	return &image.Descriptor{Digest: "sha256:" + strings.Repeat("ab", 32), Size: 1}, nil
}

func (r *memoryRegistry) PushAttestation(_ context.Context, _ *image.Reference, _ *image.Descriptor, att *image.Attestation) (*image.PushResult, error) {
	r.attestations = append(r.attestations, att)
	return &image.PushResult{}, nil
}

func (r *memoryRegistry) Attestations(context.Context, *image.Reference) ([]*image.Attestation, error) {
	return r.attestations, nil
}

func (r *memoryRegistry) Close() error { return nil }

// discardLog is a transparency log nobody reads.
type discardLog struct{}

func (discardLog) Append(context.Context, string, []byte) error { return nil }

// imageRoot is the one image-signer root, which revoked nothing.
type imageRoot struct{ certificate *x509.Certificate }

func (r imageRoot) CertificatesByPurpose(string) ([]*x509.Certificate, error) {
	return []*x509.Certificate{r.certificate}, nil
}

func (r imageRoot) RevokedAt(context.Context, *x509.Certificate) (time.Time, bool, error) {
	return time.Time{}, false, nil
}

// certify returns a root and the code-signing certificate it issues for key.
func certify(t *testing.T, key crypto.PublicKey) (root, leaf *x509.Certificate) {
	t.Helper()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issue := func(template, parent *x509.Certificate, public crypto.PublicKey) *x509.Certificate {
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, rootKey)
		require.NoError(t, err)
		certificate, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return certificate
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "image root"},
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	root = issue(template, template, rootKey.Public())
	leaf = issue(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "image signer"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, root, key)
	return root, leaf
}

// fixedSchemeSigner returns the backend's handle of an RSA key version whose
// algorithm is algorithm. The mock signs as the service does: with the
// version's padding, over a digest of the version's hash only.
func fixedSchemeSigner(t *testing.T, algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	client := &gcpkms.MockKMSClient{
		GetCryptoKeyFunc: func(_ context.Context, req *kmspb.GetCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{
				Name:    req.Name,
				Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
				Primary: &kmspb.CryptoKeyVersion{
					Name:      req.Name + "/cryptoKeyVersions/1",
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: algorithm,
				},
			}, nil
		},
		GetPublicKeyFunc: func(context.Context, *kmspb.GetPublicKeyRequest, ...interface{}) (*kmspb.PublicKey, error) {
			return &kmspb.PublicKey{Pem: pubPEM, Algorithm: algorithm}, nil
		},
		AsymmetricSignFunc: func(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			hash, digest := crypto.SHA256, req.GetDigest().GetSha256()
			if strings.HasSuffix(algorithm.String(), "_SHA512") {
				hash, digest = crypto.SHA512, req.GetDigest().GetSha512()
			}
			var opts crypto.SignerOpts = hash
			if strings.HasPrefix(algorithm.String(), "RSA_SIGN_PSS_") {
				opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
			}
			signature, err := key.Sign(rand.Reader, digest, opts)
			if err != nil {
				return nil, err
			}
			return &kmspb.AsymmetricSignResponse{Signature: signature}, nil
		},
	}
	b, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)
	signer, err := b.Signer(t.Context(), &types.KeyAttributes{CN: "image-signer", KeyAlgorithm: x509.RSA})
	require.NoError(t, err)
	return signer
}

// TestSigner_SignsAnImageWithItsFixedScheme signs an image with the handle
// of a key version of each scheme and verifies it: the envelope names the
// algorithm the version fixes.
func TestSigner_SignsAnImageWithItsFixedScheme(t *testing.T) {
	const ref = "registry.example.com/team/app:v1"
	tests := map[kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm]types.SignatureAlgorithmName{
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256: types.SigSHA256WithRSA,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512: types.SigSHA512WithRSA,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256:   types.SigSHA256WithRSAPSS,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512:   types.SigSHA512WithRSAPSS,
	}
	for algorithm, want := range tests {
		t.Run(algorithm.String(), func(t *testing.T) {
			key := fixedSchemeSigner(t, algorithm)
			root, certificate := certify(t, key.Public())
			registry := &memoryRegistry{}
			signer, err := image.NewSigner(&image.SignerConfig{
				Signer: key, Certificate: certificate, Chain: []*x509.Certificate{root},
				Registry: registry, Log: discardLog{},
			})
			require.NoError(t, err)
			result, err := signer.SignImage(t.Context(), ref, nil)
			require.NoError(t, err)

			env, err := dsse.Parse(result.Envelope, dsse.PayloadTypeInToto)
			require.NoError(t, err)
			statement, err := dsse.ParseStatement(env.Payload)
			require.NoError(t, err)
			require.EqualValues(t, want, statement.SignatureAlgorithm)

			verifier, err := image.NewVerifier(&image.VerifierConfig[string]{
				Registry: registry, Roots: imageRoot{root}, Purpose: "image-signer", Revocations: imageRoot{root},
			})
			require.NoError(t, err)
			_, err = verifier.VerifyImage(t.Context(), ref)
			require.NoError(t, err)
		})
	}
}

// TestSigner_RawPKCS1KeySignsNoImage checks a version that signs its input
// without a digest's identity: it makes neither RSA signature an envelope has.
func TestSigner_RawPKCS1KeySignsNoImage(t *testing.T) {
	key := fixedSchemeSigner(t, kmspb.CryptoKeyVersion_RSA_SIGN_RAW_PKCS1_2048)
	root, certificate := certify(t, key.Public())
	registry := &memoryRegistry{}
	signer, err := image.NewSigner(&image.SignerConfig{
		Signer: key, Certificate: certificate, Chain: []*x509.Certificate{root},
		Registry: registry, Log: discardLog{},
	})
	require.NoError(t, err)
	_, err = signer.SignImage(t.Context(), "registry.example.com/team/app:v1", nil)
	require.ErrorIs(t, err, dsse.ErrAlgorithm)
	require.Empty(t, registry.attestations)
}
