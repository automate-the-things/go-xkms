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
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// signWithSystemKey signs a fixed digest through signer.
func signWithSystemKey(signer crypto.Signer) ([]byte, []byte, error) {
	digest := sha256.Sum256([]byte("attestation result"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	return digest[:], sig, err
}

// TestSystemKeySigner_SignsWithTheCurrentVersion proves the signer signs
// with the key's current version, in the named or the default backend, and
// that Public follows a rotation.
func TestSystemKeySigner_SignsWithTheCurrentVersion(t *testing.T) {
	svc := admissionService(t)
	genKey(t, svc, "", "results", "ecdsa", 0)
	for _, backendName := range []string{"software", ""} {
		signer, err := svc.SystemKeySigner(context.Background(), backendName, "results")
		require.NoError(t, err, "backend %q", backendName)
		digest, sig, err := signWithSystemKey(signer)
		require.NoError(t, err)
		pub, ok := signer.Public().(*ecdsa.PublicKey)
		require.True(t, ok)
		assert.True(t, ecdsa.VerifyASN1(pub, digest, sig), "backend %q", backendName)
	}

	signer, err := svc.SystemKeySigner(context.Background(), "software", "results")
	require.NoError(t, err)
	before := signer.Public().(*ecdsa.PublicKey)
	_, err = svc.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "results"})
	require.NoError(t, err)
	after := signer.Public().(*ecdsa.PublicKey)
	assert.False(t, before.Equal(after), "Public must follow the rotation")
	digest, sig, err := signWithSystemKey(signer)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(after, digest, sig))
}

// TestSystemKeySigner_AdmitsEverySignature proves a key disabled, revoked
// or under a policy refusing signing after the signer was made signs
// nothing more.
func TestSystemKeySigner_AdmitsEverySignature(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		change func(t *testing.T, svc *XKMSService)
		check  func(t *testing.T, err error)
	}{
		"revoked": {
			change: func(t *testing.T, svc *XKMSService) {
				_, err := svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "results", Reason: "compromised"})
				require.NoError(t, err)
			},
			check: func(t *testing.T, err error) {
				var unavailable *keypolicy.KeyUnavailableError
				require.ErrorAs(t, err, &unavailable)
				assert.Equal(t, keypolicy.StatusRevoked, unavailable.Status)
			},
		},
		"disabled": {
			change: func(t *testing.T, svc *XKMSService) {
				_, err := svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: "software", KeyID: "results", Status: transport.KeyStatusDisabled})
				require.NoError(t, err)
			},
			check: func(t *testing.T, err error) {
				var unavailable *keypolicy.KeyUnavailableError
				require.ErrorAs(t, err, &unavailable)
				assert.Equal(t, keypolicy.StatusDisabled, unavailable.Status)
			},
		},
		"policy refuses signing": {
			change: func(t *testing.T, svc *XKMSService) {
				setPolicy(t, svc, "results", transport.KeyUsageVerify)
			},
			check: func(t *testing.T, err error) {
				var denied *keypolicy.PolicyDeniedError
				require.ErrorAs(t, err, &denied)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc := admissionService(t)
			genKey(t, svc, "", "results", "ecdsa", 0)
			signer, err := svc.SystemKeySigner(ctx, "software", "results")
			require.NoError(t, err)
			_, _, err = signWithSystemKey(signer)
			require.NoError(t, err)

			tc.change(t, svc)
			_, sig, err := signWithSystemKey(signer)
			tc.check(t, err)
			assert.Nil(t, sig)
		})
	}
}

// TestSystemKeySigner_ResolvesOnlyASystemKey proves an absent key, or a
// tenant's key of the same name, gives no signer.
func TestSystemKeySigner_ResolvesOnlyASystemKey(t *testing.T) {
	svc := admissionService(t)
	_, err := svc.SystemKeySigner(context.Background(), "software", "results")
	require.ErrorIs(t, err, ErrKeyNotFound)

	genKey(t, svc, "tenant-a", "results", "ecdsa", 0)
	_, err = svc.SystemKeySigner(context.Background(), "software", "results")
	require.ErrorIs(t, err, ErrKeyNotFound)

	_, err = svc.SystemKeySigner(context.Background(), "no-such-backend", "results")
	require.ErrorIs(t, err, ErrBackendNotFound)
}
