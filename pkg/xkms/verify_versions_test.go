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

package xkms

import (
	"context"
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// versionedVerifier is a backend whose key versions each verify with the key
// the version names, except that fault, when set, answers for version faulty.
type versionedVerifier struct {
	opaqueBackend
	faulty string
	fault  error
}

type versionedProvider struct {
	types.KeyProvider
	backend versionedVerifier
}

func (b versionedVerifier) KeyProvider() types.KeyProvider {
	return versionedProvider{KeyProvider: b.opaqueBackend.KeyProvider(), backend: b}
}

func (p versionedProvider) Verify(attrs *types.KeyAttributes, message, signature []byte) error {
	if p.backend.fault != nil && attrs.CN == p.backend.faulty {
		return p.backend.fault
	}
	return p.KeyProvider.(interface {
		Verify(*types.KeyAttributes, []byte, []byte) error
	}).Verify(attrs, message, signature)
}

// TestVerifyKID_MLDSA_TrialOverVersions: the package-level Verify goes on to an
// older version after a mismatch only. A newest version that denies the
// verification ends the call, though an older one signed the message.
func TestVerifyKID_MLDSA_TrialOverVersions(t *testing.T) {
	e, _ := peMLDSA(t)
	ctx := context.Background()
	const kid = "quantum:signing::pq"
	message := []byte("the whole message")
	signed, err := e.svc.Sign(ctx, &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: message})
	require.NoError(t, err)
	// The service does not rotate an ML-DSA key: the second version is made on
	// the provider and recorded here.
	second := pqAttrs()
	second.CN = keyversion.Name("pq", 2)
	_, err = e.svc.backends["quantum"].KeyProvider().GenerateKey(ctx, second)
	require.NoError(t, err)
	record := keyversion.Implicit("pq", "quantum")
	record.AddCurrent(2, time.Now().UTC(), "")
	require.NoError(t, e.svc.KeyVersionStore().Put(ctx, "", record))

	held := versionedVerifier{opaqueBackend: opaqueBackend{Backend: e.svc.backends["quantum"]}, faulty: keyversion.Name("pq", 2)}
	e.svc.backends["quantum"] = held
	require.NoError(t, Verify(ctx, kid, message, signed.Signature, nil), "the newest version answers a mismatch")
	require.ErrorIs(t, Verify(ctx, kid, []byte("another message"), signed.Signature, nil), backend.ErrSignatureInvalid)

	rec := &audittest.Recorder{}
	e.svc.SetKeyUseAuditLogger(rec)
	held.fault = errors.New("the key does not permit verification")
	e.svc.backends["quantum"] = held
	err = Verify(ctx, kid, message, signed.Signature, nil)
	require.ErrorIs(t, err, held.fault)
	require.NotErrorIs(t, err, backend.ErrSignatureInvalid)
	events := keyUseEvents(rec, "pq")
	require.Len(t, events, 1)
	assert.Equal(t, "2", events[0].Details["version"], "the event names the version that was tried")
}

// faultyVersionCipher is a backend that cannot give the cipher of one version.
type faultyVersionCipher struct {
	Backend
	faulty string
	fault  error
}

type faultyCipherProvider struct {
	types.SymmetricKeyProvider
	backend faultyVersionCipher
}

func (b faultyVersionCipher) KeyProvider() types.KeyProvider {
	return faultyCipherProvider{SymmetricKeyProvider: b.Backend.KeyProvider().(types.SymmetricKeyProvider), backend: b}
}

func (p faultyCipherProvider) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	if attrs.CN == p.backend.faulty {
		return nil, p.backend.fault
	}
	return p.SymmetricKeyProvider.SymmetricEncrypter(ctx, attrs)
}

// TestDecryptKID_TrialOverVersions: an authenticated decrypt still goes on to
// an older version after any failure of a newer one, its tag check deciding.
func TestDecryptKID_TrialOverVersions(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	const kid = "software:::aead"
	sealed, err := Encrypt(ctx, kid, []byte("the plaintext"), nil)
	require.NoError(t, err)
	require.Equal(t, uint32(2), rotate(t, svc, "", "aead"))

	plaintext, err := Decrypt(ctx, kid, sealed, nil)
	require.NoError(t, err, "the newest version fails the tag check")
	assert.Equal(t, []byte("the plaintext"), plaintext)

	svc.backends["software"] = faultyVersionCipher{Backend: svc.backends["software"], faulty: keyversion.Name("aead", 2), fault: errors.New("the key store does not answer")}
	plaintext, err = Decrypt(ctx, kid, sealed, nil)
	require.NoError(t, err, "the newest version does not load")
	assert.Equal(t, []byte("the plaintext"), plaintext)
}

// faultyVersionBackend cannot load the key of one version.
type faultyVersionBackend struct {
	Backend
	faulty string
	fault  error
}

func (b faultyVersionBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs.CN == b.faulty {
		return nil, b.fault
	}
	return b.Backend.GetKey(ctx, attrs)
}

// TestVerifyKID_ClassicalTrialOverVersions: the same for the keys verified in
// this process. An older signature verifies after the newest version's
// mismatch, a failed integrity check of the version that signed is reported,
// and a version whose key does not load ends the call.
func TestVerifyKID_ClassicalTrialOverVersions(t *testing.T) {
	ctx := context.Background()
	message, other := []byte("the message"), []byte("another message")
	for algorithm, size := range map[string]int{"rsa": 2048, "ecdsa": 0, "ed25519": 0} {
		t.Run(algorithm, func(t *testing.T) {
			svc := setupDeriveService(t)
			genKey(t, svc, "", "signer", algorithm, size)
			const kid = "software:::signer"
			_, err := Sign(ctx, kid, other, &SignOptions{BlobCN: "blob"})
			require.NoError(t, err)
			sig, err := Sign(ctx, kid, message, nil)
			require.NoError(t, err)
			require.Equal(t, uint32(2), rotate(t, svc, "", "signer"))

			require.NoError(t, Verify(ctx, kid, message, sig, nil))
			require.ErrorIs(t, Verify(ctx, kid, other, sig, nil), backend.ErrSignatureInvalid)
			err = Verify(ctx, kid, message, sig, &types.VerifyOpts{BlobCN: "blob", IntegrityCheck: true, KeyAttributes: &types.KeyAttributes{CN: "signer"}})
			require.ErrorIs(t, err, types.ErrIntegrityCheckFailed)
			require.NotErrorIs(t, err, backend.ErrSignatureInvalid)

			fault := errors.New("the key store does not answer")
			svc.backends["software"] = faultyVersionBackend{Backend: svc.backends["software"], faulty: keyversion.Name("signer", 2), fault: fault}
			require.ErrorIs(t, Verify(ctx, kid, message, sig, nil), fault)
		})
	}
}
