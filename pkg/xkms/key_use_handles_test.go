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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyHandles_EveryUseIsGated pins that a Signer or Decrypter handle the
// package helpers return audits each operation when it runs: a handle
// obtained while the sink worked is refused once the sink fails or is
// removed, and a recorded use names the key.
func TestKeyHandles_EveryUseIsGated(t *testing.T) {
	software, _ := setupExtendedService(t)
	ctx := context.Background()
	svc, err := Get()
	require.NoError(t, err)

	attrs := &types.KeyAttributes{CN: "handle-key"}
	_, err = software.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	digest := sha256.Sum256([]byte("data"))

	handles := map[string]func() (crypto.Signer, crypto.Decrypter){
		"attrs": func() (crypto.Signer, crypto.Decrypter) {
			s, err := Signer(ctx, attrs)
			require.NoError(t, err)
			d, err := Decrypter(ctx, attrs)
			require.NoError(t, err)
			return s, d
		},
		"by id": func() (crypto.Signer, crypto.Decrypter) {
			s, err := SignerByID(ctx, "handle-key")
			require.NoError(t, err)
			d, err := DecrypterByID(ctx, "handle-key")
			require.NoError(t, err)
			return s, d
		},
	}
	for name, get := range handles {
		t.Run(name, func(t *testing.T) {
			svc.SetKeyUseAuditLogger(rec)
			signer, decrypter := get()
			ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, decrypter.Public().(*rsa.PublicKey), []byte("secret"), nil)
			require.NoError(t, err)
			oaep := &rsa.OAEPOptions{Hash: crypto.SHA256}

			before := len(keyUseEvents(rec, "handle-key"))
			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			require.NoError(t, rsa.VerifyPKCS1v15(signer.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], sig))
			plaintext, err := decrypter.Decrypt(rand.Reader, ciphertext, oaep)
			require.NoError(t, err)
			assert.Equal(t, []byte("secret"), plaintext)
			events := keyUseEvents(rec, "handle-key")[before:]
			require.Len(t, events, 2, "one event per use through a handle")
			for _, ev := range events {
				assert.Equal(t, audit.OutcomeAllow, ev.Outcome)
			}

			sinkErr := errors.New("audit chain unavailable")
			svc.SetKeyUseAuditLogger(&audittest.Failing{Err: sinkErr})
			_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, sinkErr)
			_, err = decrypter.Decrypt(rand.Reader, ciphertext, oaep)
			require.ErrorIs(t, err, sinkErr)

			svc.SetKeyUseAuditLogger(nil)
			_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
			_, err = decrypter.Decrypt(rand.Reader, ciphertext, oaep)
			require.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
		})
	}
}

// TestKeyHandles_PasswordProtectedKey pins that a handle keeps the password
// it was obtained with: each use reopens the key's selected version, whose
// stored record holds no password, so the handle carries the caller's.
func TestKeyHandles_PasswordProtectedKey(t *testing.T) {
	// The real software backend stores the key as password-protected
	// PKCS#8: its listing carries no password, and every reopen needs it.
	ctx := context.Background()
	svc := admissionService(t)
	software, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	password, err := types.NewPasswordFromString("handle-key-password")
	require.NoError(t, err)
	attrs := &types.KeyAttributes{
		CN: "password-handle-key", KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.RSA,
		StoreType: types.StoreSoftware, RSAAttributes: &types.RSAAttributes{KeySize: 2048}, Password: password,
	}
	_, err = software.GenerateRSA(ctx, attrs)
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	// Without the password the key cannot be opened: the backend checks it.
	noPassword := *attrs
	noPassword.Password = nil
	if bare, err := Signer(ctx, &noPassword); err == nil {
		digest := sha256.Sum256([]byte("data"))
		_, err = bare.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.Error(t, err, "the key opens only with its password")
	}
	rec = &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	signer, err := Signer(ctx, attrs)
	require.NoError(t, err)
	decrypter, err := Decrypter(ctx, attrs)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("data"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "the signer opens the key with the caller's password")
	require.NoError(t, rsa.VerifyPKCS1v15(signer.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], sig))
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, decrypter.Public().(*rsa.PublicKey), []byte("secret"), nil)
	require.NoError(t, err)
	plaintext, err := decrypter.Decrypt(rand.Reader, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
	require.NoError(t, err, "the decrypter opens the key with the caller's password")
	assert.Equal(t, []byte("secret"), plaintext)
	assert.Len(t, keyUseEvents(rec, "password-handle-key"), 2)
}

// TestKeyHandles_StaleHandleSpendsNothing pins that a handle whose key was
// rotated after it was obtained is refused inside the decision, before the
// replacement version is charged or an allow recorded for it.
func TestKeyHandles_StaleHandleSpendsNothing(t *testing.T) {
	svc := admissionService(t)
	ctx := context.Background()
	genKey(t, svc, "", "stale-handle", "rsa", 2048)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	k, err := svc.resolveKey(ctx, b, "software", "stale-handle")
	require.NoError(t, err)
	cur, err := k.current()
	require.NoError(t, err)
	attrs := *cur.attrs
	signer, err := Signer(ctx, &attrs)
	require.NoError(t, err)
	decrypter, err := Decrypter(ctx, &attrs)
	require.NoError(t, err)
	rotate(t, svc, "", "stale-handle")
	before := len(keyUseEvents(rec, "stale-handle"))
	usesOf := func() uint64 {
		r, _, err := svc.KeyPolicyStore().Load(ctx, k.tenant, "software", "stale-handle")
		require.NoError(t, err)
		return r.Usage.Uses
	}
	usesBefore := usesOf()

	digest := sha256.Sum256([]byte("data"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.ErrorIs(t, err, errKeyHandleKeyChanged)
	_, err = decrypter.Decrypt(rand.Reader, []byte("ciphertext"), &rsa.OAEPOptions{Hash: crypto.SHA256})
	require.ErrorIs(t, err, errKeyHandleKeyChanged)
	events := keyUseEvents(rec, "stale-handle")[before:]
	require.Len(t, events, 2, "each refused handle use is recorded once")
	for _, ev := range events {
		assert.Equal(t, audit.OutcomeDeny, ev.Outcome, "no use of the replacement version was allowed")
		assert.Equal(t, KeyUseReasonVersionUnavailable, ev.Details["reason"])
	}
	assert.Equal(t, usesBefore, usesOf(), "the replacement key's counters are unchanged")
}

// opaquePublicKey stands in for a provider's public-key type x509 cannot
// encode, as an ML-DSA key is.
type opaquePublicKey struct{ raw []byte }

// TestKeyHandles_PinProviderPublicKeyTypes pins that a handle accepts the
// public-key representations supported signers return -- raw group-key
// bytes and types x509 cannot encode -- and still tells a different key
// apart.
func TestKeyHandles_PinProviderPublicKeyTypes(t *testing.T) {
	for name, tc := range map[string]struct{ pub, other crypto.PublicKey }{
		"raw bytes":  {[]byte{1, 2, 3}, []byte{1, 2, 4}},
		"opaque key": {&opaquePublicKey{raw: []byte{1, 2, 3}}, &opaquePublicKey{raw: []byte{9}}},
	} {
		t.Run(name, func(t *testing.T) {
			h, err := newGatedKeyHandle(context.Background(), nil, &types.KeyAttributes{CN: "k"}, tc.pub)
			require.NoError(t, err)
			assert.True(t, h.samePublic(tc.pub))
			assert.False(t, h.samePublic(tc.other))
			assert.Equal(t, tc.pub, h.Public())
		})
	}
	_, err := newGatedKeyHandle(context.Background(), nil, &types.KeyAttributes{CN: "k"}, nil)
	require.Error(t, err, "a key with no public half is not pinned")

	// An ML-DSA key's exported bytes are copied on acquisition and from
	// Public: changing either copy leaves the pin intact.
	provided := &quantum.MLDSAPublicKey{Algorithm: "ML-DSA-65", Key: []byte{1, 2, 3}}
	h, err := newGatedKeyHandle(context.Background(), nil, &types.KeyAttributes{CN: "k"}, provided)
	require.NoError(t, err)
	provided.Key[0] = 9
	provided.Algorithm = "ML-DSA-44"
	got, ok := h.Public().(*quantum.MLDSAPublicKey)
	require.True(t, ok)
	got.Key[1] = 9
	got.Algorithm = "ML-DSA-87"
	same := &quantum.MLDSAPublicKey{Algorithm: "ML-DSA-65", Key: []byte{1, 2, 3}}
	assert.True(t, h.samePublic(same), "the pin is unchanged by mutating the provider's value or Public's result")
	assert.False(t, h.samePublic(provided))
	assert.False(t, h.samePublic(got))
}
