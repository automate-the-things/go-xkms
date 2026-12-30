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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"log/slog"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// lakHandle is where the tests of this file keep their attestation key.
const lakHandle = tpm2.TPMHandle(0x81010003)

// configuredLAK creates the attestation key config names and returns the
// backend that holds it, its TPM and the attributes of the key as the
// configuration gives them: a handle, and no Name.
func configuredLAK(t *testing.T, config *pkgtpm2.LAKConfig) (*Backend, *pkgtpm2.TPM2, *types.KeyAttributes) {
	t.Helper()
	b := simSigningBackend(t)
	inner, ok := b.tpm.(*pkgtpm2.TPM2)
	require.True(t, ok)
	inner.Config().LAK = config
	_, err := inner.CreateLAK(nil, b.keyBackend, false)
	require.NoError(t, err)
	attrs, err := pkgtpm2.LAKAttributesFromConfig(nil, config)
	require.NoError(t, err)
	require.Empty(t, attrs.TPMAttributes.Name.Buffer, "the configuration names no object")
	return b, inner, attrs
}

func eccLAK() *pkgtpm2.LAKConfig {
	return &pkgtpm2.LAKConfig{
		CN:                 "lak-from-config",
		Handle:             uint32(lakHandle),
		KeyAlgorithm:       x509.ECDSA.String(),
		ECCConfig:          &store.ECCConfig{Curve: "P-256"},
		Hash:               "SHA-256",
		SignatureAlgorithm: x509.ECDSAWithSHA256.String(),
	}
}

func rsaLAK() *pkgtpm2.LAKConfig {
	return &pkgtpm2.LAKConfig{
		CN:                 "lak-from-config",
		Handle:             uint32(lakHandle),
		KeyAlgorithm:       x509.RSA.String(),
		RSAConfig:          &store.RSAConfig{KeySize: 2048},
		Hash:               "SHA-256",
		SignatureAlgorithm: x509.SHA256WithRSA.String(),
	}
}

// TestSigner_RestrictedKeyReplaced keeps the signer of an attestation key that
// is built from the configuration, and has another process put another key at
// its handle: before Sign, after the backend's check, and right before
// TPM2_Sign. Nothing may be signed with the new key. An attestation key signs
// at its handle, also when its attributes name another persistent handle.
func TestSigner_RestrictedKeyReplaced(t *testing.T) {
	const beforeSign = tpm2.TPMCC(1)
	for name, key := range map[string]struct {
		config *pkgtpm2.LAKConfig
		set    func(*types.KeyAttributes)
	}{
		"ECDSA LAK": {eccLAK(), func(*types.KeyAttributes) {}},
		"RSA LAK":   {rsaLAK(), func(*types.KeyAttributes) {}},
		"attestation key": {eccLAK(), func(attrs *types.KeyAttributes) {
			attrs.KeyType = types.KeyTypeAttestation
		}},
		"LAK with another persistent handle": {eccLAK(), func(attrs *types.KeyAttributes) {
			attrs.TPMAttributes.PersistentHandle = lakHandle + 1
		}},
	} {
		for moment, replaceAt := range map[string]tpm2.TPMCC{
			"before Sign":              beforeSign,
			"after the check":          tpm2.TPMCCHash,
			"before the sign command":  tpm2.TPMCCSign,
			"not at all (the control)": 0,
		} {
			t.Run(name+"/"+moment, func(t *testing.T) {
				b, inner, attrs := configuredLAK(t, key.config)
				digest := sha256.Sum256([]byte("payload"))
				signer, err := b.Signer(context.Background(), attrs)
				require.NoError(t, err)
				held, ok := signer.(*tpm2Signer)
				require.True(t, ok)
				key.set(held.attrs)

				replaced := false
				interposed := &interposedTPM{TPM: inner.Transport()}
				interposed.before = func(code tpm2.TPMCC) {
					if replaced || code != replaceAt {
						return
					}
					replaced = true
					putAnotherKey(t, inner.Transport(), lakHandle)
				}
				b.tpm, err = pkgtpm2.NewTPM2(&pkgtpm2.Params{
					Backend:   b.keyBackend,
					Config:    inner.Config(),
					Logger:    slog.Default(),
					Transport: interposed,
				})
				require.NotNil(t, b.tpm, "%v", err)
				t.Cleanup(func() { b.tpm = inner })
				interposed.before(beforeSign)

				sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
				if replaceAt == 0 {
					require.NoError(t, err)
					// The TPM hashes what a restricted key signs.
					signed := sha256.Sum256(digest[:])
					assert.True(t, verifies(signer.Public(), signed[:], sig))
					return
				}
				require.True(t, replaced)
				require.ErrorIs(t, err, backend.ErrKeyNotFound)
				assert.Empty(t, sig, "nothing may be signed with the new key")
			})
		}
	}
}

// TestSigner_RestrictedKeyWithoutAnObject refuses an attestation key whose
// attributes name no handle, and one whose handle is empty.
func TestSigner_RestrictedKeyWithoutAnObject(t *testing.T) {
	b, _, attrs := configuredLAK(t, eccLAK())
	digest := sha256.Sum256([]byte("payload"))
	for name, tpmAttrs := range map[string]*types.TPMAttributes{
		"no TPM attributes": nil,
		"no handle":         {HashAlg: tpm2.TPMAlgSHA256},
		"an empty handle":   {Handle: lakHandle + 1, HashAlg: tpm2.TPMAlgSHA256},
	} {
		t.Run(name, func(t *testing.T) {
			signer, err := b.Signer(context.Background(), attrs)
			require.NoError(t, err)
			held, ok := signer.(*tpm2Signer)
			require.True(t, ok)
			changed := *held.attrs
			changed.TPMAttributes = tpmAttrs
			held.attrs = &changed

			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, ErrKeyNotFound)
			assert.Empty(t, sig)
		})
	}
}
