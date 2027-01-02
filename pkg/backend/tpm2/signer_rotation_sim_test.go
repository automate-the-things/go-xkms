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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_RefusesAReplacedKey replaces the key after its signer was
// resolved and before the signer loads it, as a rotation in another goroutine
// can. The signer shows the old public key, so it must not sign with the new
// key. A signer resolved afterwards signs.
func TestSigner_RefusesAReplacedKey(t *testing.T) {
	tests := map[string]func() *types.KeyAttributes{
		"ECDSA": func() *types.KeyAttributes {
			return &types.KeyAttributes{
				CN:            "replaced-ecdsa",
				KeyAlgorithm:  x509.ECDSA,
				KeyType:       types.KeyTypeSigning,
				StoreType:     types.StoreTPM2,
				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			}
		},
		"RSA": func() *types.KeyAttributes {
			return &types.KeyAttributes{
				CN:            "replaced-rsa",
				KeyAlgorithm:  x509.RSA,
				KeyType:       types.KeyTypeSigning,
				StoreType:     types.StoreTPM2,
				Hash:          crypto.SHA256,
				RSAAttributes: &types.RSAAttributes{KeySize: 2048},
			}
		},
		"persistent handle": func() *types.KeyAttributes {
			return persistentKeyAttrs("replaced-persistent", tpm2.TPMHandle(0x81000120))
		},
	}
	for name, attrs := range tests {
		t.Run(name, func(t *testing.T) {
			b := simSigningBackend(t)
			ctx := context.Background()
			digest := sha256.Sum256([]byte("payload"))

			_, err := b.GenerateKey(ctx, attrs())
			require.NoError(t, err)
			stale, err := b.Signer(ctx, attrs())
			require.NoError(t, err)
			sig, err := stale.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err, "the signer must sign while its key is there")
			require.True(t, verifies(stale.Public(), digest[:], sig))

			require.NoError(t, b.DeleteKey(ctx, attrs()))
			_, err = b.GenerateKey(ctx, attrs())
			require.NoError(t, err)

			sig, err = stale.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, backend.ErrKeyNotFound)
			assert.Empty(t, sig, "nothing may be signed with the new key")

			fresh, err := b.Signer(ctx, attrs())
			require.NoError(t, err)
			sig, err = fresh.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			assert.True(t, verifies(fresh.Public(), digest[:], sig))
			assert.False(t, verifies(stale.Public(), digest[:], sig), "the key must have been replaced")
		})
	}
}

// interposedTPM passes commands on to a TPM and calls before with the command
// code of each.
// lockWait is how long a command of a signer's key check may take. It is far
// more than the command needs on a busy machine.
const lockWait = 20 * time.Second

// errLockWait is the answer of impatientTPM to a command that took longer.
var errLockWait = errors.New("the command waited for the TPM's operation lock")

// impatientTPM is a TPM whose ParsePublicKey gives up after lockWait. A call
// made while the caller's own operation holds the lock then fails that
// operation, which frees the lock, and does not stop the whole test binary.
type impatientTPM struct {
	pkgtpm2.TrustedPlatformModule
}

func (i *impatientTPM) ParsePublicKey(public []byte) (crypto.PublicKey, error) {
	type result struct {
		key crypto.PublicKey
		err error
	}
	done := make(chan result, 1)
	go func() {
		key, err := i.TrustedPlatformModule.ParsePublicKey(public)
		done <- result{key, err}
	}()
	select {
	case r := <-done:
		return r.key, r.err
	case <-time.After(lockWait):
		return nil, errLockWait
	}
}

// TestSigner_ChecksItsKeyWithoutTheOperationLock signs more than once with a
// signer that is kept. The TPM asks for the key while it holds the lock of the
// signature, so a key check that takes the lock never ends.
func TestSigner_ChecksItsKeyWithoutTheOperationLock(t *testing.T) {
	key := func(cn string, set func(*types.KeyAttributes)) *types.KeyAttributes {
		attrs := &types.KeyAttributes{
			CN:        cn,
			KeyType:   types.KeyTypeSigning,
			StoreType: types.StoreTPM2,
			Hash:      crypto.SHA256,
		}
		set(attrs)
		return attrs
	}
	for name, attrs := range map[string]*types.KeyAttributes{
		"ECDSA P-256": key("kept-p256", func(attrs *types.KeyAttributes) {
			attrs.KeyAlgorithm = x509.ECDSA
			attrs.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()}
		}),
		"ECDSA P-384": key("kept-p384", func(attrs *types.KeyAttributes) {
			attrs.KeyAlgorithm = x509.ECDSA
			attrs.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P384()}
		}),
		"RSA": key("kept-rsa", func(attrs *types.KeyAttributes) {
			attrs.KeyAlgorithm = x509.RSA
			attrs.RSAAttributes = &types.RSAAttributes{KeySize: 2048}
		}),
		"persistent handle": persistentKeyAttrs("kept-persistent", tpm2.TPMHandle(0x81000122)),
	} {
		t.Run(name, func(t *testing.T) {
			b := simSigningBackend(t)
			ctx := context.Background()
			digest := sha256.Sum256([]byte("payload"))
			_, err := b.GenerateKey(ctx, attrs)
			require.NoError(t, err)
			signer, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			inner := b.tpm
			b.tpm = &impatientTPM{TrustedPlatformModule: inner}
			t.Cleanup(func() { b.tpm = inner })

			for range 2 {
				sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
				require.NoError(t, err)
				assert.True(t, verifies(signer.Public(), digest[:], sig))
			}
		})
	}
}

type interposedTPM struct {
	transport.TPM
	before func(code tpm2.TPMCC)
}

func (i *interposedTPM) Send(input []byte) ([]byte, error) {
	i.before(tpm2.TPMCC(binary.BigEndian.Uint32(input[6:10])))
	return i.TPM.Send(input)
}

// putAnotherKey evicts the key at handle and puts another of the same template,
// as change leaves it, there, as another process on the machine can.
func putAnotherKey(t *testing.T, tpm transport.TPM, handle tpm2.TPMHandle, change ...func(*tpm2.TPMTPublic)) {
	t.Helper()
	held, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(tpm)
	require.NoError(t, err)
	template, err := held.OutPublic.Contents()
	require.NoError(t, err)
	for _, apply := range change {
		apply(template)
	}
	owner := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	made, err := tpm2.CreatePrimary{PrimaryHandle: owner, InPublic: tpm2.New2B(*template)}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             owner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: handle, Name: held.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             owner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: made.ObjectHandle, Name: made.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.FlushContext{FlushHandle: made.ObjectHandle}.Execute(tpm)
	require.NoError(t, err)
}

// TestSigner_PersistentKeyReplacedDuringSign has another process replace the
// key at the persistent handle while Sign runs: after the backend checked the
// object, and after the last read of it, right before TPM2_Sign. Nothing may
// be signed with the new key. A key without a policy has an empty password for
// its authorization, which any key without a policy accepts. An IDevID signs at
// its persistent handle, or without one at the handle it was read from.
func TestSigner_PersistentKeyReplacedDuringSign(t *testing.T) {
	ecdsaKey := func(*types.KeyAttributes) {}
	rsaKey := func(attrs *types.KeyAttributes) {
		attrs.KeyAlgorithm, attrs.ECCAttributes = x509.RSA, nil
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: 2048}
	}
	idevid := func(attrs *types.KeyAttributes) { attrs.KeyType = types.KeyTypeIDevID }
	for name, key := range map[string]struct {
		set      func(*types.KeyAttributes)
		noPolicy bool
		readFrom bool
	}{
		"ECDSA":                     {ecdsaKey, false, false},
		"ECDSA without a policy":    {ecdsaKey, true, false},
		"RSA":                       {rsaKey, false, false},
		"RSA without a policy":      {rsaKey, true, false},
		"ECDSA IDevID":              {idevid, true, false},
		"RSA IDevID":                {func(attrs *types.KeyAttributes) { rsaKey(attrs); idevid(attrs) }, true, false},
		"IDevID read from a handle": {idevid, true, true},
	} {
		for moment, replaceAt := range map[string]tpm2.TPMCC{
			"after the check":          tpm2.TPMCCReadPublic,
			"before the sign command":  tpm2.TPMCCSign,
			"not at all (the control)": 0,
		} {
			t.Run(name+"/"+moment, func(t *testing.T) {
				b := simSigningBackend(t)
				ctx := context.Background()
				digest := sha256.Sum256([]byte("payload"))
				handle := tpm2.TPMHandle(0x81000121)
				attrs := persistentKeyAttrs("replaced-while-signing", handle)
				key.set(attrs)
				_, err := b.GenerateKey(ctx, attrs)
				require.NoError(t, err)
				inner, ok := b.tpm.(*pkgtpm2.TPM2)
				require.True(t, ok)
				if key.noPolicy {
					putAnotherKey(t, inner.Transport(), handle, func(public *tpm2.TPMTPublic) {
						public.AuthPolicy = tpm2.TPM2BDigest{}
						public.ObjectAttributes.UserWithAuth = true
					})
					// GenerateKey put the Name of the object it made here.
					attrs.TPMAttributes.Name = tpm2.TPM2BName{}
				}
				signer, err := b.Signer(ctx, attrs)
				require.NoError(t, err)
				held, ok := signer.(*tpm2Signer)
				require.True(t, ok)
				if key.noPolicy {
					held.attrs.TPMPolicy = ""
				}
				if key.readFrom {
					held.attrs.TPMAttributes = &types.TPMAttributes{Handle: handle}
				}
				reads, replaced := 0, false
				interposed := &interposedTPM{TPM: inner.Transport()}
				interposed.before = func(code tpm2.TPMCC) {
					if code == tpm2.TPMCCReadPublic {
						reads++
					}
					// The first read is the backend's check.
					if replaced || code != replaceAt || (code == tpm2.TPMCCReadPublic && reads < 2) {
						return
					}
					replaced = true
					putAnotherKey(t, inner.Transport(), handle)
				}
				b.tpm, err = pkgtpm2.NewTPM2(&pkgtpm2.Params{
					Backend:   b.keyBackend,
					Config:    inner.Config(),
					Logger:    slog.Default(),
					Transport: interposed,
				})
				require.NotNil(t, b.tpm, "%v", err)
				t.Cleanup(func() { b.tpm = inner })
				reads = 0

				sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
				if replaceAt == 0 {
					require.NoError(t, err)
					assert.True(t, verifies(signer.Public(), digest[:], sig))
					return
				}
				require.True(t, replaced)
				require.ErrorIs(t, err, backend.ErrKeyNotFound)
				assert.Empty(t, sig, "nothing may be signed with the new key")
			})
		}
	}
}

// verifies reports whether sig is pub's signature of digest.
func verifies(pub crypto.PublicKey, digest, sig []byte) bool {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, digest, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, sig) == nil
	}
	return false
}
