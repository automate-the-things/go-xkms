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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"log/slog"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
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

// otherDevice is a TPM whose handle lakHandle is the handle own of the
// simulator below it. The simulator is one per process, so two of its handles
// stand for the same handle of two devices. A Name does not cover the handle.
type otherDevice struct {
	transport.TPM
	own    tpm2.TPMHandle
	broken bool // answers no TPM2_Sign
}

var errBrokenDevice = errors.New("the device does not answer")

func (d *otherDevice) Send(input []byte) ([]byte, error) {
	if d.broken && tpm2.TPMCC(binary.BigEndian.Uint32(input[6:10])) == tpm2.TPMCCSign {
		return nil, errBrokenDevice
	}
	if len(input) >= 14 && tpm2.TPMHandle(binary.BigEndian.Uint32(input[10:14])) == lakHandle {
		input = bytes.Clone(input)
		binary.BigEndian.PutUint32(input[10:14], uint32(d.own))
	}
	return d.TPM.Send(input)
}

// TestSigner_RestrictedKeyOfATenantTPM signs with the attestation key of a
// tenant whose TPM is another device than the backend's. Both devices hold a
// key at the same handle, and the one on the tenant's device decides.
func TestSigner_RestrictedKeyOfATenantTPM(t *testing.T) {
	const tenantHandle = lakHandle + 0x10
	digest := sha256.Sum256([]byte("payload"))

	for name, tc := range map[string]struct {
		shown     tpm2.TPMHandle // holds the key the signer shows
		replaceAt tpm2.TPMCC     // the tenant's key is replaced before this command
		refused   bool
		broken    bool // the device fails with its key in place
	}{
		"the tenant's key":                          {shown: tenantHandle},
		"the key of the backend's device":           {shown: lakHandle, refused: true},
		"replaced on the tenant's device":           {shown: tenantHandle, replaceAt: tpm2.TPMCCSign, refused: true},
		"replaced there, before the ticket is made": {shown: tenantHandle, replaceAt: tpm2.TPMCCHash, refused: true},
		"the tenant's device fails":                 {shown: tenantHandle, broken: true},
	} {
		t.Run(name, func(t *testing.T) {
			b, inner, _ := configuredLAK(t, eccLAK())
			tenantLAK := eccLAK()
			tenantLAK.CN, tenantLAK.Handle = "lak-of-the-tenant", uint32(tenantHandle)
			inner.Config().LAK = tenantLAK
			_, err := inner.CreateLAK(nil, b.keyBackend, false)
			require.NoError(t, err)
			// Keys of one template and hierarchy are equal, so the tenant's is
			// replaced by one of its own.
			putAnotherKey(t, inner.Transport(), tenantHandle)

			replaced := false
			device := &interposedTPM{TPM: &otherDevice{TPM: inner.Transport(), own: tenantHandle, broken: tc.broken}}
			device.before = func(code tpm2.TPMCC) {
				if !replaced && tc.replaceAt != 0 && code == tc.replaceAt {
					replaced = true
					putAnotherKey(t, inner.Transport(), tenantHandle, func(pub *tpm2.TPMTPublic) {
						pub.ObjectAttributes.NoDA = !pub.ObjectAttributes.NoDA
					})
				}
			}
			module, err := pkgtpm2.NewTPM2(&pkgtpm2.Params{
				Backend:   b.keyBackend,
				Config:    inner.Config(),
				Logger:    slog.Default(),
				Transport: device,
			})
			tenantTPM, ok := module.(*pkgtpm2.TPM2)
			require.True(t, ok && tenantTPM != nil, "%v", err)
			b.SetScopeProvider(&scopeTPMProvider{tpm: tenantTPM, keys: b.keyBackend, parent: b.srkAttrs})
			t.Cleanup(func() { b.SetScopeProvider(nil) })

			attrs, err := pkgtpm2.LAKAttributesFromConfig(nil, tenantLAK)
			require.NoError(t, err)
			attrs.TenantID = "tenant"
			attrs.TPMAttributes.Handle = lakHandle
			signer := &tpm2Signer{backend: b, attrs: attrs, publicKey: publicKeyAt(t, inner, tc.shown)}
			require.NotEqual(t, publicKeyAt(t, inner, lakHandle), publicKeyAt(t, inner, tenantHandle))

			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.Equal(t, tc.replaceAt != 0, replaced)
			if tc.broken {
				require.ErrorIs(t, err, errBrokenDevice)
				require.NotErrorIs(t, err, backend.ErrKeyNotFound, "the key was not replaced")
				return
			}
			if tc.refused {
				require.ErrorIs(t, err, backend.ErrKeyNotFound)
				assert.Empty(t, sig)
				return
			}
			require.NoError(t, err)
			signed := sha256.Sum256(digest[:])
			assert.True(t, verifies(signer.Public(), signed[:], sig))
		})
	}
}

// publicKeyAt returns the public key of the object at handle.
func publicKeyAt(t *testing.T, tpm *pkgtpm2.TPM2, handle tpm2.TPMHandle) crypto.PublicKey {
	t.Helper()
	_, pub, err := tpm.ReadHandle(handle)
	require.NoError(t, err)
	key, err := tpm.ParsePublicKey(tpm2.Marshal(&pub))
	require.NoError(t, err)
	return key
}

// importAt puts the software key at handle of tpm with the attributes of a
// restricted signing key, and returns the Name of the object. With noDA the
// object is another one, of the same public key.
func importAt(t *testing.T, tpm transport.TPM, key *ecdsa.PrivateKey, handle tpm2.TPMHandle, noDA bool) tpm2.TPM2BName {
	t.Helper()
	owner := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	parent, err := tpm2.CreatePrimary{PrimaryHandle: owner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(tpm)
	require.NoError(t, err)
	defer func() {
		_, err := tpm2.FlushContext{FlushHandle: parent.ObjectHandle}.Execute(tpm)
		require.NoError(t, err)
	}()
	parentAuth := tpm2.AuthHandle{Handle: parent.ObjectHandle, Name: parent.Name, Auth: tpm2.PasswordAuth(nil)}

	size := (key.Curve.Params().BitSize + 7) / 8
	public := tpm2.New2B(tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgECC,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{UserWithAuth: true, Restricted: true, SignEncrypt: true, NoDA: noDA},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: key.X.FillBytes(make([]byte, size))},
			Y: tpm2.TPM2BECCParameter{Buffer: key.Y.FillBytes(make([]byte, size))},
		}),
	})
	private, err := key.Bytes()
	require.NoError(t, err)
	sensitive := tpm2.New2B(tpm2.TPMTSensitive{
		SensitiveType: tpm2.TPMAlgECC,
		Sensitive: tpm2.NewTPMUSensitiveComposite(tpm2.TPMAlgECC,
			&tpm2.TPM2BECCParameter{Buffer: private}),
	})
	imported, err := tpm2.Import{
		ParentHandle: parentAuth,
		ObjectPublic: public,
		Duplicate:    tpm2.TPM2BPrivate{Buffer: tpm2.Marshal(sensitive)},
	}.Execute(tpm)
	require.NoError(t, err)
	loaded, err := tpm2.Load{ParentHandle: parentAuth, InPrivate: imported.OutPrivate, InPublic: public}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             owner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: loaded.ObjectHandle, Name: loaded.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}.Execute(tpm)
	require.NoError(t, err)
	return loaded.Name
}

// TestSigner_RestrictedKeyName keeps one key as two objects that differ only in
// their attributes. The Name in the attributes of the key decides which of
// them signs, and an empty Name takes the one at the handle.
func TestSigner_RestrictedKeyName(t *testing.T) {
	b, inner, attrs := configuredLAK(t, eccLAK())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	live := importAt(t, inner.Transport(), key, lakHandle+1, false)
	other := importAt(t, inner.Transport(), key, lakHandle+2, true)
	require.NotEqual(t, live, other)
	require.Equal(t, publicKeyAt(t, inner, lakHandle+1), publicKeyAt(t, inner, lakHandle+2))
	digest := sha256.Sum256([]byte("payload"))

	for name, tc := range map[string]struct {
		given   tpm2.TPM2BName
		refused bool
	}{
		"the live Name": {given: live},
		"no Name":       {},
		"the Name of the object at another handle": {given: other, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			named, object := *attrs, *attrs.TPMAttributes
			object.Handle, object.Name = lakHandle+1, tc.given
			named.TPMAttributes = &object
			signer := &tpm2Signer{backend: b, attrs: &named, publicKey: &key.PublicKey}

			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			assert.Equal(t, tc.given, object.Name, "the attributes of the caller are not changed")
			if tc.refused {
				require.ErrorIs(t, err, backend.ErrKeyNotFound)
				assert.Empty(t, sig)
				return
			}
			require.NoError(t, err)
			signed := sha256.Sum256(digest[:])
			assert.True(t, verifies(signer.Public(), signed[:], sig))
		})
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
