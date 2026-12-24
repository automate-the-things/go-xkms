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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// publicOnlySigner is a source key whose backend reports pub as its public
// key. It signs nothing: CopyKey's size check only reads Public().
type publicOnlySigner struct{ pub crypto.PublicKey }

func (s publicOnlySigner) Public() crypto.PublicKey { return s.pub }
func (s publicOnlySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("publicOnlySigner does not sign")
}

// rsaPublicOfBits returns an RSA public value whose modulus is exactly bits
// long. It is not a usable key; it stands in for one where only the size of
// the modulus is checked, so the weak-key cases need no rsa.GenerateKey,
// which refuses a 1024-bit key under GODEBUG=fips140=only.
func rsaPublicOfBits(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(1))
	return &rsa.PublicKey{N: n, E: 65537}
}

// copyRSASource sets up a source backend holding key under "rsa-key", listed
// as an RSA key of listedBits (0: the listing carries no size), and returns
// the service and the destination provider.
func copyRSASource(t *testing.T, key crypto.PrivateKey, listedBits int) (*XKMSService, *boostIEKeyProvider) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)

	srcKP := newBoostIEKeyProvider()
	srcStore := newMockKeyStore("pkcs11")
	srcStore.backend = srcKP

	dstKP := newBoostIEKeyProvider()
	dstStore := newMockKeyStore("software")
	dstStore.backend = dstKP

	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"pkcs11":   srcStore,
			"software": dstStore,
		},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)

	attrs := &types.KeyAttributes{
		CN:            "rsa-key",
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: listedBits},
		Exportable:    true,
	}
	srcStore.keys[attrs.CN] = key
	srcStore.keyAttrs[attrs.CN] = attrs
	srcKP.keys[attrs.CN] = key
	srcKP.keyAttrs[attrs.CN] = attrs
	return svc, dstKP
}

// copyRSASourceWithUnknownSize sets up a source RSA key of the given modulus
// whose stored attributes carry a size of 0, the way several backends list a
// key whose size they do not record.
func copyRSASourceWithUnknownSize(t *testing.T, bits int) (*XKMSService, *boostIEKeyProvider) {
	t.Helper()
	if bits < types.RSAKeySize2048 {
		return copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(bits)}, 0)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return copyRSASource(t, key, 0)
}

func copyRSAKeyRequest() *transport.CopyKeyRequest {
	return &transport.CopyKeyRequest{
		SourceBackend: "pkcs11",
		SourceKeyID:   "rsa-key",
		DestBackend:   "software",
		DestKeyID:     "rsa-key-copy",
	}
}

// requireRSASizeRefusal asserts err is a client-facing validation error that
// still carries the typed RSA size error naming bits.
func requireRSASizeRefusal(t *testing.T, err error, bits int) {
	t.Helper()
	require.Error(t, err)
	var validation *ErrValidation
	require.ErrorAs(t, err, &validation, "unexpected error: %v", err)
	assert.True(t, errors.Is(err, ErrInvalidKeyAttributes))
	var sizeErr *types.RSAKeySizeError
	require.ErrorAs(t, err, &sizeErr, "the typed RSA size error must stay in the chain: %v", err)
	assert.Equal(t, bits, sizeErr.Requested)
}

// TestCopyKeyRefusesSubFloorRSASourceWithUnknownSize proves CopyKey checks
// the source key's real RSA modulus when its stored size is 0: a 1024-bit key
// listed without a size is refused like one listed as 1024 bits, before the
// destination receives anything (go-xkms#2510).
func TestCopyKeyRefusesSubFloorRSASourceWithUnknownSize(t *testing.T) {
	svc, dstKP := copyRSASourceWithUnknownSize(t, 1024)

	_, err := svc.CopyKey(context.Background(), copyRSAKeyRequest())
	requireRSASizeRefusal(t, err, 1024)

	_, imported := dstKP.importedKeys["rsa-key-copy"]
	assert.False(t, imported,
		"the destination must never receive an import of a source key below the RSA floor")
}

// TestCopyKeyRefusesSubFloorRSASourceListedAtDefault proves a listed size is
// not taken as the measured one: the software backend lists every RSA key as
// 2048 bits, so a 1024-bit key listed that way is still refused.
func TestCopyKeyRefusesSubFloorRSASourceListedAtDefault(t *testing.T) {
	svc, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(1024)}, types.RSAKeySize2048)

	_, err := svc.CopyKey(context.Background(), copyRSAKeyRequest())
	requireRSASizeRefusal(t, err, 1024)
	assert.Empty(t, dstKP.importedKeys)
}

// TestCopyKeyCopiesFloorRSASourceBetweenSoftwareBackends proves a source at
// the RSA floor is really copied: between two independent software backends,
// under a wrapping algorithm that can carry an RSA private key, the
// destination holds the source's modulus and is told its measured size.
func TestCopyKeyCopiesFloorRSASourceBetweenSoftwareBackends(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	newSoftware := func() Backend {
		provider, err := factory(map[string]interface{}{"key_dir": "memory"})
		require.NoError(t, err)
		b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
		require.NoError(t, err)
		return b
	}
	srcB, dstB := newSoftware(), newSoftware()
	// The software backend lists every RSA key at 2048 bits, so only the
	// attributes ImportKey receives show the size CopyKey measured.
	recorder := &importRecorder{ImportBackend: dstB.KeyProvider().(backend.ImportBackend)}
	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{"pkcs11": srcB, "software": &importRecordingBackend{Backend: dstB, recorder: recorder}},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	ctx := context.Background()

	srcPriv, err := srcB.GenerateRSA(ctx, &types.KeyAttributes{
		CN:            "rsa-key",
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: types.RSAKeySize3072},
		Exportable:    true,
	})
	require.NoError(t, err)

	req := copyRSAKeyRequest()
	req.Algorithm = copyWrapAlgorithm
	resp, err := svc.CopyKey(ctx, req)
	require.NoError(t, err)
	assert.True(t, resp.Success)

	dstKeys, err := dstB.ListKeys(ctx)
	require.NoError(t, err)
	var dstAttrs *types.KeyAttributes
	for _, a := range dstKeys {
		if a != nil && a.CN == "rsa-key-copy" {
			dstAttrs = a
		}
	}
	require.NotNil(t, dstAttrs, "the destination must hold the copy")
	require.NotNil(t, recorder.imported, "the destination must be asked to import")
	require.NotNil(t, recorder.imported.RSAAttributes)
	assert.Equal(t, types.RSAKeySize3072, recorder.imported.RSAAttributes.KeySize,
		"the destination must be told the source's measured size, not the size it is listed at")
	dstPriv, err := dstB.GetKey(ctx, dstAttrs)
	require.NoError(t, err)
	assert.Equal(t, rsaPublicOf(t, srcPriv).N, rsaPublicOf(t, dstPriv).N,
		"the destination must hold the source's key material")
}

// importRecorder is a destination key provider that records the attributes
// ImportKey receives.
type importRecorder struct {
	backend.ImportBackend
	imported *types.KeyAttributes
}

func (r *importRecorder) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	r.imported = attrs
	return r.ImportBackend.ImportKey(ctx, attrs, wrapped)
}

// importRecordingBackend serves recorder as its key provider.
type importRecordingBackend struct {
	Backend
	recorder *importRecorder
}

func (b *importRecordingBackend) KeyProvider() types.KeyProvider { return b.recorder }

// TestCopyKeyRefusesRSASourceWithoutUsableRSAPublicKey proves a source listed
// as RSA whose backend reports no usable RSA public key is refused with an
// error, never a panic, before the destination is asked for import
// parameters.
func TestCopyKeyRefusesRSASourceWithoutUsableRSAPublicKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cases := map[string]crypto.PublicKey{
		"nil public key":          nil,
		"non-RSA public key":      &ecKey.PublicKey,
		"typed nil RSA key":       (*rsa.PublicKey)(nil),
		"RSA key without modulus": &rsa.PublicKey{E: 65537},
	}
	negotiated := errors.New("destination import parameters were requested")
	for name, pub := range cases {
		t.Run(name, func(t *testing.T) {
			svc, dstKP := copyRSASource(t, publicOnlySigner{pub: pub}, 0)
			dstKP.getParamsErr = negotiated

			var err error
			require.NotPanics(t, func() {
				_, err = svc.CopyKey(context.Background(), copyRSAKeyRequest())
			})
			require.Error(t, err)
			assert.NotErrorIs(t, err, negotiated, "the copy must stop before destination negotiation")
			assert.True(t, errors.Is(err, ErrInvalidKeyAttributes), "unexpected error: %v", err)
			assert.Empty(t, dstKP.importedKeys)
		})
	}
}

// TestCopyKeyByKIDRefusesSubFloorRSASource proves the package-level key-ID
// CopyKey applies the same source check as the service method.
func TestCopyKeyByKIDRefusesSubFloorRSASource(t *testing.T) {
	_, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(1024)}, types.RSAKeySize2048)

	err := CopyKey(context.Background(), "pkcs11:::rsa-key", "software", nil)
	requireRSASizeRefusal(t, err, 1024)
	assert.Empty(t, dstKP.importedKeys)
}

// TestCopyKeyRSASizeRefusalIsOneDenial pins that a copy refused by the RSA
// size floor is recorded as exactly one key-use denial, on both the
// service's and the package's entry points, and never as an allow.
func TestCopyKeyRSASizeRefusalIsOneDenial(t *testing.T) {
	for name, call := range map[string]func(svc *XKMSService) error{
		"service": func(svc *XKMSService) error {
			_, err := svc.CopyKey(context.Background(), copyRSAKeyRequest())
			return err
		},
		"package": func(*XKMSService) error {
			return CopyKey(context.Background(), "pkcs11:::rsa-key", "software", nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(1024)}, types.RSAKeySize2048)
			// With a policy store a charge is observable: the refused copy
			// must leave the source's counters untouched (finding 13 of the
			// Codex round-3 review on #2462).
			store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
			require.NoError(t, err)
			svc.SetKeyPolicyStore(store)
			usage := func() keypolicy.Record {
				r, found, err := store.Load(context.Background(), "", "pkcs11", "rsa-key")
				require.NoError(t, err)
				if !found || r == nil {
					return keypolicy.Record{}
				}
				return *r
			}
			before := usage()
			rec := &audittest.Recorder{}
			svc.SetKeyUseAuditLogger(rec)
			requireRSASizeRefusal(t, call(svc), 1024)
			assert.Empty(t, dstKP.importedKeys)
			events := keyUseEvents(rec, "rsa-key")
			require.Len(t, events, 1, "one event for the refused copy")
			assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
			after := usage()
			assert.Equal(t, before.Usage.Uses, after.Usage.Uses, "a refused copy is never charged")
			assert.Equal(t, before.OperationCounts, after.OperationCounts, "a refused copy counts no operation")
		})
	}
}

// TestCopyKeyByKIDCarriesMeasuredSize proves the package-level key-ID CopyKey
// gives the destination the measured size of a source listed without one.
func TestCopyKeyByKIDCarriesMeasuredSize(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, types.RSAKeySize2048)
	require.NoError(t, err)
	_, dstKP := copyRSASource(t, key, 0)

	require.NoError(t, CopyKey(context.Background(), "pkcs11:::rsa-key", "software", nil))
	dstAttrs := dstKP.keyAttrs["rsa-key"]
	require.NotNil(t, dstAttrs)
	require.NotNil(t, dstAttrs.RSAAttributes)
	assert.Equal(t, types.RSAKeySize2048, dstAttrs.RSAAttributes.KeySize)
}

// TestWrapKeyByIDRefusesOutOfRangeRSAWrappingKey proves the WrapKeyByID
// RSA-OAEP path (which the PKCS#11 module's C_WrapKey reaches) measures the
// stored wrapping key's modulus: a key below the floor, or one with no
// modulus, is refused with the typed size error inside a validation error,
// never a panic, and no ciphertext is produced.
func TestWrapKeyByIDRefusesOutOfRangeRSAWrappingKey(t *testing.T) {
	cases := map[string]struct {
		pub  *rsa.PublicKey
		bits int
	}{
		"1024-bit modulus": {rsaPublicOfBits(1024), 1024},
		"8192-bit modulus": {rsaPublicOfBits(8192), 8192},
		"nil modulus":      {&rsa.PublicKey{E: 65537}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := newMockKeyStore("pkcs11")
			attrs := &types.KeyAttributes{CN: "kek", KeyAlgorithm: x509.RSA}
			store.keys[attrs.CN] = publicOnlySigner{pub: tc.pub}

			var wrapped []byte
			var err error
			require.NotPanics(t, func() {
				wrapped, err = wrapRSAOAEP(context.Background(), store, attrs, crypto.SHA256, nil, make([]byte, 32))
			})
			requireRSASizeRefusal(t, err, tc.bits)
			assert.Nil(t, wrapped)
		})
	}

	t.Run("typed nil RSA key", func(t *testing.T) {
		store := newMockKeyStore("pkcs11")
		attrs := &types.KeyAttributes{CN: "kek", KeyAlgorithm: x509.RSA}
		store.keys[attrs.CN] = publicOnlySigner{pub: (*rsa.PublicKey)(nil)}
		var err error
		require.NotPanics(t, func() {
			_, err = wrapRSAOAEP(context.Background(), store, attrs, crypto.SHA256, nil, make([]byte, 32))
		})
		assert.ErrorIs(t, err, ErrInvalidKeyType)
	})
}
