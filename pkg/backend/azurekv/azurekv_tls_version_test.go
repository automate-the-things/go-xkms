//go:build azurekv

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

package azurekv

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// notFoundVault answers with Key Vault's 404 for the versions named in gone,
// "" being the latest one.
type notFoundVault struct {
	*MockKeyVaultClient
	gone map[string]bool
}

func (v *notFoundVault) GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	if v.gone[version] {
		return azkeys.GetKeyResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound}
	}
	return v.MockKeyVaultClient.GetKey(ctx, name, version, options)
}

func newTLSVersionBackend(t *testing.T) (*Backend, *notFoundVault) {
	t.Helper()
	vault := &notFoundVault{MockKeyVaultClient: NewMockKeyVaultClient(), gone: map[string]bool{}}
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, vault)
	require.NoError(t, err)
	return b, vault
}

func rsaAttrs3061(keyType types.KeyType) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN: "server", KeyType: keyType, StoreType: backend.STORE_AZUREKV, KeyAlgorithm: x509.RSA, Hash: crypto.SHA256,
	}
}

func signerPublic(t *testing.T, b *Backend, attrs *types.KeyAttributes) crypto.PublicKey {
	t.Helper()
	signer, err := b.Signer(t.Context(), attrs)
	require.NoError(t, err)
	return signer.Public()
}

// TestTLSKey_UsedInItsRecordedVersion requires every use of a TLS key to take
// the version its record names after another deployment has added one. Any
// other key keeps following the latest version (go-xkms#3061).
func TestTLSKey_UsedInItsRecordedVersion(t *testing.T) {
	digest := sha256.Sum256([]byte("handshake"))

	t.Run("TLS key", func(t *testing.T) {
		b, vault := newTLSVersionBackend(t)
		attrs := rsaAttrs3061(types.KeyTypeTLS)
		_, err := b.CreateKey(attrs)
		require.NoError(t, err)
		made := signerPublic(t, b, attrs)
		_, err = vault.RotateKey(t.Context(), "server", nil)
		require.NoError(t, err)

		require.Equal(t, made, signerPublic(t, b, attrs))
		decrypter, err := b.Decrypter(t.Context(), attrs)
		require.NoError(t, err)
		require.Equal(t, made, decrypter.Public())
		sig, err := b.Sign(attrs, digest[:])
		require.NoError(t, err)
		require.NoError(t, rsaVerify(t, made, digest[:], sig))
		require.NoError(t, b.Verify(attrs, digest[:], sig))

		require.NoError(t, b.RotateKey(t.Context(), attrs))
		require.NotEqual(t, made, signerPublic(t, b, attrs), "its own rotation is followed")
		require.Equal(t, latestPublic(t, vault, "server"), signerPublic(t, b, attrs))
	})

	t.Run("signing key", func(t *testing.T) {
		b, vault := newTLSVersionBackend(t)
		attrs := rsaAttrs3061(types.KeyTypeSigning)
		_, err := b.CreateKey(attrs)
		require.NoError(t, err)
		made := signerPublic(t, b, attrs)
		_, err = vault.RotateKey(t.Context(), "server", nil)
		require.NoError(t, err)
		require.NotEqual(t, made, signerPublic(t, b, attrs))
	})
}

// pausingVault holds back the response to its first rotation until resume is
// closed. rotated is closed once that rotation has made its version.
type pausingVault struct {
	*notFoundVault
	once            sync.Once
	rotated, resume chan struct{}
}

func (v *pausingVault) RotateKey(ctx context.Context, name string, options *azkeys.RotateKeyOptions) (azkeys.RotateKeyResponse, error) {
	resp, err := v.notFoundVault.RotateKey(ctx, name, options)
	v.once.Do(func() {
		close(v.rotated)
		<-v.resume
	})
	return resp, err
}

// TestRotateKey_TwoRotations requires the record of a TLS key to name the
// version of the later of two rotations when the earlier one is the last to
// write (go-xkms#3061).
func TestRotateKey_TwoRotations(t *testing.T) {
	for name, tc := range map[string]struct {
		otherProcess bool
	}{
		"in one process":   {},
		"in two processes": {otherProcess: true},
	} {
		t.Run(name, func(t *testing.T) {
			first, inner := newTLSVersionBackend(t)
			attrs := rsaAttrs3061(types.KeyTypeTLS)
			_, err := first.CreateKey(attrs)
			require.NoError(t, err)
			vault := &pausingVault{notFoundVault: inner, rotated: make(chan struct{}), resume: make(chan struct{})}
			first.client = vault
			second, err := NewBackendWithClient(first.config, inner)
			require.NoError(t, err)
			if tc.otherProcess {
				second.locks = leaselock.New(nil, "other/", 0)
			}

			earlier, later := make(chan error, 1), make(chan error, 1)
			go func() { earlier <- first.RotateKey(t.Context(), attrs) }()
			<-vault.rotated
			go func() { later <- second.RotateKey(t.Context(), attrs) }()
			if tc.otherProcess {
				require.NoError(t, <-later)
				close(vault.resume)
				require.ErrorIs(t, <-earlier, ErrMetadataStorage)
			} else {
				select {
				case err := <-later:
					t.Errorf("the second rotation ended during the first one: %v", err)
					later <- err
				case <-time.After(100 * time.Millisecond):
				}
				close(vault.resume)
				require.NoError(t, <-earlier)
				require.NoError(t, <-later)
			}

			version, err := first.recordedVersion(t.Context(), attrs)
			require.NoError(t, err)
			require.Equal(t, "3", version)
			require.Equal(t, latestPublic(t, inner, "server"), signerPublic(t, first, attrs))
		})
	}
}

// latestPublic returns the public key of the latest version in the vault.
// TestGet_PublicKeyOfTheRecordedVersion requires Get to return the public key
// an adopted TLS key signs with, also after another version was added.
func TestGet_PublicKeyOfTheRecordedVersion(t *testing.T) {
	b, vault := newTLSVersionBackend(t)
	size, kty := int32(2048), azkeys.KeyTypeRSA
	_, err := vault.CreateKey(t.Context(), "server", azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size}, nil)
	require.NoError(t, err)
	attrs := rsaAttrs3061(types.KeyTypeTLS)
	require.NoError(t, b.AdoptKey(t.Context(), attrs))
	signer, err := b.Signer(t.Context(), attrs)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("handshake"))
	for _, extension := range []types.FSExtension{backend.FSEXT_PUBLIC_PEM, backend.FSEXT_PUBLIC_PKCS1} {
		before, err := b.Get(attrs, extension)
		require.NoError(t, err)
		_, err = vault.RotateKey(t.Context(), "server", nil)
		require.NoError(t, err)
		after, err := b.Get(attrs, extension)
		require.NoError(t, err)
		require.Equal(t, before, after)

		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.NoError(t, err)
		public, err := parsePublicKey(after)
		require.NoError(t, err)
		require.NoError(t, rsaVerify(t, public, digest[:], sig))
	}

	require.NoError(t, storage.SaveKey(t.Context(), b.config.KeyStorage, "server", []byte("not a record")))
	_, err = b.Get(attrs, backend.FSEXT_PUBLIC_PEM)
	require.ErrorIs(t, err, ErrInvalidKeyID)
}

func latestPublic(t *testing.T, vault *notFoundVault, name string) crypto.PublicKey {
	t.Helper()
	data, err := vault.GetPublicKey(t.Context(), name, "")
	require.NoError(t, err)
	key, err := parsePublicKey(data)
	require.NoError(t, err)
	return key
}

// TestImportKey_RecordsTheVersion requires an imported TLS key to be used in
// the version the import made.
func TestImportKey_RecordsTheVersion(t *testing.T) {
	b, _ := newTLSVersionBackend(t)
	attrs := rsaAttrs3061(types.KeyTypeTLS)
	params, err := b.GetImportParameters(t.Context(), attrs, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrapped, err := b.WrapKey(t.Context(), x509.MarshalPKCS1PrivateKey(key), params)
	require.NoError(t, err)

	require.NoError(t, b.ImportKey(t.Context(), attrs, wrapped))
	version, err := b.recordedVersion(t.Context(), attrs)
	require.NoError(t, err)
	require.Equal(t, "1", version)
}

// overtakenVault adds a version to the key once the key has been looked up.
type overtakenVault struct {
	*MockKeyVaultClient
	checked []string // the versions whose public key was asked for
}

func (v *overtakenVault) GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	resp, err := v.MockKeyVaultClient.GetKey(ctx, name, version, options)
	if err == nil {
		_, err = v.RotateKey(ctx, name, nil)
	}
	return resp, err
}

func (v *overtakenVault) GetPublicKey(ctx context.Context, name, version string) ([]byte, error) {
	v.checked = append(v.checked, version)
	return v.MockKeyVaultClient.GetPublicKey(ctx, name, version)
}

// TestAdoptKey_ChecksTheVersionItRecords requires the adopted version to be
// the one whose algorithm was checked.
func TestAdoptKey_ChecksTheVersionItRecords(t *testing.T) {
	vault := &overtakenVault{MockKeyVaultClient: NewMockKeyVaultClient()}
	size, kty := int32(2048), azkeys.KeyTypeRSA
	_, err := vault.CreateKey(t.Context(), "server", azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size}, nil)
	require.NoError(t, err)
	b, err := NewBackendWithClient(&Config{
		VaultURL: "https://test-vault.vault.azure.net/", KeyStorage: storage.New(), CertStorage: storage.New(),
	}, vault)
	require.NoError(t, err)
	attrs := rsaAttrs3061(types.KeyTypeTLS)

	require.NoError(t, b.AdoptKey(t.Context(), attrs))
	require.Equal(t, []string{"1"}, vault.checked)
	version, err := b.recordedVersion(t.Context(), attrs)
	require.NoError(t, err)
	require.Equal(t, "1", version)
}

// TestTLSKey_RecordedVersionUnavailable requires a TLS key whose recorded
// version cannot be told or is gone to be an error of its own and not a
// missing key, for which another one would be made.
// interruptedVault runs between once, after an adopter has looked the key up
// and before it reads the public key of the version it found.
type interruptedVault struct {
	*MockKeyVaultClient
	between func()
}

func (v *interruptedVault) GetPublicKey(ctx context.Context, name, version string) ([]byte, error) {
	if between := v.between; between != nil {
		v.between = nil
		between()
	}
	return v.MockKeyVaultClient.GetPublicKey(ctx, name, version)
}

// TestAdoptKey_FirstRecordStands requires two nodes that adopt a key at the
// same time, with a rotation between their lookups, to end up with the
// version of the one that wrote its record first.
func TestAdoptKey_FirstRecordStands(t *testing.T) {
	vault := &interruptedVault{MockKeyVaultClient: NewMockKeyVaultClient()}
	size, kty := int32(2048), azkeys.KeyTypeRSA
	_, err := vault.CreateKey(t.Context(), "server", azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size}, nil)
	require.NoError(t, err)
	records := storage.New()
	node := func() *Backend {
		b, err := NewBackendWithClient(&Config{
			VaultURL: "https://test-vault.vault.azure.net/", KeyStorage: records, CertStorage: storage.New(),
		}, vault)
		require.NoError(t, err)
		return b
	}
	slow, fast := node(), node()
	attrs := rsaAttrs3061(types.KeyTypeTLS)

	var installed crypto.PublicKey
	vault.between = func() {
		_, err := vault.RotateKey(t.Context(), "server", nil)
		require.NoError(t, err)
		require.NoError(t, fast.AdoptKey(t.Context(), attrs))
		installed = signerPublic(t, fast, attrs)
	}
	require.NoError(t, slow.AdoptKey(t.Context(), attrs))

	require.NotNil(t, installed)
	require.Equal(t, installed, signerPublic(t, slow, attrs))
	require.Equal(t, installed, signerPublic(t, fast, attrs))
	version, err := slow.recordedVersion(t.Context(), attrs)
	require.NoError(t, err)
	require.Equal(t, "2", version)
}

func TestTLSKey_RecordedVersionUnavailable(t *testing.T) {
	attrs := rsaAttrs3061(types.KeyTypeTLS)
	for name, tc := range map[string]struct {
		gone   []string
		record string
		want   error
	}{
		"version gone":            {gone: []string{"1"}, want: ErrKeyRetrievalFailed},
		"key gone":                {gone: []string{"1", ""}, want: backend.ErrKeyNotFound},
		"record names no version": {record: `{"cn":"server","key_type":"TLS"}`, want: ErrInvalidKeyID},
		"record cannot be read":   {record: "not a record", want: ErrInvalidKeyID},
	} {
		t.Run(name, func(t *testing.T) {
			b, vault := newTLSVersionBackend(t)
			_, err := b.CreateKey(attrs)
			require.NoError(t, err)
			for _, version := range tc.gone {
				vault.gone[version] = true
			}
			if tc.record != "" {
				require.NoError(t, storage.SaveKey(t.Context(), b.config.KeyStorage, "server", []byte(tc.record)))
			}

			_, signErr := b.Signer(t.Context(), attrs)
			_, getErr := b.GetKey(t.Context(), attrs)
			for _, err := range []error{signErr, getErr} {
				require.ErrorIs(t, err, tc.want)
				if tc.want != backend.ErrKeyNotFound {
					require.NotErrorIs(t, err, backend.ErrKeyNotFound)
				}
			}
		})
	}
}
