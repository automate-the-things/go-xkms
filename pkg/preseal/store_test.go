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

package preseal

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	sealedstorage "github.com/jeremyhahn/go-xkms/pkg/storage/sealed"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errNoPlatformSRK stands in for a TPM whose Platform SRK is not enrolled.
var errNoPlatformSRK = errors.New("platform SRK not enrolled")

// secretTPM is a TPM whose sealing is a software secret sealer, so the
// Store's own logic runs without the simulator. The simulator tests cover
// the real TPM path.
type secretTPM struct {
	*seal.SecretSealer
	psrkErr error
}

func (s *secretTPM) PlatformSRKAttributes() (*types.KeyAttributes, error) {
	if s.psrkErr != nil {
		return nil, s.psrkErr
	}
	return &types.KeyAttributes{CN: "psrk"}, nil
}

// The test TPMs' sealing secrets are 32 bytes: HKDF refuses a key under 112
// bits under GODEBUG=fips140=only (SP 800-131A).
const (
	tpmSecret      = "preseal test platform srk secret"
	otherTPMSecret = "preseal test another srk secret!"
)

func newSecretTPM(t *testing.T, secret string) *secretTPM {
	t.Helper()
	sealer, err := seal.NewSecretSealer([]byte(secret))
	require.NoError(t, err)
	return &secretTPM{SecretSealer: sealer}
}

// limitedTPM is a secretTPM that holds no more in one object than a real TPM
// does, and keeps the slices its caller sealed and was given.
type limitedTPM struct {
	*secretTPM
	sealErr  error
	sealed   [][]byte
	released [][]byte
}

// maxTPMObject is the most a TPM sealed object holds, in bytes.
const maxTPMObject = 128

var errTooLongForTPM = errors.New("the data does not fit in a TPM object")

func (l *limitedTPM) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	l.sealed = append(l.sealed, data)
	if l.sealErr != nil {
		return nil, l.sealErr
	}
	if len(data) > maxTPMObject {
		return nil, errTooLongForTPM
	}
	return l.secretTPM.Seal(ctx, data, opts)
}

func (l *limitedTPM) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	data, err := l.secretTPM.Unseal(ctx, sealed, opts)
	l.released = append(l.released, data)
	return data, err
}

// randomText returns n random bytes as base64 text.
func randomText(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(b)
}

// providerDocuments returns, by entry name, a credential document of each
// cloud provider in the form and the size the provider issues it.
func providerDocuments(t *testing.T) map[string][]byte {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)

	documents := map[string][]byte{}
	for name, fields := range map[string]map[string]string{
		"platform/awskms-credential": {
			"access_key_id":     randomText(t, 15),
			"secret_access_key": randomText(t, 30),
			"session_token":     randomText(t, 700),
		},
		"platform/gcpkms-credential": {
			"type":                        "service_account",
			"project_id":                  "example-project",
			"private_key_id":              randomText(t, 20),
			"private_key":                 string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
			"client_email":                "node-seal@example-project.iam.gserviceaccount.com",
			"client_id":                   "100000000000000000000",
			"auth_uri":                    "https://accounts.google.com/o/oauth2/auth",
			"token_uri":                   "https://oauth2.googleapis.com/token",
			"auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
			"universe_domain":             "googleapis.com",
		},
		"platform/azurekv-credential": {
			"tenant_id":     "11111111-2222-3333-4444-555555555555",
			"client_id":     "66666666-7777-8888-9999-000000000000",
			"client_secret": randomText(t, 30),
		},
	} {
		document, err := json.Marshal(fields)
		require.NoError(t, err)
		require.Greater(t, len(document), maxTPMObject, name)
		documents[name] = document
	}
	return documents
}

// TestStore_KeepsADocumentLongerThanATPMObject proves the documents the cloud
// providers issue come back unchanged, and none of them is in a record.
func TestStore_KeepsADocumentLongerThanATPMObject(t *testing.T) {
	ctx := context.Background()
	records := storage.NewMemory()
	store, err := New(&limitedTPM{secretTPM: newSecretTPM(t, tpmSecret)}, records, nil)
	require.NoError(t, err)

	documents := providerDocuments(t)
	for name, document := range documents {
		require.NoError(t, store.Put(ctx, name, document), name)
	}
	for name, document := range documents {
		got, err := store.Get(ctx, name)
		require.NoError(t, err, name)
		require.Equal(t, document, got, name)

		record, err := records.Get(ctx, "platform-store/"+name)
		require.NoError(t, err)
		require.NotContains(t, string(record), string(document[:16]), name)
	}
}

// TestStore_WipesTheWrappingKey proves neither a Put nor a Get leaves the
// wrapping key in memory, whether it succeeds or fails.
func TestStore_WipesTheWrappingKey(t *testing.T) {
	ctx := context.Background()
	records := storage.NewMemory()
	tpm := &limitedTPM{secretTPM: newSecretTPM(t, tpmSecret)}
	store, err := New(tpm, records, nil)
	require.NoError(t, err)

	require.NoError(t, store.Put(ctx, "one", []byte("first secret")))
	require.NoError(t, store.Put(ctx, "two", []byte("second secret")))
	_, err = store.Get(ctx, "one")
	require.NoError(t, err)

	moved, err := records.Get(ctx, "platform-store/one")
	require.NoError(t, err)
	require.NoError(t, records.Put(ctx, "platform-store/two", moved))
	_, err = store.Get(ctx, "two")
	require.Error(t, err)

	tpm.sealErr = errors.New("the TPM is out of memory")
	require.ErrorIs(t, store.Put(ctx, "three", []byte("third secret")), tpm.sealErr)

	require.Len(t, tpm.sealed, 3)
	require.Len(t, tpm.released, 2)
	for _, key := range append(tpm.sealed, tpm.released...) {
		require.Equal(t, make([]byte, 32), key)
	}
}

// TestStore_RefusesADamagedRecord proves a record that was changed, cut, or
// put in the place of another gives an error and no secret.
func TestStore_RefusesADamagedRecord(t *testing.T) {
	const name, otherName = "platform/one", "platform/two"
	for _, tc := range []struct {
		name   string
		damage func(record, other *entry)
	}{
		{"one bit of the secret changed", func(r, _ *entry) { r.Secret[len(r.Secret)/2] ^= 1 }},
		{"the secret cut", func(r, _ *entry) { r.Secret = r.Secret[:len(r.Secret)-1] }},
		{"the secret cut to nothing", func(r, _ *entry) { r.Secret = nil }},
		{"the wrapping key changed", func(r, _ *entry) { r.WrappingKey.Ciphertext[0] ^= 1 }},
		{"the wrapping key removed", func(r, _ *entry) { r.WrappingKey = nil }},
		{"the secret of another entry", func(r, o *entry) { r.Secret = o.Secret }},
		{"the wrapping key of another entry", func(r, o *entry) { r.WrappingKey = o.WrappingKey }},
		{"the whole record of another entry", func(r, o *entry) { *r = *o }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			records := storage.NewMemory()
			store, err := New(newSecretTPM(t, tpmSecret), records, nil)
			require.NoError(t, err)
			require.NoError(t, store.Put(ctx, name, bytes.Repeat([]byte("first "), 100)))
			require.NoError(t, store.Put(ctx, otherName, bytes.Repeat([]byte("other "), 100)))

			read := func(name string) *entry {
				record, err := records.Get(ctx, "platform-store/"+name)
				require.NoError(t, err)
				var stored entry
				require.NoError(t, json.Unmarshal(record, &stored))
				return &stored
			}
			damaged := read(name)
			tc.damage(damaged, read(otherName))
			record, err := json.Marshal(damaged)
			require.NoError(t, err)
			require.NoError(t, records.Put(ctx, "platform-store/"+name, record))

			got, err := store.Get(ctx, name)
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
}

// TestStore_ReadsNoOtherFormat proves a secret sealed directly by the TPM, not
// under a wrapping key, is refused as a record of another form.
func TestStore_ReadsNoOtherFormat(t *testing.T) {
	ctx := context.Background()
	records := storage.NewMemory()
	tpm := newSecretTPM(t, tpmSecret)
	direct, err := sealedstorage.New(records, tpm, nil)
	require.NoError(t, err)
	require.NoError(t, direct.Put(ctx, "platform-store/"+PKCS11PIN, []byte("1234")))

	store, err := New(tpm, records, nil)
	require.NoError(t, err)
	_, err = store.Get(ctx, PKCS11PIN)
	var unsealErr *UnsealError
	require.ErrorAs(t, err, &unsealErr)
	require.ErrorIs(t, err, errNoWrappingKey)
}

// TestEntryBackend_PutIfAbsentStoresAnEntry proves the guarded write protects
// the value as Put does.
func TestEntryBackend_PutIfAbsentStoresAnEntry(t *testing.T) {
	ctx := context.Background()
	records := storage.NewMemory()
	backend := &entryBackend{Backend: records, sealer: newSecretTPM(t, tpmSecret)}

	stored, err := backend.PutIfAbsent(ctx, "key", []byte("a secret value"))
	require.NoError(t, err)
	require.True(t, stored)
	record, err := records.Get(ctx, "key")
	require.NoError(t, err)
	require.NotContains(t, string(record), "a secret value")

	stored, err = backend.PutIfAbsent(ctx, "key", []byte("another value"))
	require.NoError(t, err)
	require.False(t, stored)
	value, err := backend.Get(ctx, "key")
	require.NoError(t, err)
	require.Equal(t, []byte("a secret value"), value)
}

func TestNew_RejectsMissingDependencies(t *testing.T) {
	_, err := New(nil, storage.NewMemory(), nil)
	require.ErrorIs(t, err, ErrTPMRequired)

	_, err = New(newSecretTPM(t, tpmSecret), nil, nil)
	require.ErrorIs(t, err, ErrRecordsRequired)

	tpm := newSecretTPM(t, tpmSecret)
	tpm.psrkErr = errNoPlatformSRK
	_, err = New(tpm, storage.NewMemory(), nil)
	var srkErr *PlatformSRKError
	require.ErrorAs(t, err, &srkErr)
	require.ErrorIs(t, err, errNoPlatformSRK)
}

func TestOpen_RequiresDirectory(t *testing.T) {
	_, err := Open(newSecretTPM(t, tpmSecret), "", nil)
	require.ErrorIs(t, err, ErrDirRequired)
}

func TestOpen_ClosesRecordsWhenTheTPMIsUnusable(t *testing.T) {
	tpm := newSecretTPM(t, tpmSecret)
	tpm.psrkErr = errNoPlatformSRK
	_, err := Open(tpm, t.TempDir(), nil)
	var srkErr *PlatformSRKError
	require.ErrorAs(t, err, &srkErr)
}

func TestStore_PutGetRoundTripsAndPersists(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tpm := newSecretTPM(t, tpmSecret)

	store, err := Open(tpm, dir, nil)
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, PKCS11PIN, []byte("1234")))
	require.NoError(t, store.Put(ctx, PKCS11PIN, []byte("5678")), "a second Put replaces the secret")
	require.NoError(t, store.Close())

	reopened, err := Open(tpm, dir, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	got, err := reopened.Get(ctx, PKCS11PIN)
	require.NoError(t, err)
	require.Equal(t, []byte("5678"), got)
}

func TestStore_GetReportsTypedFailures(t *testing.T) {
	ctx := context.Background()
	records := storage.NewMemory()
	store, err := New(newSecretTPM(t, tpmSecret), records, nil)
	require.NoError(t, err)

	var notFound *NotFoundError
	_, err = store.Get(ctx, PKCS11PIN)
	require.ErrorAs(t, err, &notFound)
	require.Equal(t, PKCS11PIN, notFound.Name)

	require.NoError(t, store.Put(ctx, PKCS11PIN, []byte("1234")))
	other, err := New(newSecretTPM(t, otherTPMSecret), records, nil)
	require.NoError(t, err)
	var refused *RefusedError
	_, err = other.Get(ctx, PKCS11PIN)
	require.ErrorAs(t, err, &refused, "a record sealed by another TPM must be refused")

	require.NoError(t, records.Put(ctx, "platform-store/garbled", []byte("not a sealed record")))
	var unsealErr *UnsealError
	_, err = store.Get(ctx, "garbled")
	require.ErrorAs(t, err, &unsealErr)
}

func TestStore_PutReportsTypedFailures(t *testing.T) {
	ctx := context.Background()
	store, err := New(newSecretTPM(t, tpmSecret), storage.NewMemory(), nil)
	require.NoError(t, err)

	var empty *EmptySecretError
	require.ErrorAs(t, store.Put(ctx, PKCS11PIN, nil), &empty)

	var sealErr *SealError
	require.ErrorAs(t, store.Put(ctx, " ", []byte("1234")), &sealErr)
	require.ErrorIs(t, sealErr, seal.ErrInvalidSecretName)
}
