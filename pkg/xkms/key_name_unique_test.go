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
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/claimclock"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A key's name is unique in its tenant and backend, whatever its algorithm
// (go-xkms#1927): generating, importing, copying or unwrapping to a name in
// use is refused with *KeyExistsError.

// generateNamed generates keyID in backendName for tenant.
func generateNamed(svc *XKMSService, tenant, backendName, keyID, algorithm string) error {
	_, err := svc.GenerateKey(ctxFor(tenant), &transport.GenerateKeyRequest{
		Backend: backendName, KeyID: keyID, KeyType: "signing", Algorithm: algorithm,
	})
	return err
}

// requireNameTaken asserts that err is the typed refusal of keyID.
func requireNameTaken(t *testing.T, err error, keyID string) {
	t.Helper()
	var exists *KeyExistsError
	require.ErrorAs(t, err, &exists)
	assert.Equal(t, keyID, exists.KeyID)
	assert.ErrorIs(t, err, backend.ErrKeyAlreadyExists)
}

// keysNamed counts the backend keys of tenant in the software backend under
// keyID, whatever their algorithm.
func keysNamed(t *testing.T, svc *XKMSService, tenant, keyID string) int {
	t.Helper()
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	keys, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	n := 0
	for _, attrs := range keys {
		if attrs != nil && attrs.CN == keyID && recordTenant(attrs.TenantID) == tenant {
			n++
		}
	}
	return n
}

// requireNoVersionRecord asserts that no version record of keyID is stored.
func requireNoVersionRecord(t *testing.T, svc *XKMSService, keyID string) {
	t.Helper()
	store := svc.KeyVersionStore()
	if store == nil {
		return
	}
	_, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	assert.False(t, found, "no version record of %q may be left behind", keyID)
}

// eachVersionStore runs test on a service with a version store and on one
// without.
func eachVersionStore(t *testing.T, test func(t *testing.T, svc *XKMSService)) {
	t.Helper()
	t.Run("version store", func(t *testing.T) { test(t, setupDeriveService(t)) })
	t.Run("no version store", func(t *testing.T) {
		svc := setupDeriveService(t)
		svc.SetKeyVersionStore(nil)
		test(t, svc)
	})
}

// wrappedKeyFor returns a new AES-256 key wrapped by the AES key kek.
func wrappedKeyFor(t *testing.T, svc *XKMSService, kek string) []byte {
	t.Helper()
	target := storeSymmetricKey(t, svc, kek+"-target")
	wrapped, err := svc.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)
	return wrapped.WrappedKey
}

// TestKeyNameTaken_IsRefusedWhateverTheAlgorithm creates keys, by every call
// that takes a new key's name, under the name of a key of another algorithm.
// Each is refused with the typed error, the key there still signs, and
// neither a version record nor a second key is left behind.
func TestKeyNameTaken_IsRefusedWhateverTheAlgorithm(t *testing.T) {
	eachVersionStore(t, func(t *testing.T, svc *XKMSService) {
		ctx := context.Background()
		genKey(t, svc, "", "taken", "ecdsa", 0)
		first, err := svc.GetKey(ctx, "software", "taken")
		require.NoError(t, err)
		signature := sign(t, svc, "taken", []byte("d")).Signature
		storeExportableRSAKey(t, svc, "", "copy-source")
		kek := storeSymmetricKey(t, svc, "kek")
		wrapped := wrappedKeyFor(t, svc, kek)
		material := make([]byte, 32)
		_, err = rand.Read(material)
		require.NoError(t, err)
		uses := &audittest.Recorder{}
		svc.SetKeyUseAuditLogger(uses)

		for name, create := range map[string]func() error{
			"generate the same algorithm": func() error { return generateNamed(svc, "", "software", "taken", "ecdsa") },
			"generate Ed25519":            func() error { return generateNamed(svc, "", "software", "taken", "ed25519") },
			"generate AES":                func() error { return generateNamed(svc, "", "software", "taken", "aes-256-gcm") },
			"import AES": func() error {
				return runImportCeremony(t, svc, "", "taken", "aes", 256, "", string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256), material)
			},
			"copy RSA": func() error {
				_, err := svc.CopyKey(ctx, &transport.CopyKeyRequest{
					SourceBackend: "software", SourceKeyID: "copy-source", DestBackend: "software", DestKeyID: "taken", Algorithm: copyWrapAlgorithm,
				})
				return err
			},
			"unwrap AES": func() error {
				_, err := svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped, kek, "taken"))
				return err
			},
		} {
			t.Run(name, func(t *testing.T) {
				before := len(uses.Records())
				requireNameTaken(t, create(), "taken")
				assert.Len(t, uses.Records(), before, "the source key is not used for a refused name")
				assert.Equal(t, 1, keysNamed(t, svc, "", "taken"))
				requireNoVersionRecord(t, svc, "taken")

				got, err := svc.GetKey(ctx, "software", "taken")
				require.NoError(t, err)
				assert.Equal(t, first.PublicKeyPEM, got.PublicKeyPEM, "the key under the name is unchanged")
				checked, err := verify(svc, "taken", []byte("d"), signature, 0)
				require.NoError(t, err)
				assert.True(t, checked.Valid)
				sign(t, svc, "taken", []byte("after"))
			})
		}
	})
}

// TestKeyNameTaken_ImportedSymmetricKeyKeepsItsName is the other direction: a
// secret key's name is not free for a key pair either.
func TestKeyNameTaken_ImportedSymmetricKeyKeepsItsName(t *testing.T) {
	eachVersionStore(t, func(t *testing.T, svc *XKMSService) {
		material := make([]byte, 32)
		_, err := rand.Read(material)
		require.NoError(t, err)
		const wrapAlgorithm = string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
		require.NoError(t, runImportCeremony(t, svc, "", "secret", "aes", 256, "", wrapAlgorithm, material))

		requireNameTaken(t, generateNamed(svc, "", "software", "secret", "ecdsa"), "secret")
		requireNameTaken(t, runImportCeremony(t, svc, "", "secret", "aes", 256, "", wrapAlgorithm, material), "secret")
		assert.Equal(t, 1, keysNamed(t, svc, "", "secret"))
	})
}

// TestKeyNameTaken_LaterVersionHoldsTheName keeps a rotated key's name when only a
// later version of it is left in the backend, without a record that says so.
func TestKeyNameTaken_LaterVersionHoldsTheName(t *testing.T) {
	svc := setupDeriveService(t)
	ctx := context.Background()
	genKey(t, svc, "", "k", "ecdsa", 0)
	rotate(t, svc, "", "k")
	_, err := svc.RetireKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "k", Version: 1})
	require.NoError(t, err)
	requireNameTaken(t, generateNamed(svc, "", "software", "k", "ed25519"), "k")

	svc.SetKeyVersionStore(nil)
	requireNameTaken(t, generateNamed(svc, "", "software", "k", "ed25519"), "k")
}

// createAtOnce runs the creations together and requires that exactly one
// succeeds and that every other one is refused as a name in use.
func createAtOnce(t *testing.T, keyID string, creations ...func() error) {
	t.Helper()
	errs := make([]error, len(creations))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, create := range creations {
		wg.Go(func() {
			<-start
			errs[i] = create()
		})
	}
	close(start)
	wg.Wait()
	created := 0
	for _, err := range errs {
		if err == nil {
			created++
			continue
		}
		requireNameTaken(t, err, keyID)
	}
	assert.Equal(t, 1, created, "exactly one creation succeeds: %v", errs)
}

// TestKeyNameAtOnce_ExactlyOneSucceeds generates one name with different
// algorithms at once.
func TestKeyNameAtOnce_ExactlyOneSucceeds(t *testing.T) {
	eachVersionStore(t, func(t *testing.T, svc *XKMSService) {
		var creations []func() error
		for _, algorithm := range []string{"ecdsa", "ed25519", "aes-256-gcm", "ecdsa"} {
			creations = append(creations, func() error { return generateNamed(svc, "", "software", "raced", algorithm) })
		}
		createAtOnce(t, "raced", creations...)
		assert.Equal(t, 1, keysNamed(t, svc, "", "raced"))
		requireNoVersionRecord(t, svc, "raced")
	})
}

// TestKeyNameAtOnce_AcrossProcesses generates one name in two services that
// share their backend and the database of the version store, as two processes
// do, and no lock.
func TestKeyNameAtOnce_AcrossProcesses(t *testing.T) {
	svc := setupDeriveService(t)
	daos := testutil.NewMemoryDAOFactory()
	services := make([]*XKMSService, 2)
	for i := range services {
		store, err := keyversion.NewStore(daos)
		require.NoError(t, err)
		services[i] = &XKMSService{backends: svc.backends, defaultBackend: svc.defaultBackend}
		services[i].SetKeyVersionStore(store)
	}
	createAtOnce(t, "raced",
		func() error { return generateNamed(services[0], "", "software", "raced", "ecdsa") },
		func() error { return generateNamed(services[1], "", "software", "raced", "ed25519") },
	)
	assert.Equal(t, 1, keysNamed(t, svc, "", "raced"))
	requireNoVersionRecord(t, services[0], "raced")
}

// TestKeyName_IsFreeInAnotherTenantAndBackend uses one name once in each of
// two tenants, the system tenant and a second backend.
func TestKeyName_IsFreeInAnotherTenantAndBackend(t *testing.T) {
	eachVersionStore(t, func(t *testing.T, svc *XKMSService) {
		factory, ok := GetBackendFactory(BackendSoftware)
		require.True(t, ok)
		provider, err := factory(map[string]interface{}{"key_dir": "memory"})
		require.NoError(t, err)
		other, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
		require.NoError(t, err)
		svc.backends["other"] = other

		require.NoError(t, generateNamed(svc, "tenant-a", "software", "shared", "ecdsa"))
		require.NoError(t, generateNamed(svc, "tenant-b", "software", "shared", "ed25519"))
		require.NoError(t, generateNamed(svc, "", "software", "shared", "aes-256-gcm"))
		require.NoError(t, generateNamed(svc, "", "other", "shared", "ed25519"))

		requireNameTaken(t, generateNamed(svc, "tenant-a", "software", "shared", "ed25519"), "shared")
		requireNameTaken(t, generateNamed(svc, "", "other", "shared", "ecdsa"), "shared")
	})
}

// TestKeyName_RefusedOrFailedCreateLeavesNothing refuses and fails creations:
// the key under the name still rotates, a failed one leaves its name free, and
// no quota or version record is used up.
func TestKeyName_RefusedOrFailedCreateLeavesNothing(t *testing.T) {
	svc, q := keyQuotaService(t, 2)
	ctx := context.Background()
	genKey(t, svc, "", "k", "ecdsa", 0)
	requireNameTaken(t, generateNamed(svc, "", "software", "k", "ed25519"), "k")
	requireNoVersionRecord(t, svc, "k")
	assert.Equal(t, uint32(2), rotate(t, svc, "", "k"))
	requireNameTaken(t, generateNamed(svc, "", "software", "k", "ed25519"), "k")
	assert.Equal(t, uint32(3), rotate(t, svc, "", "k"))
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))

	_, err := svc.ImportKey(ctx, &transport.ImportKeyRequest{
		Backend: "software", KeyID: "failed", KeyType: "aes", KeySize: 256,
		Algorithm:          string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256),
		WrappedKeyMaterial: []byte("not wrapped key material"),
		ImportToken:        []byte("unknown import token"),
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, backend.ErrKeyAlreadyExists)
	requireNoVersionRecord(t, svc, "failed")
	require.NoError(t, generateNamed(svc, "", "software", "failed", "ed25519"))
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))

	// At a full quota a name in use is still answered as such.
	requireNameTaken(t, generateNamed(svc, "", "software", "failed", "ecdsa"), "failed")
}

// TestKeyName_HoldOfADeadProcessExpires claims a new name and never releases
// it, as a process that died while it created the key: the name is refused
// while the claim may still be held, and free once it has expired.
func TestKeyName_HoldOfADeadProcessExpires(t *testing.T) {
	svc := setupDeriveService(t)
	_, _, err := svc.KeyVersionStore().Claim(context.Background(), "", "software", "held", nil)
	require.NoError(t, err)
	requireNameTaken(t, generateNamed(svc, "", "software", "held", "ecdsa"), "held")

	claimclock.Now = func() time.Time { return time.Now().Add(keyversion.ClaimTTL + time.Minute) }
	t.Cleanup(func() { claimclock.Now = time.Now })
	require.NoError(t, generateNamed(svc, "", "software", "held", "ecdsa"))
	requireNoVersionRecord(t, svc, "held")
	requireNameTaken(t, generateNamed(svc, "", "software", "held", "ed25519"), "held")
	assert.Equal(t, uint32(2), rotate(t, svc, "", "held"))
}

// unlistedBackend is a backend whose listing fails.
type unlistedBackend struct {
	Backend
	err error
}

func (b *unlistedBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return nil, b.err
}

// TestKeyName_FailedListingFailsTheCreate does not take a listing that failed
// for a free name.
func TestKeyName_FailedListingFailsTheCreate(t *testing.T) {
	eachVersionStore(t, func(t *testing.T, svc *XKMSService) {
		unreadable := errors.New("backend cannot be listed")
		software := svc.backends["software"]
		svc.backends["software"] = &unlistedBackend{Backend: software, err: unreadable}
		err := generateNamed(svc, "", "software", "unknown", "ecdsa")
		require.ErrorIs(t, err, unreadable)
		require.NotErrorIs(t, err, backend.ErrKeyAlreadyExists)
		svc.backends["software"] = software
		assert.Zero(t, keysNamed(t, svc, "", "unknown"))
		requireNoVersionRecord(t, svc, "unknown")
		require.NoError(t, generateNamed(svc, "", "software", "unknown", "ecdsa"))
	})
}
