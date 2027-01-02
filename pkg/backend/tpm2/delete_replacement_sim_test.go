// Copyright (c) 2027 Jeremy Hahn
// Copyright (c) 2027 Automate The Things, LLC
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
	"io"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// replacedCN is the name the old key and its replacement share.
const replacedCN = "replaced-key"

// steppedKV calls its hooks before each removal and each guarded creation of
// one instance; the store below it is shared.
type steppedKV struct {
	qrdbsdk.AtomicKVStore
	beforeRemoval  func() error
	beforeCreation func()
}

func (kv *steppedKV) removal() error {
	if kv.beforeRemoval == nil {
		return nil
	}
	return kv.beforeRemoval()
}

func (kv *steppedKV) Delete(ctx context.Context, key string) error {
	if err := kv.removal(); err != nil {
		return err
	}
	return kv.AtomicKVStore.Delete(ctx, key)
}

func (kv *steppedKV) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if err := kv.removal(); err != nil {
		return false, err
	}
	return kv.AtomicKVStore.CompareAndDelete(ctx, key, expected)
}

func (kv *steppedKV) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if kv.beforeCreation != nil {
		kv.beforeCreation()
	}
	return kv.AtomicKVStore.PutIfAbsent(ctx, key, value)
}

// instance is one Backend with its own view of the shared blob store and its
// own policy service over the shared registry.
type instance struct {
	*scopedFixture
	kv   *steppedKV
	keys *store.BlobStore
}

// newInstances returns two instances on one blob store, one policy registry
// and one TPM simulator, with the policies "boot" and "other".
func newInstances(t *testing.T) (first, second *instance) {
	t.Helper()
	shared := qrdbsdk.NewMemoryKVStore()
	policies := testutil.NewMemoryDAOFactory()
	tenantKeys := tpmblobtest.New(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	open := func(tpm *pkgtpm2.TPM2) *instance {
		kv := &steppedKV{AtomicKVStore: shared}
		keys, err := store.NewBlobStore(logger, dao.NewStoreFactory(kv))
		require.NoError(t, err)
		var b *Backend
		if tpm == nil {
			b, err = NewBackend(&Config{UseSimulator: true, Keys: keys})
			require.NoError(t, err)
			var ok bool
			tpm, ok = b.TPM().(*pkgtpm2.TPM2)
			require.True(t, ok)
			t.Cleanup(func() { require.NoError(t, b.Close()) })
		} else {
			b, err = NewBackendWithTPM(&ExternalTPMConfig{TPM: tpm, KeyBackend: keys})
			require.NoError(t, err)
		}
		registry, err := tpmpolicy.NewRegistry(policies, 0)
		require.NoError(t, err)
		svc, err := tpmpolicy.NewService(tpmpolicy.Config{
			Registry:    registry,
			TPM:         tpm,
			PlatformSRK: b.SRKAttributes(),
			Keys:        keys,
			TenantKeys:  tenantKeys,
			Sealer:      tpm,
			Logger:      logger,
		})
		require.NoError(t, err)
		b.SetScopeProvider(svc)
		t.Cleanup(func() { require.NoError(t, svc.Close()) })
		return &instance{
			scopedFixture: &scopedFixture{t: t, ctx: context.Background(), backend: b, svc: svc},
			kv:            kv,
			keys:          keys,
		}
	}
	first = open(nil)
	tpm, ok := first.backend.TPM().(*pkgtpm2.TPM2)
	require.True(t, ok)
	second = open(tpm)
	first.createPolicy("", "boot")
	first.createPolicy("", "other")
	return first, second
}

// halfRemove creates the key under policy "boot" and deletes it with a store
// that fails after the private blob.
func (i *instance) halfRemove() {
	i.t.Helper()
	_, err := i.backend.GenerateKey(i.ctx, ecKey("", replacedCN, "boot"))
	require.NoError(i.t, err)
	removals := 0
	i.kv.beforeRemoval = func() error {
		if removals++; removals > 1 {
			return errRemovalFailed
		}
		return nil
	}
	require.ErrorIs(i.t, i.delete(), errRemovalFailed)
	i.kv.beforeRemoval = nil
	_, err = i.keys.Get(ecKey("", replacedCN, ""), store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(i.t, err, store.ErrBlobNotFound)
}

func (i *instance) delete() error {
	return i.backend.DeleteKey(i.ctx, ecKey("", replacedCN, ""))
}

// beforeFirstRemoval runs step once, before the instance's next removal.
func (i *instance) beforeFirstRemoval(step func()) {
	i.kv.beforeRemoval = func() error {
		i.kv.beforeRemoval = nil
		step()
		return nil
	}
}

// blobs returns the data of the key's blobs by extension.
func (i *instance) blobs() map[types.FSExtension][]byte {
	i.t.Helper()
	stored := map[types.FSExtension][]byte{}
	for _, ext := range []types.FSExtension{
		store.FSEXT_PRIVATE_BLOB, store.FSEXT_PUBLIC_BLOB, store.FSEXT_PLATFORM_POLICY, store.FSEXT_TPM_POLICY,
	} {
		data, err := i.keys.Get(ecKey("", replacedCN, ""), ext)
		if err != nil {
			require.ErrorIs(i.t, err, store.ErrBlobNotFound)
			continue
		}
		stored[ext] = data
	}
	return stored
}

// assigned returns the policy the key is assigned to, or "".
func (i *instance) assigned() string {
	i.t.Helper()
	assignments, err := i.svc.Assignments(i.ctx, "")
	require.NoError(i.t, err)
	for _, a := range assignments {
		if a.ObjectID == tpmpolicy.ObjectID(tpmpolicy.ObjectKey, replacedCN) {
			return a.Policy
		}
	}
	return ""
}

// requireLive proves that the key of policy is whole: its blobs, its policy
// record and its assignment are stored, and it signs.
func (i *instance) requireLive(policy string) {
	i.t.Helper()
	stored := i.blobs()
	require.Contains(i.t, stored, types.FSExtension(store.FSEXT_PRIVATE_BLOB))
	require.Contains(i.t, stored, types.FSExtension(store.FSEXT_PUBLIC_BLOB))
	require.Contains(i.t, stored, types.FSExtension(store.FSEXT_TPM_POLICY))
	assert.Equal(i.t, policy, i.assigned())
	i.signAndVerify(ecKey("", replacedCN, policy))
}

// A cleanup that is held up before its removal leaves the key alone that
// another instance created under the same name in the meantime.
func TestBackend_DeleteKey_KeepsReplacementOfAnotherInstance(t *testing.T) {
	for name, policy := range map[string]string{
		"another policy":  "other",
		"the same policy": "boot",
	} {
		t.Run(name, func(t *testing.T) {
			first, second := newInstances(t)
			first.halfRemove()

			var created map[types.FSExtension][]byte
			first.beforeFirstRemoval(func() {
				require.NoError(t, second.delete())
				_, err := second.backend.GenerateKey(second.ctx, ecKey("", replacedCN, policy))
				require.NoError(t, err)
				created = second.blobs()
			})
			err := first.delete()
			require.NotNil(t, created, "the cleanup was held up")
			assert.ErrorIs(t, err, errBlobStillStored, "a live key is not reported as deleted")
			assert.NotErrorIs(t, err, store.ErrBlobNotFound)

			assert.Equal(t, created, second.blobs())
			second.requireLive(policy)
		})
	}
}

// A cleanup that goes on while another instance has written only the private
// blob of a new key leaves that creation to complete.
func TestBackend_DeleteKey_KeepsCreationBetweenItsWrites(t *testing.T) {
	for name, finishedBefore := range map[string]bool{
		"the other instance finished the deletion": true,
		"the old public blob is still stored":      false,
	} {
		t.Run(name, func(t *testing.T) {
			first, second := newInstances(t)
			first.halfRemove()

			held, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			first.beforeFirstRemoval(func() {
				close(held)
				<-resume
			})
			go func() { done <- first.delete() }()
			<-held

			if finishedBefore {
				require.NoError(t, second.delete())
			}
			creations := 0
			var deleteErr error
			second.kv.beforeCreation = func() {
				if creations++; creations == 2 {
					close(resume)
					deleteErr = <-done
				}
			}
			_, err := second.backend.GenerateKey(second.ctx, ecKey("", replacedCN, "boot"))
			require.NoError(t, err)
			require.GreaterOrEqual(t, creations, 2, "the cleanup ended between the writes")
			assert.ErrorIs(t, deleteErr, errBlobStillStored)
			second.requireLive("boot")
		})
	}
}

// Of two cleanups at once each reports the deletion as finished.
func TestBackend_DeleteKey_TwoCleanupsFinish(t *testing.T) {
	first, second := newInstances(t)
	first.halfRemove()

	overtaken := false
	first.beforeFirstRemoval(func() {
		require.NoError(t, second.delete())
		overtaken = true
	})
	require.NoError(t, first.delete())
	assert.True(t, overtaken)
	assert.Empty(t, first.blobs())
	assert.Empty(t, first.assigned())
	assert.ErrorIs(t, first.delete(), store.ErrBlobNotFound, "nothing is left to finish")
}

// A key that got its private blob back after the deletion missed it is
// reported as stored and keeps its blobs and its assignment. What misses
// another key's blob, or a store that cannot remove conditionally, finishes
// nothing.
func TestFinishDeletion_KeepsWhatItCannotFinish(t *testing.T) {
	attrs := ecKey("", replacedCN, "")
	missing := func(name string) error {
		return &store.BlobReadError{Name: name, Cause: store.ErrBlobNotFound}
	}
	own := missing("system/" + replacedCN + "/" + store.FSEXT_PRIVATE_BLOB)
	unassign := func() error {
		t.Error("the assignment was removed")
		return nil
	}
	keys := tpmblobtest.New(t)
	require.NoError(t, keys.Save(attrs, []byte("new public"), store.FSEXT_PUBLIC_BLOB, false))

	finished, err := finishDeletion(struct{ store.KeyBackend }{keys}, attrs, own, unassign)
	require.NoError(t, err)
	assert.False(t, finished, "no conditional removal")

	require.NoError(t, keys.Save(attrs, []byte("new private"), store.FSEXT_PRIVATE_BLOB, false))
	finished, err = finishDeletion(keys, attrs, own, unassign)
	require.ErrorIs(t, err, errBlobStillStored)
	assert.False(t, finished)

	finished, err = finishDeletion(keys, attrs, missing("system/parent/"+store.FSEXT_PRIVATE_BLOB), unassign)
	require.NoError(t, err)
	assert.False(t, finished, "the parent is missing")

	for _, ext := range []types.FSExtension{store.FSEXT_PRIVATE_BLOB, store.FSEXT_PUBLIC_BLOB} {
		_, err := keys.Get(attrs, ext)
		assert.NoError(t, err)
	}
}
