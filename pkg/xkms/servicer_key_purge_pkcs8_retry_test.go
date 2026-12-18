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
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// These tests drive an interrupted PKCS#8 key delete through the service's
// scheduled purge (go-xkms#2231). The purge resolves a key through the
// backend's listing, so whatever step of the backend delete fails, the next
// purge tick must still find the key under its tenant and finish removing
// every record of it -- the key blob, its metadata record and its
// delete-intent marker -- before the policy record goes.

// purgeFaultStorage fails every removal of a path under failPrefix while
// armed. Its CompareAndDelete is offered only when guarded; otherwise the
// store reads as one without the guarded removal.
type purgeFaultStorage struct {
	storage.Backend
	failPrefix string
	guarded    bool
	armed      atomic.Bool
}

var errInjectedPurgeFault = errors.New("injected delete failure")

func (s *purgeFaultStorage) fails(key string) bool {
	return s.armed.Load() && strings.HasPrefix(key, s.failPrefix)
}

// Delete rejects the faulted paths while armed and delegates everything else.
func (s *purgeFaultStorage) Delete(ctx context.Context, key string) error {
	if s.fails(key) {
		return errInjectedPurgeFault
	}
	return s.Backend.Delete(ctx, key)
}

// CompareAndDelete rejects the faulted paths while armed and delegates the
// rest when guarded.
func (s *purgeFaultStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.guarded {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	if s.fails(key) {
		return false, errInjectedPurgeFault
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// purgeFaultService is a service whose software backend keeps its keys in a
// purgeFaultStorage over an in-memory store, with a key policy store wired.
func purgeFaultService(t *testing.T, failPrefix string, guarded bool) (*XKMSService, *purgeFaultStorage, storage.Backend) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)

	inner := storage.New()
	faults := &purgeFaultStorage{Backend: inner, failPrefix: failPrefix, guarded: guarded}
	provider, err := software.NewBackend(&software.Config{KeyStorage: faults})
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, Initialize(&ServiceConfig{
		Backends:       map[string]Backend{"software": b},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	withKeyPolicyStore(t, svc)
	return svc, faults, inner
}

// storedPathsOf lists every stored path that names the key cn.
func storedPathsOf(t *testing.T, inner storage.Backend, cn string) []string {
	t.Helper()
	all, err := inner.List(context.Background(), "")
	require.NoError(t, err)
	var out []string
	for _, k := range all {
		if strings.Contains(k, cn) {
			out = append(out, k)
		}
	}
	return out
}

// hasPathUnder reports whether paths holds one under prefix.
func hasPathUnder(paths []string, prefix string) bool {
	for _, p := range paths {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// policyFound reports whether the key's policy record is still stored.
func policyFound(t *testing.T, svc *XKMSService, tenant, keyID string) bool {
	t.Helper()
	_, found, err := svc.KeyPolicyStore().Load(context.Background(), tenant, "software", keyID)
	require.NoError(t, err)
	return found
}

// purgeTick runs one scheduled purge past the deletion window.
func purgeTick(svc *XKMSService) error {
	_, err := svc.PurgeAllDueKeys(context.Background(), dueAfterDefaultWindow())
	return err
}

// interruptedPurge schedules the deletion of acme's key cn and runs one purge
// tick with the fault armed, which must fail and keep the policy record. It
// returns what is left of the key in the store.
func interruptedPurge(t *testing.T, svc *XKMSService, faults *purgeFaultStorage, inner storage.Backend, cn string) []string {
	t.Helper()
	storeExportableRSAKey(t, svc, "acme", cn)
	require.NoError(t, svc.DeleteKey(identityCtx("acme"), "software", cn))
	require.True(t, policyFound(t, svc, "acme", cn))

	faults.armed.Store(true)
	require.Error(t, purgeTick(svc), "the interrupted backend delete is reported")
	faults.armed.Store(false)
	assert.True(t, policyFound(t, svc, "acme", cn),
		"the policy record stays while the backend delete is unfinished")
	assert.True(t, tenantSeesKey(t, svc, "acme", cn),
		"what is left of the key stays listed under its tenant for the next tick")
	return storedPathsOf(t, inner, cn)
}

// requirePurgeFinished runs the next purge tick and checks that it removed
// every record of the key and then its policy record.
func requirePurgeFinished(t *testing.T, svc *XKMSService, inner storage.Backend, cn string) {
	t.Helper()
	require.NoError(t, purgeTick(svc))
	assert.Empty(t, storedPathsOf(t, inner, cn), "the next tick removes every record of the key")
	assert.False(t, policyFound(t, svc, "acme", cn), "the policy record goes once the key is gone")
}

// guardModes runs fn against a store with and without the guarded removal.
func guardModes(t *testing.T, fn func(t *testing.T, guarded bool)) {
	for _, guarded := range []bool{true, false} {
		name := "store without guarded removal"
		if guarded {
			name = "store with guarded removal"
		}
		t.Run(name, func(t *testing.T) { fn(t, guarded) })
	}
}

// dueAfterDefaultWindow is a purge time past the default deletion window.
func dueAfterDefaultWindow() time.Time {
	return time.Now().Add(keypolicy.DefaultDeletionWindow + time.Minute)
}

// TestPurgeDueKeys_BlobRemovalFailureIsFinishedNextTick (#3398): a purge
// whose key blob removal fails reports the failure and keeps the policy
// record; the key -- a tenant key with no partition, whose tenant only its
// record or marker names -- stays listed under its tenant, and the next tick
// physically removes the key blob.
func TestPurgeDueKeys_BlobRemovalFailureIsFinishedNextTick(t *testing.T) {
	guardModes(t, func(t *testing.T, guarded bool) {
		svc, faults, inner := purgeFaultService(t, "keys/", guarded)
		left := interruptedPurge(t, svc, faults, inner, "blob-fails")
		require.True(t, hasPathUnder(left, "keys/"), "the failed removal leaves the key blob: %v", left)
		requirePurgeFinished(t, svc, inner, "blob-fails")
	})
}

// TestPurgeDueKeys_RecordRemovalFailureIsFinishedNextTick (#3417): a purge
// whose metadata record removal fails -- on a store with or without the
// guarded removal -- leaves the key blob and the delete-intent marker, keeps
// the policy record, and the next tick removes the key blob, the record and
// the marker before it drops the policy record. The cleanup is reached
// through the purge's own listing, not through a DeleteKey call that carries
// the original attributes.
func TestPurgeDueKeys_RecordRemovalFailureIsFinishedNextTick(t *testing.T) {
	guardModes(t, func(t *testing.T, guarded bool) {
		svc, faults, inner := purgeFaultService(t, "meta/", guarded)
		left := interruptedPurge(t, svc, faults, inner, "record-fails")
		require.True(t, hasPathUnder(left, "keys/"), "the key blob is left: %v", left)
		require.True(t, hasPathUnder(left, "deleting/"), "the delete-intent marker is left: %v", left)
		requirePurgeFinished(t, svc, inner, "record-fails")
	})
}

// TestPurgeDueKeys_MarkerLeftAfterBlobRemovalIsFinishedNextTick (#3431): a
// purge that removes the key blob and then fails to remove its delete-intent
// marker keeps the policy record, and the marker -- the only record of the
// key left, which names its tenant -- stays listed under that tenant, so the
// next tick reaches it through the purge's listing and removes it before it
// drops the policy record.
func TestPurgeDueKeys_MarkerLeftAfterBlobRemovalIsFinishedNextTick(t *testing.T) {
	guardModes(t, func(t *testing.T, guarded bool) {
		svc, faults, inner := purgeFaultService(t, "deleting/", guarded)
		left := interruptedPurge(t, svc, faults, inner, "marker-fails")
		require.False(t, hasPathUnder(left, "keys/"), "the key blob is gone: %v", left)
		require.False(t, hasPathUnder(left, "meta/"), "the metadata record is gone: %v", left)
		require.True(t, hasPathUnder(left, "deleting/"), "the delete-intent marker is left: %v", left)
		requirePurgeFinished(t, svc, inner, "marker-fails")
	})
}
