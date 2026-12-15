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
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// policyKV is the policy store's datastore with two test seams: every
// compare-and-swap loses while conflict is set, and onRead runs once, at the
// next read after it is armed.
type policyKV struct {
	*qrdbsdk.MemoryKVStore
	conflict atomic.Bool
	armed    atomic.Bool
	onRead   func()
}

func (s *policyKV) read() {
	if s.armed.CompareAndSwap(true, false) {
		s.onRead()
	}
}

func (s *policyKV) Get(ctx context.Context, key string) ([]byte, error) {
	s.read()
	return s.MemoryKVStore.Get(ctx, key)
}

func (s *policyKV) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	s.read()
	return s.MemoryKVStore.QueryIndex(ctx, indexName, value)
}

func (s *policyKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if s.conflict.Load() {
		return false, nil
	}
	return s.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
}

func policyKVService(t *testing.T) (*XKMSService, *policyKV) {
	t.Helper()
	kv := &policyKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	store, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(store)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	return svc, kv
}

func encryptAEAD(t *testing.T, svc *XKMSService, n int) {
	t.Helper()
	_, err := svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, n)})
	require.NoError(t, err)
}

// A rotation whose new version is committed reports it, even when moving the
// usage counters to it fails; the next use moves them instead.
func TestRotateKey_CommittedVersionSurvivesAFailedReconciliation(t *testing.T) {
	svc, kv := policyKVService(t)
	ctx := ctxFor("")
	encryptAEAD(t, svc, 6)

	kv.conflict.Store(true)
	resp, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), resp.KeyVersion)
	kv.conflict.Store(false)

	encryptAEAD(t, svc, 4)
	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Metadata.Version, "no second version")
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(2), stats.Uses)
	assert.Equal(t, uint64(1), stats.SafetyOperations, "the new version's counters")
	assert.Equal(t, uint64(4), stats.Bytes)
}

// Metadata reports a version with that version's counters, even when a
// rotation lands between resolving the key and reading its record.
func TestKeyMetadata_RotationBetweenReadsKeepsVersionAndCountersTogether(t *testing.T) {
	svc, kv := policyKVService(t)
	ctx := ctxFor("")
	encryptAEAD(t, svc, 6)

	kv.onRead = func() {
		_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
		require.NoError(t, err)
	}
	kv.armed.Store(true)
	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	require.False(t, kv.armed.Load(), "the interleaved rotation never ran")

	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	switch got.Metadata.Version {
	case 1:
		assert.Equal(t, uint64(1), stats.SafetyOperations)
		assert.Equal(t, uint64(6), stats.Bytes)
	case 2:
		assert.Zero(t, stats.SafetyOperations)
		assert.Zero(t, stats.Bytes)
	default:
		t.Fatalf("version %d", got.Metadata.Version)
	}
}

// Metadata of a key rotated since its last use reports the current version
// with no use of it, not the previous version's counters.
func TestKeyMetadata_RotatedKeyReportsTheCurrentVersionsCounters(t *testing.T) {
	svc, kv := policyKVService(t)
	ctx := ctxFor("")
	encryptAEAD(t, svc, 6)
	kv.conflict.Store(true)
	_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	kv.conflict.Store(false)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Metadata.Version)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Zero(t, stats.SafetyOperations)
	assert.Zero(t, stats.Bytes)
	assert.Equal(t, uint64(1), stats.Uses)
}
