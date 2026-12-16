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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

func TestKeyMetadata_ReportsUsageCounters(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 4, WarningPercent: 50})
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
		require.NoError(t, err)
	}

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(2), stats.Uses)
	assert.Equal(t, map[string]uint64{string(keypolicy.OpEncrypt): 2}, stats.Operations)
	assert.Equal(t, uint64(2), stats.SafetyOperations)
	assert.Equal(t, uint64(12), stats.Bytes)
	assert.Equal(t, keypolicy.LevelWarning, stats.SafetyLevel)
	assert.InDelta(t, 50.0, stats.UsagePercent, 0.001)
	assert.NotZero(t, got.Metadata.LastUsedAt)
}

func TestKeyMetadata_CountsUsageWithoutLimits(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	for i := 0; i < 3; i++ {
		_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
		require.NoError(t, err)
	}

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(3), stats.Uses)
	assert.Equal(t, map[string]uint64{string(keypolicy.OpEncrypt): 3}, stats.Operations)
	assert.NotZero(t, got.Metadata.LastUsedAt)
}

func TestKeyMetadata_UpdateAfterUseInitializesRecord(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
	require.NoError(t, err)

	_, err = svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{Backend: "software", KeyID: "aead", Name: "named"})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.NotZero(t, got.Metadata.CreatedAt)
	assert.Equal(t, uint64(1), got.Metadata.UsageStats.Uses)
}

func TestKeyMetadata_RotationAdvancesUsageWithoutLimits(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
	require.NoError(t, err)
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Metadata.Version)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Zero(t, stats.SafetyOperations)
	assert.Zero(t, stats.Bytes)
	assert.Equal(t, uint64(1), stats.Uses)
	assert.Equal(t, map[string]uint64{string(keypolicy.OpEncrypt): 1}, stats.Operations)
}

func TestKeyMetadata_ClearingSafetyKeepsUsageCounters(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 4})
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
		require.NoError(t, err)
	}
	_, err = svc.ClearKeySafety(ctx, keyRequest("aead"))
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(2), stats.Uses)
	assert.Equal(t, map[string]uint64{string(keypolicy.OpEncrypt): 2}, stats.Operations)
}

// Setting a safety limit starts the limit's count, but the version's usage
// history stays reported.
func TestKeyMetadata_SettingSafetyKeepsUsageHistory(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 4096)})
	require.NoError(t, err)
	_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxBytes: 8192})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(4096), stats.Bytes)
	assert.Equal(t, uint64(1), stats.Uses, "the use before the limit stays in the history")
	assert.Zero(t, stats.SafetyOperations, "the limit counts from when it is set")
	assert.Zero(t, stats.UsagePercent, "the limit counts from when it is set")

	// The limit itself still counts from when it was set: 8 KiB more fits.
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 8000)})
	require.NoError(t, err)
}

// The usage stats report the safety operations the limit counts: after a
// limit is reset they match UsagePercent and the safety report, while Uses
// keeps the version total.
func TestKeyMetadata_SafetyOperationsCountFromLimitReset(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	encrypt := &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")}
	const before, after = 3, 2
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10})
	require.NoError(t, err)
	for range before {
		_, err = svc.Encrypt(ctx, encrypt)
		require.NoError(t, err)
	}
	_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10})
	require.NoError(t, err)
	for range after {
		_, err = svc.Encrypt(ctx, encrypt)
		require.NoError(t, err)
	}

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(before+after), stats.Uses, "the version total")
	assert.Equal(t, uint64(after), stats.SafetyOperations, "counted since the limit was reset")
	assert.InDelta(t, 20.0, stats.UsagePercent, 0.001)

	report, err := svc.SafetyReport(ctx, &transport.SafetyReportRequest{Format: "json"})
	require.NoError(t, err)
	require.Len(t, report.AllItems, 1)
	assert.Equal(t, stats.SafetyOperations, report.AllItems[0].OperationsUsed)
	assert.InDelta(t, stats.UsagePercent, report.AllItems[0].UsagePercent, 0.001)
}

// Only AEAD encryptions count as safety operations: an RSA-OAEP or AES-CBC
// encryption is a use of the key, not an AEAD invocation.
func TestKeyMetadata_OnlyAEADEncryptionsAreSafetyOperations(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "oaep", KeyType: "encryption", Algorithm: "rsa", KeySize: 2048,
	})
	require.NoError(t, err)
	_, err = svc.EncryptAsym(ctx, &transport.EncryptAsymRequest{Backend: "software", KeyID: "oaep", Plaintext: []byte("secret"), Hash: "SHA-256"})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("oaep"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(1), stats.Uses)
	assert.Zero(t, stats.SafetyOperations, "RSA-OAEP")
	assert.Zero(t, stats.Bytes, "RSA-OAEP")

	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	require.NoError(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
	require.NoError(t, err)
	got, err = svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	stats = got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(2), stats.Uses)
	assert.Equal(t, uint64(1), stats.SafetyOperations, "only the AEAD encryption")
	assert.Equal(t, uint64(6), stats.Bytes)
}

// TestKeyMetadata_DeletedKeyLeavesNoCounters checks that deleting an
// unversioned key removes its policy record: a new key created under the
// same ID reports its own usage, not its predecessor's.
func TestKeyMetadata_DeletedKeyLeavesNoCounters(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	generate := func() {
		_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
			Backend: "software", KeyID: "reused", KeyType: "encryption", Algorithm: "rsa", KeySize: 2048,
		})
		require.NoError(t, err)
	}
	generate()
	_, err := svc.EncryptAsym(ctx, &transport.EncryptAsymRequest{Backend: "software", KeyID: "reused", Plaintext: []byte("secret"), Hash: "SHA-256"})
	require.NoError(t, err)
	require.NoError(t, svc.DeleteKey(ctx, "software", "reused"))
	// DeleteKey schedules the deletion; the purge after the window frees the ID.
	purged, err := svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	require.Equal(t, []string{"reused"}, purged)

	generate()
	got, err := svc.GetKeyMetadata(ctx, keyRequest("reused"))
	require.NoError(t, err)
	if stats := got.Metadata.UsageStats; stats != nil {
		assert.Zero(t, stats.Uses, "the new key inherits no uses")
	}
}

// Without a policy store nothing counts uses, so metadata reports no usage
// statistics rather than zero counts for a key that has been used.
func TestKeyMetadata_NoPolicyStoreOmitsUsageStats(t *testing.T) {
	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(nil)
	ctx := ctxFor("")
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.Nil(t, got.Metadata.UsageStats)
}

// The subject whose metadata update creates a key's policy record is the
// owner metadata reports.
func TestKeyMetadata_UpdateBySubjectRecordsOwner(t *testing.T) {
	svc := keyManagementService(t)
	alice := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice"})

	_, err := svc.UpdateKeyMetadata(alice, &transport.UpdateKeyMetadataRequest{
		Backend: "software", KeyID: "aead", Description: "payments",
	})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctxFor(""), keyRequest("aead"))
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Metadata.Owner)
	assert.Equal(t, "payments", got.Metadata.Description)
}

func TestKeyMetadata_UnusedKeyReportsZeroUsage(t *testing.T) {
	svc := keyManagementService(t)
	got, err := svc.GetKeyMetadata(ctxFor(""), keyRequest("signer"))
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Zero(t, stats.Uses)
	assert.Empty(t, stats.Operations)
	assert.Empty(t, stats.SafetyLevel, "a key without a safety limit has no safety level")
}

// Uses counted while the key had no usage limit do not consume a limit set
// afterwards: the limit counts from the moment it is set.
func TestKeyPolicy_UsageLimitCountsEarlierUses(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	encrypt := func() error {
		_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
		return err
	}
	// Ten uses under no limit are counted for reporting only: the SPEC row
	// reports usage and does not change access policy, so a limit installed
	// afterwards counts the uses made under it, not the earlier ones.
	for i := 0; i < 10; i++ {
		require.NoError(t, encrypt())
	}
	_, err := svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "aead", Policy: &transport.KeyPolicy{MaxUsageCount: 10}})
	require.NoError(t, err)
	for i := 0; i < 10; i++ {
		require.NoError(t, encrypt(), "use %d under a newly installed limit of ten", i+1)
	}
	require.Error(t, encrypt(), "the eleventh use under a limit of ten")

	// Uses counted under a limit stay counted: raising it allows exactly
	// the difference.
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "aead", Policy: &transport.KeyPolicy{MaxUsageCount: 12}})
	require.NoError(t, err)
	require.NoError(t, encrypt())
	require.NoError(t, encrypt())
	require.Error(t, encrypt())

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.Equal(t, uint64(22), got.Metadata.UsageStats.Uses, "every admitted use is still reported")
}
