package xkms

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
)

// rotateOnLimitService is a scheduler-ready service with an AES-GCM key
// ("aead") and a ChaCha20-Poly1305 key ("chacha").
func rotateOnLimitService(t *testing.T) *XKMSService {
	t.Helper()
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "chacha", "chacha20-poly1305", 0)
	return svc
}

// policyRecordOf is keyID's stored policy record.
func policyRecordOf(t *testing.T, svc *XKMSService, keyID string) *keypolicy.Record {
	t.Helper()
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	rec, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	require.True(t, found)
	return rec
}

func encryptOnce(t *testing.T, svc *XKMSService, keyID string) *transport.EncryptResponse {
	t.Helper()
	enc, err := svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: keyID, Plaintext: []byte("pt")})
	require.NoError(t, err)
	return enc
}

func decryptOf(svc *XKMSService, keyID string, enc *transport.EncryptResponse) error {
	_, err := svc.Decrypt(ctxFor(""), &transport.DecryptRequest{
		Backend: "software", KeyID: keyID, Ciphertext: enc.Ciphertext, Nonce: enc.Nonce, Tag: enc.Tag, GCMNonceMode: enc.GCMNonceMode, KeyVersion: enc.KeyVersion,
	})
	return err
}

// The use that crosses the rotate-on-limit threshold (the critical level by
// default) marks the key due once, and no rotation runs in the operation; at
// 100% before a tick encrypt is refused and decrypt still works; the next
// tick rotates the key and the counters restart at the new version. The
// same holds for an AES-GCM key and a ChaCha20-Poly1305 key.
func TestRotateOnLimit_CrossingMarksDueOnceAndTheTickRotates(t *testing.T) {
	for _, keyID := range []string{"aead", "chacha"} {
		t.Run(keyID, func(t *testing.T) {
			if keyID == "chacha" && !fipstest.OutsideFIPS(t) {
				return
			}
			svc := rotateOnLimitService(t)
			_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: keyID, MaxOperations: 20})
			require.NoError(t, err)
			scheduled := time.Now().Add(time.Hour)
			setScheduledRotation(t, svc, keyID, true, scheduled)

			var first *transport.EncryptResponse
			for i := range 18 { // 90%: below the threshold
				enc := encryptOnce(t, svc, keyID)
				if i == 0 {
					first = enc
				}
			}
			rot := rotationOf(t, svc, keyID)
			assert.Equal(t, scheduled.Unix(), rot.NextRotation, "not due below the threshold")
			assert.Zero(t, rot.Deadline)

			encryptOnce(t, svc, keyID) // 95%: crosses the critical level
			rot = rotationOf(t, svc, keyID)
			marked := rot.NextRotation
			assert.LessOrEqual(t, marked, time.Now().Unix(), "the crossing use marks the key due")
			assert.Equal(t, scheduled.Unix(), rot.Deadline, "the schedule's deadline is kept")
			assert.Equal(t, uint32(1), currentVersion(t, svc, keyID), "no rotation inside the operation")

			encryptOnce(t, svc, keyID) // 100%
			rot = rotationOf(t, svc, keyID)
			assert.Equal(t, marked, rot.NextRotation, "a later use does not mark it again")
			assert.Equal(t, scheduled.Unix(), rot.Deadline)

			_, err = svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: keyID, Plaintext: []byte("pt")})
			var limit *keypolicy.SafetyLimitError
			require.True(t, errors.As(err, &limit), "at 100%% before a tick encrypt is refused: %v", err)
			require.NoError(t, decryptOf(svc, keyID, first), "decrypt still works")

			now := time.Now()
			rotated, err := svc.RotateDueKeys(context.Background(), "", now)
			require.NoError(t, err)
			assert.Equal(t, []string{keyID}, rotated, "the next tick rotates the key")
			assert.Equal(t, uint32(2), currentVersion(t, svc, keyID))
			rec := policyRecordOf(t, svc, keyID)
			assert.Equal(t, uint32(2), rec.Usage.Version, "the counters restart at the new version")
			assert.Zero(t, rec.Usage.SafetyOperations())
			assert.Zero(t, rec.Rotation.Deadline, "the rotation clears the kept deadline")
			assert.Greater(t, rec.Rotation.NextRotation, now.Unix(), "the schedule moves on")

			encryptOnce(t, svc, keyID)
			require.NoError(t, decryptOf(svc, keyID, first), "the old version still decrypts")
			rotated, err = svc.RotateDueKeys(context.Background(), "", now)
			require.NoError(t, err)
			assert.Empty(t, rotated, "nothing is due on the tick after")
		})
	}
}

// RFC 8439 §4 bounds a ChaCha20-Poly1305 key far above the 2^32 invocations
// NIST SP 800-38D §8.3 allows an AES-GCM key: a ChaCha20-Poly1305 operation
// limit above 2^32 is accepted and rotates on its threshold, and the
// AES-GCM one is refused.
func TestRotateOnLimit_ChaCha20Poly1305LimitsPerRFC8439(t *testing.T) {
	if !fipstest.OutsideFIPS(t) {
		return
	}
	svc := rotateOnLimitService(t)
	over := uint64(keypolicy.MaxGCMInvocations) + 1
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: over})
	var invalid *InvalidKeyPolicyError
	require.True(t, errors.As(err, &invalid), "AES-GCM over 2^32 is refused: %v", err)

	limit := uint64(1) << 33
	_, err = svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "chacha", MaxOperations: limit, RotateAtPercent: 50})
	require.NoError(t, err)
	setScheduledRotation(t, svc, "chacha", true, time.Now().Add(time.Hour))
	k, err := svc.resolveKeyIn(context.Background(), "software", "chacha")
	require.NoError(t, err)
	// Bring the counters to one use below the threshold.
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Usage.Version = 1
		rec.Usage.Operations = rec.Usage.OperationsBase + limit/2 - 1
		return nil
	})
	require.NoError(t, err)

	encryptOnce(t, svc, "chacha")
	assert.LessOrEqual(t, rotationOf(t, svc, "chacha").NextRotation, time.Now().Unix(), "the 2^32nd use, half of 2^33, marks the key due")
	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"chacha"}, rotated)
}

// rotate_at_percent sets the threshold and is refused outside 0 to 100.
func TestRotateOnLimit_RotateAtPercent(t *testing.T) {
	svc := rotateOnLimitService(t)
	for _, bad := range []int32{-1, 101} {
		_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10, RotateAtPercent: bad})
		var invalid *InvalidKeyPolicyError
		require.True(t, errors.As(err, &invalid), "rotate_at_percent %d: %v", bad, err)
		assert.Equal(t, "rotate_at_percent", invalid.Field)
	}

	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10, RotateAtPercent: 50})
	require.NoError(t, err)
	assert.Equal(t, int32(50), policyRecordOf(t, svc, "aead").Safety.RotateAtPercent)
	scheduled := time.Now().Add(time.Hour)
	setScheduledRotation(t, svc, "aead", true, scheduled)
	for range 4 {
		encryptOnce(t, svc, "aead")
	}
	assert.Equal(t, scheduled.Unix(), rotationOf(t, svc, "aead").NextRotation, "40%: not due")
	encryptOnce(t, svc, "aead")
	assert.LessOrEqual(t, rotationOf(t, svc, "aead").NextRotation, time.Now().Unix(), "50%: due")
}

// A key the scheduler does not rotate (no auto_rotate) is not marked: its
// limit refuses it at 100%, as before.
func TestRotateOnLimit_WithoutAutoRotateIsNotMarked(t *testing.T) {
	svc := rotateOnLimitService(t)
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 2})
	require.NoError(t, err)
	scheduled := time.Now().Add(time.Hour)
	setScheduledRotation(t, svc, "aead", false, scheduled)
	encryptOnce(t, svc, "aead")
	encryptOnce(t, svc, "aead")
	rot := rotationOf(t, svc, "aead")
	assert.Equal(t, scheduled.Unix(), rot.NextRotation)
	assert.Zero(t, rot.Deadline)
}

// A key whose policy sets rotation_required is not refused when a use marks
// it due: rotation_required enforces the schedule's deadline, so encrypt
// below the limit and decrypt still work before the tick.
func TestRotateOnLimit_RotationRequiredKeepsTheScheduleDeadline(t *testing.T) {
	svc := rotateOnLimitService(t)
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10, RotateAtPercent: 50})
	require.NoError(t, err)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(time.Hour))
	k, err := svc.resolveKeyIn(context.Background(), "software", "aead")
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Policy = &keypolicy.Policy{RotationRequired: true}
		return nil
	})
	require.NoError(t, err)

	var first *transport.EncryptResponse
	for i := range 5 {
		enc := encryptOnce(t, svc, "aead")
		if i == 0 {
			first = enc
		}
	}
	require.LessOrEqual(t, rotationOf(t, svc, "aead").NextRotation, time.Now().Unix(), "marked due")
	encryptOnce(t, svc, "aead")
	require.NoError(t, decryptOf(svc, "aead", first))
}

// The host's callback hears each rise of a key's safety level once, after
// the use is recorded and outside the key's lock: a callback that uses the
// same key does not deadlock.
func TestRotateOnLimit_OnSafetyLevelReportsEachRiseOnce(t *testing.T) {
	svc := rotateOnLimitService(t)
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 20})
	require.NoError(t, err)
	probe := encryptOnce(t, svc, "aead") // 5%

	var mu sync.Mutex
	var levels []string
	var keys []SafetyKey
	svc.SetOnSafetyLevel(func(key SafetyKey, level string) {
		mu.Lock()
		levels = append(levels, level)
		keys = append(keys, key)
		mu.Unlock()
		assert.NoError(t, decryptOf(svc, "aead", probe), "the callback can use the key")
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 19 { // to 100%
			if _, err := svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("pt")}); err != nil {
				t.Errorf("encrypt: %v", err)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the callback ran under the key's lock")
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{keypolicy.LevelWarning, keypolicy.LevelCritical, keypolicy.LevelExceeded}, levels)
	for _, key := range keys {
		assert.Equal(t, SafetyKey{Tenant: "", Backend: "software", KeyID: "aead"}, key)
	}

	svc.SetOnSafetyLevel(nil)
	_, err = svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("pt")})
	require.Error(t, err, "at the limit")
}
