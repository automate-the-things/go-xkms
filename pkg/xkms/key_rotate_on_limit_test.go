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
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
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

// An unauthenticated mode the backend ignores is charged after the backend
// ran (meterLate), to the version that encrypted. A rotation recorded in the
// key's policy record before that charge refuses the call with a
// *KeyVersionMissingError: the new version's counters stay at zero and it is
// not marked due for the old version's use.
func TestRotateOnLimit_LateMeterSparesTheNewVersion(t *testing.T) {
	svc := rotateOnLimitService(t)
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 1})
	require.NoError(t, err)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(time.Hour))
	blind := installModeBlind(t, svc)
	blind.onEncrypt = func() {
		blind.onEncrypt = nil // the retry below runs without a rotation
		rotate(t, svc, "", "aead")
	}

	_, err = svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	var missing *KeyVersionMissingError
	require.True(t, errors.As(err, &missing), "the late charge is refused: %v", err)
	assert.Equal(t, uint32(1), missing.Version)
	require.Equal(t, uint32(2), currentVersion(t, svc, "aead"), "the rotation landed")

	rec := policyRecordOf(t, svc, "aead")
	assert.Equal(t, uint32(2), rec.Usage.Version)
	assert.Zero(t, rec.Usage.SafetyOperations(), "the new version is not charged")
	assert.Zero(t, rec.Usage.SafetyBytes())
	assert.Greater(t, rec.Rotation.NextRotation, time.Now().Unix(), "the new version is not due")
	assert.Zero(t, rec.Rotation.Deadline)

	// The caller retries, and the retry is charged to the new version.
	_, err = svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), policyRecordOf(t, svc, "aead").Usage.SafetyOperations())
}

// A rotation is paused after it has recorded version 2 and disabled version
// 1, and before it moves the policy record: the cached key and the counters
// both still name version 1. The late charge of an encryption that ran on
// version 1 is refused all the same, no ciphertext of the disabled version is
// returned, and the denial names version 1.
func TestRotateOnLimit_LateMeterReadsTheCommittedVersion(t *testing.T) {
	svc := rotateOnLimitService(t)
	events := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(events)
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10})
	require.NoError(t, err)
	setRetainedRotation(t, svc, "aead", 1, time.Now().Add(-time.Minute))

	committed, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	svc.versionCommittedHook = func(string) { close(committed); <-resume }
	var rotateErr error
	blind := installModeBlind(t, svc)
	blind.onEncrypt = func() {
		blind.onEncrypt = nil // the retry below runs without a rotation
		go func() {
			defer close(done)
			_, rotateErr = svc.RotateDueKeys(context.Background(), "", time.Now())
		}()
		select {
		case <-committed:
		case <-done:
			t.Error("the rotation ended before it recorded its version")
		}
	}
	encrypt := func() (*transport.EncryptResponse, error) {
		return svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	}

	resp, err := encrypt()
	paused, states := policyRecordOf(t, svc, "aead"), statesOf(t, svc, "aead")
	close(resume)
	<-done
	require.NoError(t, rotateErr)

	assert.Equal(t, uint32(1), paused.Usage.Version, "the policy record was not moved yet")
	assert.Zero(t, paused.Usage.SafetyOperations(), "the refused charge moves no counter")
	assert.Equal(t, keyversion.StateDisabled, states[1], "version 1 was disabled")
	var missing *KeyVersionMissingError
	require.ErrorAs(t, err, &missing, "the late charge is refused")
	assert.Equal(t, uint32(1), missing.Version)
	assert.Nil(t, resp, "no ciphertext under the disabled version")
	uses := keyUseEvents(events, "aead")
	require.Len(t, uses, 2, "the allowed use, then its refusal")
	assert.Equal(t, audit.OutcomeDeny, uses[1].Outcome)
	assert.Equal(t, KeyUseReasonVersionUnavailable, uses[1].Details["reason"])
	assert.Equal(t, "1", uses[1].Details["version"])

	// The caller retries, and the retry is charged to the new version.
	svc.versionCommittedHook = nil
	resp, err = encrypt()
	require.NoError(t, err)
	assert.Equal(t, uint32(2), resp.KeyVersion)
	rec := policyRecordOf(t, svc, "aead")
	assert.Equal(t, uint32(2), rec.Usage.Version)
	assert.Equal(t, uint64(1), rec.Usage.SafetyOperations())
}

// One use that passes two levels at once reports each, in rising order:
// 70% to 96% of a bytes limit reports warning and critical, and 70% to
// 100% reports critical and exceeded too.
func TestRotateOnLimit_OneBatchReportsEachLevel(t *testing.T) {
	if !fipstest.OutsideFIPS(t) {
		return
	}
	svc := rotateOnLimitService(t)
	var mu sync.Mutex
	got := map[string][]string{}
	svc.SetOnSafetyLevel(func(key SafetyKey, level string) {
		mu.Lock()
		got[key.KeyID] = append(got[key.KeyID], level)
		mu.Unlock()
	})
	t.Cleanup(func() { svc.SetOnSafetyLevel(nil) })

	for keyID, n := range map[string]int{"aead": 26, "chacha": 30} {
		_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: keyID, MaxBytes: 100})
		require.NoError(t, err)
		k, err := svc.resolveKeyIn(context.Background(), "software", keyID)
		require.NoError(t, err)
		_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
			rec.Usage.Version = 1
			rec.Usage.Bytes = rec.Usage.BytesBase + 70
			return nil
		})
		require.NoError(t, err)
		_, err = svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: keyID, Plaintext: make([]byte, n)})
		require.NoError(t, err)
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{keypolicy.LevelWarning, keypolicy.LevelCritical}, got["aead"], "70% -> 96%")
	assert.Equal(t, []string{keypolicy.LevelWarning, keypolicy.LevelCritical, keypolicy.LevelExceeded}, got["chacha"], "70% -> 100%")
}

// Saving a rotation policy keeps the due mark a use left, unless the
// operator names another time or stops automatic rotation: a client that
// saves back what it read, before or after that use, leaves a
// rotation_required key usable, decrypt included, and the next tick rotates it; a save with NextRotation 0 leaves
// it due; another time replaces the mark; auto-rotate off drops it.
func TestRotateOnLimit_PolicySaveKeepsTheDeadline(t *testing.T) {
	// marked is a service whose "aead" key, with rotation_required, a use
	// has marked due; it returns the schedule's deadline and a ciphertext.
	marked := func(t *testing.T) (*XKMSService, int64, *transport.EncryptResponse) {
		svc := rotateOnLimitService(t)
		_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10, RotateAtPercent: 50})
		require.NoError(t, err)
		scheduled := time.Now().Add(time.Hour)
		setScheduledRotation(t, svc, "aead", true, scheduled)
		k, err := svc.resolveKeyIn(context.Background(), "software", "aead")
		require.NoError(t, err)
		_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
			rec.Policy = &keypolicy.Policy{RotationRequired: true}
			return nil
		})
		require.NoError(t, err)
		first := encryptOnce(t, svc, "aead")
		for range 4 {
			encryptOnce(t, svc, "aead")
		}
		rot := rotationOf(t, svc, "aead")
		require.LessOrEqual(t, rot.NextRotation, time.Now().Unix(), "marked due")
		require.Equal(t, scheduled.Unix(), rot.Deadline)
		return svc, scheduled.Unix(), first
	}
	save := func(t *testing.T, svc *XKMSService, p *transport.RotationPolicy) {
		_, err := svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "aead", Policy: p})
		require.NoError(t, err)
	}

	t.Run("save back what was read", func(t *testing.T) {
		svc, deadline, first := marked(t)
		before := rotationOf(t, svc, "aead").NextRotation
		got, err := svc.GetKeyRotationPolicy(ctxFor(""), keyRequest("aead"))
		require.NoError(t, err)
		save(t, svc, got.Policy)
		rot := rotationOf(t, svc, "aead")
		assert.Equal(t, before, rot.NextRotation, "still due")
		assert.Equal(t, deadline, rot.Deadline, "the schedule's deadline is kept")
		require.NoError(t, decryptOf(svc, "aead", first), "rotation_required does not refuse the key")
		rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
		require.NoError(t, err)
		assert.Equal(t, []string{"aead"}, rotated, "the next tick rotates it")
	})

	t.Run("read, cross, save", func(t *testing.T) {
		svc := rotateOnLimitService(t)
		_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 2, RotateAtPercent: 50})
		require.NoError(t, err)
		scheduled := time.Now().Add(time.Hour).Unix()
		setScheduledRotation(t, svc, "aead", true, time.Unix(scheduled, 0))
		read, err := svc.GetKeyRotationPolicy(ctxFor(""), keyRequest("aead"))
		require.NoError(t, err)
		require.Equal(t, scheduled, read.Policy.NextRotation)

		encryptOnce(t, svc, "aead") // 50%: marks the key due
		marked := rotationOf(t, svc, "aead").NextRotation
		require.LessOrEqual(t, marked, time.Now().Unix(), "marked due")

		save(t, svc, read.Policy)
		rot := rotationOf(t, svc, "aead")
		assert.Equal(t, marked, rot.NextRotation, "still due")
		assert.Equal(t, scheduled, rot.Deadline, "the schedule's deadline is kept")
		rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
		require.NoError(t, err)
		assert.Equal(t, []string{"aead"}, rotated, "the next tick rotates it")
	})

	t.Run("NextRotation 0", func(t *testing.T) {
		svc, deadline, _ := marked(t)
		before := rotationOf(t, svc, "aead").NextRotation
		save(t, svc, &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 3600})
		rot := rotationOf(t, svc, "aead")
		assert.Equal(t, before, rot.NextRotation, "still due")
		assert.Equal(t, deadline, rot.Deadline)

		now := time.Now().Unix()
		save(t, svc, &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 7200})
		rot = rotationOf(t, svc, "aead")
		assert.Equal(t, before, rot.NextRotation, "still due under a new interval")
		assert.GreaterOrEqual(t, rot.Deadline, now+7200, "the deadline follows the new schedule")
		assert.LessOrEqual(t, rot.Deadline, time.Now().Unix()+7200)
		rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
		require.NoError(t, err)
		assert.Equal(t, []string{"aead"}, rotated)
	})

	t.Run("another time", func(t *testing.T) {
		svc, _, _ := marked(t)
		at := time.Now().Add(2 * time.Hour).Unix()
		save(t, svc, &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: at})
		rot := rotationOf(t, svc, "aead")
		assert.Equal(t, at, rot.NextRotation, "the operator's time replaces the mark")
		assert.Zero(t, rot.Deadline)
	})

	t.Run("auto-rotate off", func(t *testing.T) {
		svc, _, _ := marked(t)
		save(t, svc, &transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600})
		rot := rotationOf(t, svc, "aead")
		assert.Greater(t, rot.NextRotation, time.Now().Unix(), "the mark is gone")
		assert.Zero(t, rot.Deadline)
	})
}

// A policy saved after a rotation whose bookkeeping is still open does not
// carry the replaced version's due mark onto the new version: the next tick
// clears the mark and sets the schedule, and rotates nothing.
func TestRotateOnLimit_PolicySaveDropsAReplacedVersionsMark(t *testing.T) {
	svc := rotateOnLimitService(t)
	_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 2, RotateAtPercent: 50})
	require.NoError(t, err)
	setScheduledRotation(t, svc, "aead", true, time.Now().Add(time.Hour))
	encryptOnce(t, svc, "aead") // 50%: marks the key due

	k, err := svc.resolveKeyIn(context.Background(), "software", "aead")
	require.NoError(t, err)
	marked, err := svc.loadPolicyRecord(context.Background(), k)
	require.NoError(t, err)
	require.NotZero(t, marked.Rotation.Deadline, "marked due")
	_, err = svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	// The record as it stands when the rotation's bookkeeping failed.
	_, err = svc.updatePolicyRecord(context.Background(), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation, rec.Usage = marked.Rotation, marked.Usage
		return nil
	})
	require.NoError(t, err)

	_, err = svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{
		Backend: "software", KeyID: "aead",
		Policy: &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 3600},
	})
	require.NoError(t, err)
	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, rotated, "the new version is not rotated for the old one's use")
	rot := rotationOf(t, svc, "aead")
	assert.Greater(t, rot.NextRotation, time.Now().Unix())
	assert.Zero(t, rot.Deadline)
	assert.Equal(t, uint32(2), rot.ScheduledVersion)
}
