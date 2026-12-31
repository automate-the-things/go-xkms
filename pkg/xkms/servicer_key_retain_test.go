// Copyright (c) 2025 Jeremy Hahn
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

// Tests for slice 3 of row kms-rotation-scheduler (#2417): after a scheduled
// rotation the versions older than retain_versions are disabled and never
// deleted, every scheduled rotation and failure is audited with the actor
// "scheduler", and the keys a tick leaves overdue are counted.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/claimclock"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// setRetainedRotation stores an automatic rotation policy on keyID that
// keeps retain versions and whose next rotation is at next.
func setRetainedRotation(t *testing.T, svc *XKMSService, keyID string, retain int32, next time.Time) {
	t.Helper()
	ctx := context.Background()
	k, err := svc.resolveKeyIn(ctx, "software", keyID)
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: next.Unix(), RetainVersions: retain}
		return nil
	})
	require.NoError(t, err)
}

// statesOf returns the state the store records for each version of keyID.
func statesOf(t *testing.T, svc *XKMSService, keyID string) map[uint32]keyversion.State {
	t.Helper()
	store, err := svc.requireVersionStore()
	require.NoError(t, err)
	rec, found, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	require.True(t, found)
	out := make(map[uint32]keyversion.State, len(rec.Versions))
	for _, v := range rec.Versions {
		out[v.Number] = v.State
	}
	return out
}

// A scheduled rotation of a key that keeps two versions disables the
// versions older than the newest two and deletes none: every version keeps
// its backend key. A version a person enables again stays enabled until the
// next scheduled rotation, and retain_versions 0 keeps every version.
func TestRetainVersions_DisablesAndNeverDeletes(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "keepall", "aes-256-gcm", 0)
	for range 2 {
		for _, keyID := range []string{"aead", "keepall"} {
			setRetainedRotation(t, svc, keyID, 0, time.Now().Add(-time.Minute))
		}
		_, err := svc.RotateDueKeys(context.Background(), "", time.Now())
		require.NoError(t, err)
	}
	require.Equal(t, uint32(3), currentVersion(t, svc, "aead"))
	setRetainedRotation(t, svc, "aead", 2, time.Now().Add(-time.Minute))
	setRetainedRotation(t, svc, "keepall", 0, time.Now().Add(-time.Minute))
	now := time.Now()

	rotated, err := svc.RotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"aead", "keepall"}, rotated)
	assert.Equal(t, map[uint32]keyversion.State{
		1: keyversion.StateDisabled, 2: keyversion.StateDisabled, 3: keyversion.StateEnabled, 4: keyversion.StateEnabled,
	}, statesOf(t, svc, "aead"))
	assert.Equal(t, map[uint32]keyversion.State{
		1: keyversion.StateEnabled, 2: keyversion.StateEnabled, 3: keyversion.StateEnabled, 4: keyversion.StateEnabled,
	}, statesOf(t, svc, "keepall"), "retain_versions 0 keeps every version")

	k, err := svc.resolveKeyIn(context.Background(), "software", "aead")
	require.NoError(t, err)
	for n := uint32(1); n <= 4; n++ {
		assert.Contains(t, k.present, n, "version %d keeps its backend key", n)
	}

	_, err = svc.EnableKeyVersion(ctxFor(""), &transport.KeyVersionRequest{Backend: "software", KeyID: "aead", Version: 1})
	require.NoError(t, err)
	rotated, err = svc.RotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.Empty(t, rotated)
	assert.Equal(t, keyversion.StateEnabled, statesOf(t, svc, "aead")[1], "a tick with no rotation disables nothing")
}

// Data encrypted under a version the policy retains still decrypts after a
// scheduled rotation. Once a later rotation leaves that version out it is
// refused, and it decrypts again when a person enables it.
func TestRetainVersions_RetainedVersionsStillDecrypt(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	encrypt := func(plaintext string) *transport.EncryptResponse {
		enc, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte(plaintext)})
		require.NoError(t, err)
		return enc
	}
	decrypt := func(enc *transport.EncryptResponse) ([]byte, error) {
		dec, err := svc.Decrypt(ctx, &transport.DecryptRequest{
			Backend: "software", KeyID: "aead", Ciphertext: enc.Ciphertext, Nonce: enc.Nonce, Tag: enc.Tag,
			GCMNonceMode: enc.GCMNonceMode, KeyVersion: enc.KeyVersion,
		})
		if err != nil {
			return nil, err
		}
		return dec.Plaintext, nil
	}
	tick := func() {
		setRetainedRotation(t, svc, "aead", 2, time.Now().Add(-time.Minute))
		rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
		require.NoError(t, err)
		require.Equal(t, []string{"aead"}, rotated)
	}

	one := encrypt("one")
	require.Equal(t, uint32(1), one.KeyVersion)
	tick()
	two := encrypt("two")
	require.Equal(t, uint32(2), two.KeyVersion)
	got, err := decrypt(one)
	require.NoError(t, err, "version 1 is one of the two retained")
	assert.Equal(t, []byte("one"), got)

	tick()
	got, err = decrypt(two)
	require.NoError(t, err, "version 2 is one of the two retained")
	assert.Equal(t, []byte("two"), got)
	_, err = decrypt(one)
	require.Error(t, err, "version 1 is disabled")

	_, err = svc.EnableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "aead", Version: 1})
	require.NoError(t, err)
	got, err = decrypt(one)
	require.NoError(t, err, "enabling the version again makes its data readable")
	assert.Equal(t, []byte("one"), got)
}

// A rotation whose claim is taken over leaves its reserved version number
// unused. The versions retained are counted by entry, not by number: with
// versions 1 and 3 committed and two retained, version 1 is one of the two
// newest and stays enabled (#3370).
func TestRetainVersions_CountsEntriesAfterAClaimTakeover(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := context.Background()
	store, err := svc.requireVersionStore()
	require.NoError(t, err)
	read, found, err := store.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	if !found {
		read = nil
	}
	_, reserved, err := store.Claim(ctx, "", "software", "aead", read)
	require.NoError(t, err)
	require.Equal(t, uint32(2), reserved)

	// The rotation that reserved version 2 stalls past ClaimTTL; the tick
	// takes its claim over and reserves version 3.
	setRetainedRotation(t, svc, "aead", 2, time.Now().Add(-time.Minute))
	claimclock.Now = func() time.Time { return time.Now().Add(keyversion.ClaimTTL + time.Minute) }
	t.Cleanup(func() { claimclock.Now = time.Now })
	rotated, err := svc.RotateDueKeys(ctx, "", time.Now())
	claimclock.Now = time.Now
	require.NoError(t, err)
	require.Equal(t, []string{"aead"}, rotated)
	assert.Equal(t, map[uint32]keyversion.State{
		1: keyversion.StateEnabled, 3: keyversion.StateEnabled,
	}, statesOf(t, svc, "aead"), "version 2 was never committed; 1 and 3 are the two newest")

	setRetainedRotation(t, svc, "aead", 2, time.Now().Add(-time.Minute))
	_, err = svc.RotateDueKeys(ctx, "", time.Now())
	require.NoError(t, err)
	assert.Equal(t, map[uint32]keyversion.State{
		1: keyversion.StateDisabled, 3: keyversion.StateEnabled, 4: keyversion.StateEnabled,
	}, statesOf(t, svc, "aead"))
}

// emitHook is an audit sink that records every event and calls onEmit with
// it first.
type emitHook struct {
	*audittest.Recorder
	onEmit func(qrdbsdk.NodeAuditEvent) error
}

func (h emitHook) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if err := h.onEmit(ev); err != nil {
		return err
	}
	return h.Recorder.Emit(ctx, ev)
}

// A manual rotation started while the scheduler audits its own rotation
// does not move the scheduler's retention window: retention is committed
// with the scheduled version, by the policy it was due under, and the
// manual rotation waits for the key until it is. With two retained, the
// scheduler's version 2 keeps versions 1 and 2, and the manual version 3
// disables nothing (#3370).
func TestRetainVersions_BoundToTheScheduledVersion(t *testing.T) {
	svc, _ := policyKVService(t)
	setRetainedRotation(t, svc, "aead", 2, time.Now().Add(-time.Minute))
	manual := make(chan error, 1)
	var started atomic.Bool
	svc.SetAuditLogger(emitHook{Recorder: &audittest.Recorder{}, onEmit: func(ev qrdbsdk.NodeAuditEvent) error {
		if ev.Actor == auditActorScheduler && ev.Action == auditActionScheduledRotation && started.CompareAndSwap(false, true) {
			go func() {
				_, err := svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
				manual <- err
			}()
		}
		return nil
	}})

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	require.NoError(t, <-manual)
	assert.Equal(t, []string{"aead"}, rotated)
	assert.Equal(t, map[uint32]keyversion.State{
		1: keyversion.StateEnabled, 2: keyversion.StateEnabled, 3: keyversion.StateEnabled,
	}, statesOf(t, svc, "aead"))
}

// A scheduled rotation and its retention are audited before the write that
// commits them, so an audit sink that fails the scheduler's events leaves
// the key unrotated, nothing disabled and the key still due and overdue:
// no committed change is left without its audit event (#3383). The next
// tick with a working sink rotates it and records both events.
func TestRetainVersions_NotCommittedWhenTheAuditFails(t *testing.T) {
	svc, _ := policyKVService(t)
	setRetainedRotation(t, svc, "aead", 1, time.Now().Add(-time.Minute))
	svc.SetAuditLogger(&audittest.Failing{Err: errors.New("injected audit failure")})

	rotated, overdue, err := svc.rotateDueKeys(context.Background(), "", time.Now())
	require.ErrorContains(t, err, "injected audit failure")
	assert.Empty(t, rotated)
	assert.Equal(t, 1, overdue, "the key is still due")
	assert.Equal(t, map[uint32]keyversion.State{1: keyversion.StateEnabled}, statesOf(t, svc, "aead"))
	assert.LessOrEqual(t, rotationOf(t, svc, "aead").NextRotation, time.Now().Unix())

	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	rotated, err = svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated)
	assert.Equal(t, map[uint32]keyversion.State{
		1: keyversion.StateDisabled, 2: keyversion.StateEnabled,
	}, statesOf(t, svc, "aead"))
	events := schedulerEvents(rec)
	require.NotNil(t, events[auditActionScheduledRotation+" aead"])
	require.NotNil(t, events[auditActionRetainVersions+" aead"])
}

// A rotation whose retention event fails to record is not committed, though
// its rotation event was: the rotation is then recorded as failed, so the
// trail never shows a change that was not made without its failure.
func TestRetainVersions_AFailedRetentionAuditAbortsTheRotation(t *testing.T) {
	svc, _ := policyKVService(t)
	setRetainedRotation(t, svc, "aead", 1, time.Now().Add(-time.Minute))
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(emitHook{Recorder: rec, onEmit: func(ev qrdbsdk.NodeAuditEvent) error {
		if ev.Action == auditActionRetainVersions {
			return errors.New("injected retention audit failure")
		}
		return nil
	}})

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.ErrorContains(t, err, "injected retention audit failure")
	assert.Empty(t, rotated)
	assert.Equal(t, map[uint32]keyversion.State{1: keyversion.StateEnabled}, statesOf(t, svc, "aead"))
	var outcomes []string
	for _, ev := range rec.Events() {
		if ev.Subject == auditActorScheduler && ev.Action == auditActionScheduledRotation {
			outcomes = append(outcomes, string(ev.Outcome))
		}
	}
	assert.Equal(t, []string{string(audit.OutcomeAllow), string(audit.OutcomeDeny)}, outcomes)
}

// schedulerEvents returns the audit events the scheduler recorded, by
// action and key.
func schedulerEvents(rec *audittest.Recorder) map[string]*audit.Event {
	out := map[string]*audit.Event{}
	for _, ev := range rec.Events() {
		if ev.Subject == auditActorScheduler {
			out[ev.Action+" "+ev.Details["key_id"]] = ev
		}
	}
	return out
}

// Every scheduled rotation, every failure of one and every version it
// disables is audited with the actor "scheduler", the key and its tenant.
func TestRotation_AuditsTheScheduler(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	svc := schedulerService(t, &failGenerateBackend{Backend: shared, failing: "bad"})
	genKey(t, svc, "", "good", "ed25519", 0)
	genKey(t, svc, "", "bad", "ed25519", 0)
	setRetainedRotation(t, svc, "good", 1, time.Now().Add(-time.Minute))
	setScheduledRotation(t, svc, "bad", true, time.Now().Add(-time.Minute))
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)

	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.Error(t, err)
	assert.Equal(t, []string{"good"}, rotated)

	events := schedulerEvents(rec)
	require.Len(t, events, 3)
	ok := events[auditActionScheduledRotation+" good"]
	require.NotNil(t, ok)
	assert.Equal(t, audit.OutcomeAllow, ok.Outcome)
	assert.Equal(t, "keys/software/good", ok.Resource)
	assert.Equal(t, "2", ok.Details["version"])
	assert.Equal(t, "software", ok.Details["backend"])
	assert.Contains(t, ok.Details, "target_tenant")

	failed := events[auditActionScheduledRotation+" bad"]
	require.NotNil(t, failed)
	assert.Equal(t, audit.OutcomeDeny, failed.Outcome)
	assert.Contains(t, failed.Details["error"], "injected generate failure")

	retained := events[auditActionRetainVersions+" good"]
	require.NotNil(t, retained)
	assert.Equal(t, audit.OutcomeAllow, retained.Outcome)
	assert.Equal(t, "1", retained.Details["versions"])
	assert.Equal(t, keyversion.StateDisabled, statesOf(t, svc, "good")[1])
}

// The scheduler's events on a tenant's key are stored under that tenant,
// not the system tenant, though the tick carries no identity: a tenant's
// audit query finds them and a system-tenant query does not (#3370).
func TestRotation_AuditsUnderTheKeysTenant(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "acme", "tk", "aes-256-gcm", 0)
	k, err := svc.resolveKeyIn(ctxFor("acme"), "software", "tk")
	require.NoError(t, err)
	_, err = svc.updatePolicyRecord(ctxFor("acme"), k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Rotation = &keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: time.Now().Add(-time.Minute).Unix()}
		return nil
	})
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)

	rotated, err := svc.RotateDueKeys(context.Background(), "acme", time.Now())
	require.NoError(t, err)
	require.Equal(t, []string{"tk"}, rotated)
	var scheduled []qrdbsdk.NodeAuditEvent
	for _, ev := range rec.Records() {
		if ev.Actor == auditActorScheduler {
			scheduled = append(scheduled, ev)
		}
	}
	require.Len(t, scheduled, 1)
	assert.Equal(t, "acme", scheduled[0].TenantID)
	assert.Equal(t, auditActionScheduledRotation, scheduled[0].Action)
}

// A due key that is pinned or has a certificate is skipped, as
// RotateScopeKeys skips it: it keeps its version, so retention never
// disables the version its certificate holds, the skip is audited with the
// reason, and its next rotation moves on by an interval so the next tick
// does not judge it again (#3370). The skip leaves its next rotation time,
// the deadline rotation_required enforces, where it was: only the time the
// scheduler judges it again moves (#3383).
func TestRotateDueKeys_SkipsPinnedAndCertifiedKeys(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "tls", "ecdsa", 0)
	genKey(t, svc, "", seal.SealKeyCN, "ecdsa", 0)
	saveCert(t, svc, "tls")
	due := time.Now().Add(-time.Minute)
	for _, keyID := range []string{"tls", seal.SealKeyCN, "aead"} {
		setRetainedRotation(t, svc, keyID, 1, due)
	}
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	now := time.Now()

	rotated, overdue, err := svc.rotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated)
	assert.Zero(t, overdue, "a skipped key is not overdue")
	for keyID, reason := range map[string]string{"tls": SkipReasonCertificate, seal.SealKeyCN: SkipReasonBarrierSealKey} {
		assert.Equal(t, uint32(1), currentVersion(t, svc, keyID), "%s keeps its version", keyID)
		assert.Equal(t, due.Unix(), rotationOf(t, svc, keyID).NextRotation, "%s keeps its rotation deadline", keyID)
		assert.Greater(t, rotationOf(t, svc, keyID).SkippedUntil, now.Unix(), "%s is judged again in an interval", keyID)
		ev := schedulerEvents(rec)[auditActionScheduledSkip+" "+keyID]
		require.NotNil(t, ev, keyID)
		assert.Equal(t, reason, ev.Details["reason"])
	}

	rotated, err = svc.RotateDueKeys(context.Background(), "", now)
	require.NoError(t, err)
	assert.Empty(t, rotated)
	assert.Len(t, schedulerEvents(rec), 4, "the next tick judges no skipped key again")

	// Once the skip's interval has passed the key is judged again, and a
	// rotation clears the skip.
	later := now.Add(2 * time.Hour)
	setClock(svc, later)
	_, err = svc.RotateDueKeys(context.Background(), "", later)
	require.NoError(t, err)
	assert.Greater(t, rotationOf(t, svc, "tls").SkippedUntil, later.Unix(), "the certified key is skipped again")
	b, err := svc.LookupBackend("software")
	require.NoError(t, err)
	require.NoError(t, b.DeleteCert(context.Background(), "tls"))
	setClock(svc, later.Add(2*time.Hour))
	rotated, err = svc.RotateDueKeys(context.Background(), "", later.Add(2*time.Hour))
	require.NoError(t, err)
	assert.Contains(t, rotated, "tls", "a key no longer certified is rotated")
	assert.Zero(t, rotationOf(t, svc, "tls").SkippedUntil)
}

// A key the tick could not rotate is counted as overdue; a key rotated, or
// one another node rotated first, is not.
func TestRotateDueKeys_CountsOverdueKeys(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	svc := schedulerService(t, &failGenerateBackend{Backend: shared, failing: "bad"})
	for _, keyID := range []string{"a", "bad"} {
		genKey(t, svc, "", keyID, "ed25519", 0)
		setScheduledRotation(t, svc, keyID, true, time.Now().Add(-time.Minute))
	}
	genKey(t, svc, "", "later", "ed25519", 0)
	setScheduledRotation(t, svc, "later", true, time.Now().Add(time.Hour))

	rotated, overdue, err := svc.rotateDueKeys(context.Background(), "", time.Now())
	require.Error(t, err)
	assert.Equal(t, []string{"a"}, rotated)
	assert.Equal(t, 1, overdue)

	_, overdue, err = svc.rotateDueKeys(context.Background(), "", time.Now())
	require.Error(t, err)
	assert.Equal(t, 1, overdue, "the failing key stays overdue")
}

// scanFailKV is a key-value store whose listings fail once failing is set
// and more than allowed have been made since.
type scanFailKV struct {
	*qrdbsdk.MemoryKVStore
	failing atomic.Bool
	allowed atomic.Int32
}

func (s *scanFailKV) scan() error {
	if s.failing.Load() && s.allowed.Add(-1) < 0 {
		return errors.New("injected scan failure")
	}
	return nil
}

func (s *scanFailKV) List(ctx context.Context, prefix string) ([]string, error) {
	if err := s.scan(); err != nil {
		return nil, err
	}
	return s.MemoryKVStore.List(ctx, prefix)
}

func (s *scanFailKV) Scan(ctx context.Context, prefix string, fn func(string, []byte) error) error {
	if err := s.scan(); err != nil {
		return err
	}
	return s.MemoryKVStore.Scan(ctx, prefix, fn)
}

// A tick whose scan of a tenant fails saw none of that tenant's due keys,
// so it leaves the overdue gauge at the last complete tick's count instead
// of publishing a backlog of zero; the next complete tick publishes again
// (#3370).
func TestRotateAllDueKeys_FailedScanKeepsTheOverdueGauge(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	svc := schedulerService(t, &failGenerateBackend{Backend: shared, failing: "bad"})
	kv := &scanFailKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	policies, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc.SetKeyPolicyStore(policies)
	genKey(t, svc, "", "bad", "ed25519", 0)
	setScheduledRotation(t, svc, "bad", true, time.Now().Add(-time.Minute))
	metrics.Enable()

	_, err = svc.RotateAllDueKeys(context.Background(), time.Now())
	require.Error(t, err)
	require.Equal(t, 1.0, testutil.ToFloat64(metrics.KeysRotationOverdue))

	// The tenants are listed; the scan of the tenant's records fails.
	kv.allowed.Store(1000)
	kv.failing.Store(true)
	_, err = policies.Tenants(context.Background())
	require.NoError(t, err)
	kv.allowed.Store(1000 - kv.allowed.Load())
	_, err = svc.RotateAllDueKeys(context.Background(), time.Now())
	var scan *tenantScanError
	require.ErrorAs(t, err, &scan)
	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.KeysRotationOverdue), "the last complete count is kept")

	kv.failing.Store(false)
	setScheduledRotation(t, svc, "bad", false, time.Now().Add(-time.Minute))
	_, err = svc.RotateAllDueKeys(context.Background(), time.Now())
	require.NoError(t, err)
	assert.Equal(t, 0.0, testutil.ToFloat64(metrics.KeysRotationOverdue))
}

// A refused tick, ahead of the process clock, judged no key: the overdue
// gauge keeps the last complete tick's count though nothing is due any
// more, and the next tick at the real time publishes again (#3266).
func TestRotateAllDueKeys_TickAheadKeepsTheOverdueGauge(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	svc := schedulerService(t, &failGenerateBackend{Backend: shared, failing: "bad"})
	now := time.Now()
	setClock(svc, now)
	genKey(t, svc, "", "bad", "ed25519", 0)
	setScheduledRotation(t, svc, "bad", true, now.Add(-time.Minute))
	metrics.Enable()

	_, err := svc.RotateAllDueKeys(context.Background(), now)
	require.ErrorContains(t, err, "injected generate failure")
	require.Equal(t, 1.0, testutil.ToFloat64(metrics.KeysRotationOverdue))

	setScheduledRotation(t, svc, "bad", false, now.Add(-time.Minute))
	rotated, err := svc.RotateAllDueKeys(context.Background(), now.AddDate(5, 0, 0))
	var ahead *RotationTickAheadError
	require.ErrorAs(t, err, &ahead)
	assert.Zero(t, rotated)
	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.KeysRotationOverdue), "the last complete count is kept")

	_, err = svc.RotateAllDueKeys(context.Background(), now)
	require.NoError(t, err)
	assert.Equal(t, 0.0, testutil.ToFloat64(metrics.KeysRotationOverdue))
}

// retain_versions is accepted with auto_rotate, stored and reported. It is
// refused without auto_rotate, since only a scheduled rotation applies it,
// and refused when negative.
func TestKeyRotationPolicy_RetainVersionsAccepted(t *testing.T) {
	svc := keyManagementService(t)
	set := func(p *transport.RotationPolicy) (*transport.KeyRotationPolicyResponse, error) {
		return svc.SetKeyRotationPolicy(ctxFor(""), &transport.SetKeyRotationPolicyRequest{Backend: "software", KeyID: "signer", Policy: p})
	}
	resp, err := set(&transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, AutoRotate: true, RetainVersions: 3})
	require.NoError(t, err)
	assert.Equal(t, int32(3), resp.Policy.RetainVersions)
	got, err := svc.GetKeyRotationPolicy(ctxFor(""), keyRequest("signer"))
	require.NoError(t, err)
	assert.Equal(t, int32(3), got.Policy.RetainVersions)
	assert.Equal(t, int32(3), rotationOf(t, svc, "signer").RetainVersions)

	var unenforceable *UnenforceablePolicyError
	_, err = set(&transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, RetainVersions: 3})
	require.ErrorAs(t, err, &unenforceable, "retain_versions needs auto_rotate")
	var invalid *InvalidKeyPolicyError
	_, err = set(&transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600, AutoRotate: true, RetainVersions: -1})
	require.ErrorAs(t, err, &invalid)
}
