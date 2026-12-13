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
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// keyUseAuditDetails is the full attribute set of a key-use event: no other
// attribute, and so no key material, may appear.
var keyUseAuditDetails = []string{"tenant", "backend", "key_id", "version", "operation", "reason"}

// auditedWrap wraps with AES-GCM, the one wrap mechanism the AEAD safety
// limit counts, so a safety limit on the wrapping key can deny the use.
func auditedWrap(t *testing.T, sink qrdbsdk.NodeAuditLogger) (*XKMSService, func() error) {
	t.Helper()
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "kek")
	storeSymmetricKey(t, svc, "target")
	svc.SetKeyUseAuditLogger(sink)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice"})
	return svc, func() error {
		_, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
			WrappingKeyID: "kek", WrappingKeyBackend: "software", TargetKeyID: "target", TargetKeyBackend: "software", Algorithm: string(types.WrapAESGCM),
		})
		return err
	}
}

func keyUseEvents(rec *audittest.Recorder, keyID string) []*audit.Event {
	var out []*audit.Event
	for _, ev := range rec.Events() {
		if ev.Action == KeyUseAuditAction && ev.ResourceID == keyID {
			out = append(out, ev)
		}
	}
	return out
}

func assertKeyUseEvent(t *testing.T, ev *audit.Event, outcome, reason string) {
	t.Helper()
	assert.Equal(t, "alice", ev.Subject)
	assert.Equal(t, "keys", ev.Resource)
	assert.Equal(t, outcome, ev.Outcome)
	keys := make([]string, 0, len(ev.Details))
	for k := range ev.Details {
		keys = append(keys, k)
	}
	assert.ElementsMatch(t, keyUseAuditDetails, keys)
	assert.NotEmpty(t, ev.Details["tenant"])
	assert.Equal(t, "software", ev.Details["backend"])
	assert.Equal(t, "kek", ev.Details["key_id"])
	assert.NotEmpty(t, ev.Details["version"])
	assert.Equal(t, "wrap_key", ev.Details["operation"])
	assert.Equal(t, reason, ev.Details["reason"])
}

func TestKeyUseAudit_AllowedUseWritesOneEvent(t *testing.T) {
	rec := &audittest.Recorder{}
	_, call := auditedWrap(t, rec)

	require.NoError(t, call())
	events := keyUseEvents(rec, "kek")
	require.Len(t, events, 1)
	assertKeyUseEvent(t, events[0], audit.OutcomeAllow, KeyUseReasonAllowed)
}

func TestKeyUseAudit_DeniedUseWritesOneEvent(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, call := auditedWrap(t, rec)
	setPolicy(t, svc, "kek", transport.KeyUsageVerifyMAC)

	require.Error(t, call())
	events := keyUseEvents(rec, "kek")
	require.Len(t, events, 1)
	assertKeyUseEvent(t, events[0], audit.OutcomeDeny, KeyUseReasonPolicyDenied)
}

func TestKeyUseAudit_SafetyLimitDenialWritesOneEvent(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, call := auditedWrap(t, rec)
	_, err := svc.SetKeySafety(context.Background(), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "kek", MaxOperations: 1})
	require.NoError(t, err)

	require.NoError(t, call())
	require.Error(t, call())
	events := keyUseEvents(rec, "kek")
	require.Len(t, events, 2)
	assertKeyUseEvent(t, events[0], audit.OutcomeAllow, KeyUseReasonAllowed)
	assertKeyUseEvent(t, events[1], audit.OutcomeDeny, KeyUseReasonSafetyLimit)
}

func TestKeyUseAudit_FailedWriteFailsTheUse(t *testing.T) {
	sinkErr := errors.New("audit chain unavailable")
	_, call := auditedWrap(t, &audittest.Failing{Err: sinkErr})

	err := call()
	require.Error(t, err)
	var gate *qrdbsdk.AuditGateError
	require.ErrorAs(t, err, &gate)
	assert.ErrorIs(t, err, sinkErr)
}

// TestKeyUseAudit_FailedWriteDoesNotCharge pins that a use refused by a failed
// audit write is not charged: with one operation allowed, a retry after the
// sink recovers is still allowed.
func TestKeyUseAudit_FailedWriteDoesNotCharge(t *testing.T) {
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	ctx := context.Background()
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 1})
	require.NoError(t, err)
	call := func() error {
		_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("data")})
		return err
	}

	require.Error(t, call())
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	require.NoError(t, call(), "the failed audit write must not have charged the key")
	events := keyUseEvents(rec, "aead")
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
}

// TestKeyUseAudit_RecordsTheVersionUsed proves the event names the version a
// request selects, not the key's current version.
func TestKeyUseAudit_RecordsTheVersionUsed(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "signer", "ecdsa", 0)
	data := []byte("historical")
	old := sign(t, svc, "signer", data)
	rotate(t, svc, "", "signer")

	resp, err := verify(svc, "signer", data, old.Signature, 1)
	require.NoError(t, err)
	require.True(t, resp.Valid)

	events := keyUseEvents(rec, "signer")
	require.Len(t, events, 2)
	assert.Equal(t, "1", events[0].Details["version"], "sign before rotation")
	assert.Equal(t, "1", events[1].Details["version"], "verify naming version 1")
}

// TestKeyUseAudit_TrialRecordsTheVersionUsed proves a request naming no
// version records the version the verification actually used, not every
// enabled version it may be tried with.
func TestKeyUseAudit_TrialRecordsTheVersionUsed(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "signer", "ecdsa", 0)
	data := []byte("historical")
	old := sign(t, svc, "signer", data)
	rotate(t, svc, "", "signer")

	resp, err := verify(svc, "signer", data, old.Signature, 0)
	require.NoError(t, err)
	require.True(t, resp.Valid)

	events := keyUseEvents(rec, "signer")
	require.Len(t, events, 2)
	assert.Equal(t, "1", events[1].Details["version"], "the old signature verifies under version 1")
}

// TestKeyUseAudit_DisabledVersionWritesOneDenyEvent pins that a use naming a
// disabled version is an audited denial: exactly one deny event, never an
// allow event for a use that then fails, and never no event.
func TestKeyUseAudit_DisabledVersionWritesOneDenyEvent(t *testing.T) {
	ctx := context.Background()
	disable := func(t *testing.T, svc *XKMSService, keyID string) {
		t.Helper()
		rotate(t, svc, "", keyID)
		_, err := svc.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: keyID, Version: 1})
		require.NoError(t, err)
	}
	assertOneDeny := func(t *testing.T, rec *audittest.Recorder, keyID string, before int) {
		t.Helper()
		events := keyUseEvents(rec, keyID)[before:]
		require.Len(t, events, 1)
		assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
		assert.Equal(t, "1", events[0].Details["version"])
	}

	t.Run("verify", func(t *testing.T) {
		rec := &audittest.Recorder{}
		svc := admissionService(t)
		svc.SetKeyUseAuditLogger(rec)
		genKey(t, svc, "", "signer", "ecdsa", 0)
		data := []byte("data")
		old := sign(t, svc, "signer", data)
		disable(t, svc, "signer")
		before := len(keyUseEvents(rec, "signer"))

		_, err := verify(svc, "signer", data, old.Signature, 1)
		require.Error(t, err)
		assertOneDeny(t, rec, "signer", before)
	})
	t.Run("derive from a stored key", func(t *testing.T) {
		rec := &audittest.Recorder{}
		svc := setupDeriveService(t)
		svc.SetKeyUseAuditLogger(rec)
		keyID := storeSymmetricKey(t, svc, "kdf-base")
		disable(t, svc, keyID)
		before := len(keyUseEvents(rec, keyID))

		_, err := svc.DeriveKey(ctx, &transport.DeriveKeyRequest{Backend: "software", KeyID: keyID, KeyVersion: 1, Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx")})
		require.Error(t, err)
		assertOneDeny(t, rec, keyID, before)
	})
}

// TestKeyUseAudit_NoSinkFailsTheUse pins that a gated use with no audit sink
// is refused rather than run unaudited.
func TestKeyUseAudit_NoSinkFailsTheUse(t *testing.T) {
	_, call := auditedWrap(t, nil)
	require.ErrorIs(t, call(), ErrKeyUseAuditNotConfigured)
}

// TestKeyUseAudit_NoPolicyStoreAuditsTheImplicitAllow pins that a use with no
// policy record store still writes its allow decision.
func TestKeyUseAudit_NoPolicyStoreAuditsTheImplicitAllow(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := setupDeriveService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "signer", "ecdsa", 0)
	sign(t, svc, "signer", []byte("data"))

	events := keyUseEvents(rec, "signer")
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
	assert.Equal(t, KeyUseReasonAllowed, events[0].Details["reason"])
}

// TestKeyUseAudit_NoPolicyStoreNoSinkFailsTheUse pins that a key use with
// neither a policy store nor an audit sink is refused: a missing sink fails
// the use on every path, including keys with no policy record.
func TestKeyUseAudit_NoPolicyStoreNoSinkFailsTheUse(t *testing.T) {
	svc := setupDeriveService(t)
	svc.SetKeyUseAuditLogger(nil)
	genKey(t, svc, "", "signer", "ecdsa", 0)

	_, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("data")})
	require.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
}

// TestKeyUseAudit_NoProcessWideSink pins that a service is audited only by
// the sink it was built or set with: a service constructed without one fails
// closed even while another service in the process has a sink.
func TestKeyUseAudit_NoProcessWideSink(t *testing.T) {
	base := setupDeriveService(t)
	backend, err := base.LookupBackend("software")
	require.NoError(t, err)
	base.SetKeyUseAuditLogger(&audittest.Recorder{})

	svc, err := NewService(&ServiceConfig{Backends: map[string]Backend{"software": backend}, DefaultBackend: "software"})
	require.NoError(t, err)
	genKey(t, svc, "", "signer", "ecdsa", 0)
	resp, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("data")})
	require.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
	require.Nil(t, resp)
}

// TestKeyUseAudit_BatchRecordsTheItemVersions pins that a batch decryption
// records only the versions its items were decrypted with.
func TestKeyUseAudit_BatchRecordsTheItemVersions(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	ctx := context.Background()
	enc, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}},
	})
	require.NoError(t, err)
	rotate(t, svc, "", "aead")

	v1 := decryptItem(enc.Results[0].Result)
	v1.KeyVersion = 1
	unnamed := decryptItem(enc.Results[0].Result)
	unnamed.KeyVersion = 0
	for _, tc := range []struct {
		name  string
		items []transport.DecryptBatchItem
		want  string
	}{
		{"explicit", []transport.DecryptBatchItem{v1, v1}, "1"},
		// Both ciphertexts were sealed under version 1, so a trial of the
		// unnamed one also decrypts with version 1.
		{"mixed", []transport.DecryptBatchItem{v1, unnamed}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(keyUseEvents(rec, "aead"))
			_, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: tc.items})
			require.NoError(t, err)
			events := keyUseEvents(rec, "aead")
			// Each item is a use of its own, with its own event.
			require.Len(t, events, before+len(tc.items))
			for _, ev := range events[before:] {
				assert.Equal(t, tc.want, ev.Details["version"])
			}
		})
	}
}

func TestKeyUseAudit_BatchRecordsPerItemVersionDenials(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	ctx := context.Background()
	encrypt := func() transport.DecryptBatchItem {
		enc, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}},
		})
		require.NoError(t, err)
		return decryptItem(enc.Results[0].Result)
	}
	old := encrypt()
	old.KeyVersion = 1
	rotate(t, svc, "", "aead")
	current := encrypt()
	current.KeyVersion = 2
	_, err := svc.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "aead", Version: 1})
	require.NoError(t, err)

	t.Run("every item names a disabled version", func(t *testing.T) {
		before := len(keyUseEvents(rec, "aead"))
		// Each item is a use of its own: every refused item keeps its error
		// in the per-item results and is one denial of its own.
		resp, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: []transport.DecryptBatchItem{old, old}})
		require.NoError(t, err)
		require.Len(t, resp.Results, 2)
		for _, r := range resp.Results {
			assert.NotEmpty(t, r.Error)
			assert.Nil(t, r.Plaintext)
		}
		events := keyUseEvents(rec, "aead")[before:]
		require.Len(t, events, 2)
		for _, e := range events {
			assert.Equal(t, audit.OutcomeDeny, e.Outcome)
			assert.Equal(t, KeyUseReasonVersionUnavailable, e.Details["reason"])
			assert.Equal(t, "1", e.Details["version"])
		}
	})
	t.Run("one item names a disabled version", func(t *testing.T) {
		before := len(keyUseEvents(rec, "aead"))
		resp, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: []transport.DecryptBatchItem{old, current}})
		require.NoError(t, err)
		require.NotEmpty(t, resp.Results[0].Error)
		require.Empty(t, resp.Results[1].Error)
		events := keyUseEvents(rec, "aead")[before:]
		require.Len(t, events, 2)
		outcomes := map[string]string{}
		for _, e := range events {
			outcomes[e.Outcome] = e.Details["version"]
		}
		assert.Equal(t, map[string]string{audit.OutcomeDeny: "1", audit.OutcomeAllow: "2"}, outcomes)
	})
}

func TestKeyUseAudit_SensitiveExportWritesOneDenyEvent(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := setupDeriveService(t)
	svc.SetKeyUseAuditLogger(rec)
	ctx := context.Background()
	const keyID = "sensitive-audited"
	_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: keyID, Backend: "software",
		KeyType: "Symmetric", Algorithm: "Symmetric", KeySize: 256,
		Exportable: true, Sensitive: true,
	})
	require.NoError(t, err)
	before := len(keyUseEvents(rec, keyID))

	resp, err := svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: keyID})
	require.ErrorIs(t, err, ErrKeySensitive)
	require.Nil(t, resp)
	events := keyUseEvents(rec, keyID)[before:]
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonPolicyDenied, events[0].Details["reason"])
	assert.Equal(t, string(keypolicy.OpExportKey), events[0].Details["operation"])
	assert.Equal(t, "1", events[0].Details["version"])
}


// TestKeyUseAudit_AsymmetricMaterialExportWritesOneDenyEvent pins that the
// backend's refusal to release an asymmetric key's plaintext is audited as a
// policy denial, as a non-exportable key's export is, never as an allow
// followed by the error.
func TestKeyUseAudit_AsymmetricMaterialExportWritesOneDenyEvent(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := setupDeriveService(t)
	svc.SetKeyUseAuditLogger(rec)
	const keyID = "asymmetric-audited"
	genKey(t, svc, "", keyID, "rsa", 2048)
	before := len(keyUseEvents(rec, keyID))

	resp, err := svc.ExportKeyMaterial(context.Background(), &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: keyID})
	require.ErrorIs(t, err, backend.ErrAsymmetricKeyExportNotAllowed)
	require.Nil(t, resp)
	events := keyUseEvents(rec, keyID)[before:]
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonPolicyDenied, events[0].Details["reason"])
	assert.Equal(t, string(keypolicy.OpExportKey), events[0].Details["operation"])
}

// TestKeyUseAudit_EventTenantIsTheKeyTenant pins that the canonical event
// tenant is the resolved key's tenant, not the caller identity's.
func TestKeyUseAudit_EventTenantIsTheKeyTenant(t *testing.T) {
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "acme", "signer", "ecdsa", 0)

	_, err := svc.Sign(identityCtx("acme"), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("data")})
	require.NoError(t, err)

	var tenants []string
	for _, r := range rec.Records() {
		if r.Action == KeyUseAuditAction {
			tenants = append(tenants, r.TenantID)
		}
	}
	require.NotEmpty(t, tenants)
	assert.Equal(t, qrdbsdk.NormalizeTenantID("acme"), tenants[len(tenants)-1])
}
