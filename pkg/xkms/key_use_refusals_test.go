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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// genUnexportableSymmetricKey creates an AES key whose material the backend
// refuses to export.
func genUnexportableSymmetricKey(t *testing.T, svc *XKMSService, keyID string) {
	t.Helper()
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		KeyID: keyID, Backend: "software",
		KeyType: "Symmetric", Algorithm: "Symmetric", KeySize: 256,
	})
	require.NoError(t, err)
}

// requireOneDenial asserts keyID's key use wrote exactly one event, a denial
// for reason, and no allow.
func requireOneDenial(t *testing.T, rec *audittest.Recorder, keyID, reason string) {
	t.Helper()
	events := keyUseEvents(rec, keyID)
	require.Len(t, events, 1, keyID)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome, keyID)
	assert.Equal(t, reason, events[0].Details["reason"], keyID)
}

func wrapTarget(svc *XKMSService, target string) error {
	_, err := svc.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: "software",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	return err
}

// TestKeyUseAudit_UnexportableMaterialExportIsOneDenial pins that the
// backend's refusal to release a key's material is the audited decision: the
// export runs inside it, so the refusal is one deny event, never an allow
// followed by the error.
func TestKeyUseAudit_UnexportableMaterialExportIsOneDenial(t *testing.T) {
	svc := admissionService(t)
	genUnexportableSymmetricKey(t, svc, "kept-material")
	storeSymmetricKey(t, svc, "kek")
	genUnexportableSymmetricKey(t, svc, "kept-target")
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	resp, err := svc.ExportKeyMaterial(context.Background(), &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: "kept-material"})
	require.ErrorIs(t, err, backend.ErrKeyNotExportable)
	require.Nil(t, resp)
	require.ErrorIs(t, wrapTarget(svc, "kept-target"), backend.ErrKeyNotExportable)

	requireOneDenial(t, rec, "kept-material", KeyUseReasonPolicyDenied)
	requireOneDenial(t, rec, "kept-target", KeyUseReasonPolicyDenied)
}

// TestKeyUseAudit_UnauthenticatedUseOfAnAmbiguousKeyIsOneDenial pins that a
// CBC decrypt and a legacy unwrap naming no version take the key's one
// enabled version inside the decision: with two enabled versions the use is
// one deny event, never an allow for the current version followed by the
// refusal.
func TestKeyUseAudit_UnauthenticatedUseOfAnAmbiguousKeyIsOneDenial(t *testing.T) {
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "two-decrypt")
	storeSymmetricKey(t, svc, "two-unwrap")
	rotate(t, svc, "", "two-decrypt")
	rotate(t, svc, "", "two-unwrap")
	legacy := allowLegacyWrap(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	ctx := context.Background()

	_, err := svc.Decrypt(ctx, &transport.DecryptRequest{
		Backend: "software", KeyID: "two-decrypt", Mode: string(types.CipherModeCBC),
		Ciphertext: make([]byte, 32), IV: make([]byte, 16),
	})
	require.Error(t, err)
	_, err = svc.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{
		WrappedKey: make([]byte, 48), IV: make([]byte, 16),
		UnwrappingKeyID: "two-unwrap", UnwrappingKeyBackend: "software", Algorithm: string(types.WrapAESCBC),
		TargetKeyID: "unwrapped", TargetKeyBackend: "software", TargetKeyType: "symmetric", TargetKeySize: 256,
	})
	require.Error(t, err)

	requireOneDenial(t, rec, "two-decrypt", KeyUseReasonVersionUnavailable)
	if legacy {
		requireOneDenial(t, rec, "two-unwrap", KeyUseReasonVersionUnavailable)
	} else {
		// Under FIPS-only operation a legacy unwrap is refused by policy
		// before any key is used.
		require.Empty(t, keyUseEvents(rec, "two-unwrap"))
	}
}

// failOnceSink fails its first event and records every later one.
type failOnceSink struct {
	audittest.Recorder
	err    error
	failed bool
}

func (f *failOnceSink) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if !f.failed {
		f.failed = true
		return f.err
	}
	return f.Recorder.Emit(ctx, ev)
}

// TestKeyUseAudit_BatchDenialAuditFailureIsTheBatchError pins that a refused
// batch item whose denial cannot be recorded fails the batch with that audit
// error: the batch's own event is never written, so the failure is never
// followed by an allow.
func TestKeyUseAudit_BatchDenialAuditFailureIsTheBatchError(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	enc, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}},
	})
	require.NoError(t, err)
	current := decryptItem(enc.Results[0].Result)
	current.KeyVersion = 1
	missing := current
	missing.KeyVersion = 9

	for _, tc := range []struct {
		name  string
		items []transport.DecryptBatchItem
	}{
		{"one item refused", []transport.DecryptBatchItem{current, missing}},
		{"every item refused", []transport.DecryptBatchItem{missing, missing}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sinkErr := errors.New("audit sink down")
			sink := &failOnceSink{err: sinkErr}
			svc.SetKeyUseAuditLogger(sink)
			resp, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: tc.items})
			require.ErrorIs(t, err, sinkErr)
			require.Nil(t, resp)
			require.Empty(t, keyUseEvents(&sink.Recorder, "aead"))
		})
	}
}

// TestKeyUseAudit_MaterialExportOfAMissingCurrentVersionIsOneDenial pins
// that a material export and a wrap resolve the key's current version inside
// the decision: one whose material is gone is one deny event, never an
// unaudited error.
func TestKeyUseAudit_MaterialExportOfAMissingCurrentVersionIsOneDenial(t *testing.T) {
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "gone-material")
	storeSymmetricKey(t, svc, "kek")
	storeSymmetricKey(t, svc, "gone-target")
	dropCurrentVersion(t, svc, "gone-material")
	dropCurrentVersion(t, svc, "gone-target")
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	_, err := svc.ExportKeyMaterial(context.Background(), &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: "gone-material"})
	require.Error(t, err)
	require.Error(t, wrapTarget(svc, "gone-target"))

	requireOneDenial(t, rec, "gone-material", KeyUseReasonVersionUnavailable)
	requireOneDenial(t, rec, "gone-target", KeyUseReasonVersionUnavailable)
}
