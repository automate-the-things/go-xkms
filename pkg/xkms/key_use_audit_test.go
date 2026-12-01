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
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// keyUseAuditDetails is the full attribute set of a key-use event: no other
// attribute, and so no key material, may appear.
var keyUseAuditDetails = []string{"tenant", "backend", "key_id", "version", "operation", "reason"}

func auditedWrap(t *testing.T, sink qrdbsdk.NodeAuditLogger) (*XKMSService, func() error) {
	t.Helper()
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "kek")
	storeSymmetricKey(t, svc, "target")
	svc.SetKeyUseAuditLogger(sink)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice"})
	return svc, func() error {
		_, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
			WrappingKeyID: "kek", WrappingKeyBackend: "software", TargetKeyID: "target", TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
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

func TestKeyUseAudit_NoSinkKeepsTheGate(t *testing.T) {
	_, call := auditedWrap(t, nil)
	require.NoError(t, call())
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

// TestKeyUseAudit_TrialRecordsTheCandidateVersions proves a request naming no
// version records every enabled version it may be tried with.
func TestKeyUseAudit_TrialRecordsTheCandidateVersions(t *testing.T) {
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
	assert.Equal(t, "2,1", events[1].Details["version"])
}
