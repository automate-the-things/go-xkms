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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// TestKeyUseGate_NoBackendCallBeforeTheUseIsRecorded checks the gate's
// order: no backend operation, trial or not, runs while no audit sink is
// configured or while the sink fails, and a use of a known version runs
// only after its event is written and its charge is persisted.
func TestKeyUseGate_NoBackendCallBeforeTheUseIsRecorded(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "gate-order")
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "gate-order", MaxOperations: 1})
	require.NoError(t, err)
	k, err := svc.resolveKeyIn(ctx, "software", "", "gate-order")
	require.NoError(t, err)

	for name, sink := range map[string]*audittest.Failing{"nil sink": nil, "failing sink": {Err: errors.New("audit chain unavailable")}} {
		if sink == nil {
			svc.keyUseAudit.store(nil)
		} else {
			svc.SetKeyUseAuditLogger(sink)
		}
		uses := []keyUse{{}, {trial: true}}
		if sink != nil {
			// A trial's version is known only once it runs, so its event
			// is written after the backend call; only a missing sink can
			// refuse it before.
			uses = uses[:1]
		}
		for _, use := range uses {
			ran := false
			err := svc.admitKeyRun(ctx, k, keypolicy.OpEncrypt, use, func() (string, error) {
				ran = true
				return "", nil
			})
			assert.Error(t, err, "%s trial=%v", name, use.trial)
			assert.False(t, ran, "%s trial=%v: the backend ran before the use was recorded", name, use.trial)
		}
	}

	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	ran := false
	require.NoError(t, svc.admitKeyRun(ctx, k, keypolicy.OpEncrypt, keyUse{}, func() (string, error) {
		ran = true
		assert.Len(t, keyUseEvents(rec, "gate-order"), 1, "the event is written before the backend call")
		// The charge is persisted before the backend call: a second use
		// is already refused by the one-operation allowance.
		stored, _, err := svc.keyPolicies.load().Load(ctx, k.tenant, k.backendName, k.keyID)
		require.NoError(t, err)
		var limit *keypolicy.SafetyLimitError
		assert.ErrorAs(t, stored.Check("", keypolicy.OpEncrypt, 0, time.Now()), &limit)
		return "", nil
	}))
	assert.True(t, ran)
}

// TestKeyUseHelpers_DeniedVersionIsTheOneRequested checks that a helper call
// naming a disabled older version is audited as a denial of that version,
// not of the versions it would otherwise have used.
func TestKeyUseHelpers_DeniedVersionIsTheOneRequested(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	genKey(t, svc, "", "helper-old", "ecdsa", 0)
	rotate(t, svc, "", "helper-old")
	sig, err := Sign(ctx, "software:::helper-old", []byte("data"), nil)
	require.NoError(t, err)
	rotate(t, svc, "", "helper-old")
	_, err = svc.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "helper-old", Version: 2})
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	require.Error(t, Verify(ctx, "software:::"+keyversion.Name("helper-old", 2), []byte("data"), sig, nil))
	events := keyUseEvents(rec, "helper-old")
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"])
	assert.Equal(t, "2", events[0].Details["version"], "the event names the version the call requested")
}
