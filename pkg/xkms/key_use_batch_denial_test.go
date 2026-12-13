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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// TestKeyUseAudit_BatchWidePolicyDenialIsOneDenialPerItem pins that a policy
// refusal of a whole batch (the key's usage forbids the operation) is
// recorded as one deny event per refused item, each naming its version.
func TestKeyUseAudit_BatchWidePolicyDenialIsOneDenialPerItem(t *testing.T) {
	ctx := context.Background()
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)

	enc, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{
			{Plaintext: []byte("one")}, {Plaintext: []byte("two")}, {Plaintext: []byte("three")},
		},
	})
	require.NoError(t, err)
	items := make([]transport.DecryptBatchItem, len(enc.Results))
	for i, r := range enc.Results {
		require.Empty(t, r.Error)
		items[i] = decryptItem(r.Result)
	}
	setPolicy(t, svc, "aead", transport.KeyUsageVerifyMAC)

	assertDenials := func(t *testing.T, before int) {
		t.Helper()
		events := keyUseEvents(rec, "aead")[before:]
		require.Len(t, events, 3, "one denial per refused item")
		for _, ev := range events {
			assert.Equal(t, audit.OutcomeDeny, ev.Outcome)
			assert.Equal(t, KeyUseReasonPolicyDenied, ev.Details["reason"])
			assert.Equal(t, "1", ev.Details["version"])
		}
	}

	t.Run("encrypt", func(t *testing.T) {
		before := len(keyUseEvents(rec, "aead"))
		_, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{
				{Plaintext: []byte("one")}, {Plaintext: []byte("two")}, {Plaintext: []byte("three")},
			},
		})
		require.Error(t, err)
		assertDenials(t, before)
	})
	t.Run("decrypt", func(t *testing.T) {
		before := len(keyUseEvents(rec, "aead"))
		_, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: items})
		require.Error(t, err)
		assertDenials(t, before)
	})
}
