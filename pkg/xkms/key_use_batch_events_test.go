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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// Each allowed item of a batch is a use of its own: it gets its own allow
// event, as each refused item gets its own deny event.
func TestKeyUseAudit_BatchWritesOneAllowEventPerItem(t *testing.T) {
	ctx := context.Background()
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)

	before := len(keyUseEvents(rec, "aead"))
	enc, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{
			{Plaintext: []byte("one")}, {Plaintext: []byte("two")}, {Plaintext: []byte("three")},
		},
	})
	require.NoError(t, err)
	events := keyUseEvents(rec, "aead")
	require.Len(t, events, before+3, "one allow event per encrypted item")
	for _, ev := range events[before:] {
		require.Equal(t, audit.OutcomeAllow, ev.Outcome)
		require.Equal(t, KeyUseReasonAllowed, ev.Details["reason"])
		require.Equal(t, "1", ev.Details["version"])
	}

	items := make([]transport.DecryptBatchItem, len(enc.Results))
	for i, r := range enc.Results {
		require.Empty(t, r.Error)
		items[i] = decryptItem(r.Result)
	}
	before = len(keyUseEvents(rec, "aead"))
	dec, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: items})
	require.NoError(t, err)
	for _, r := range dec.Results {
		require.Empty(t, r.Error)
	}
	events = keyUseEvents(rec, "aead")
	require.Len(t, events, before+3, "one allow event per decrypted item")
	for _, ev := range events[before:] {
		require.Equal(t, audit.OutcomeAllow, ev.Outcome)
		require.Equal(t, KeyUseReasonAllowed, ev.Details["reason"])
		require.Equal(t, "1", ev.Details["version"])
	}
}
