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

package gui

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/xkey/pkg/audit"
)

// TestKeyUseAuditSink_KeepsCanonicalColumnsInQRDB checks that a key-use
// event for a non-system tenant reaches the underlying go-qrdb log with its
// own actor, tenant and outcome, so a tenant query on that log finds it.
func TestKeyUseAuditSink_KeepsCanonicalColumnsInQRDB(t *testing.T) {
	ring := xkms.NewQRDBAuditRingBuffer(16)
	store, err := audit.NewQRDBStore(ring)
	if err != nil {
		t.Fatal(err)
	}
	sink := newKeyUseAuditSink(store)
	ctx := context.Background()
	for _, outcome := range []string{"allow", "deny"} {
		if err := sink.Emit(ctx, qrdbsdk.NodeAuditEvent{
			Actor:      "alice",
			TenantID:   "tenant-a",
			Resource:   "key:k1",
			Action:     "key.use.sign",
			Outcome:    outcome,
			Attributes: map[string]any{"key_id": "k1", "reason": "policy"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	page, err := ring.Query(ctx, xkms.QRDBNodeAuditFilter{TenantID: "tenant-a"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 2 {
		t.Fatalf("underlying log has %d tenant-a events, want 2", len(page.Events))
	}
	for i, want := range []string{"allow", "deny"} {
		ev := page.Events[i]
		if ev.Actor != "alice" || ev.TenantID != "tenant-a" || ev.Outcome != want || ev.Resource != "key:k1" {
			t.Fatalf("event %d = actor %q tenant %q outcome %q resource %q", i, ev.Actor, ev.TenantID, ev.Outcome, ev.Resource)
		}
	}

	// The store reads the same columns back, and Success follows the outcome.
	got, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{TenantID: "tenant-a", Outcome: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Events) != 1 || got.Events[0].Actor != "alice" {
		t.Fatalf("sink query = %+v, want one deny by alice", got.Events)
	}
	entries, err := store.Query(audit.QueryFilter{KeyID: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || !entries[0].Success || entries[1].Success {
		t.Fatalf("store entries = %+v, want allow success then deny failure", entries)
	}
}
