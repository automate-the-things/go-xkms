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
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/audit"
	"github.com/jeremyhahn/go-xkms/xkey/pkg/gui/services"
)

// The desktop app's key uses land in the store its audit service queries,
// not in a private ring the audit view cannot see.
func TestKeyUseAuditSink_UsesAreVisibleThroughTheAuditService(t *testing.T) {
	store, err := audit.NewQRDBStore(xkmssdk.NewQRDBAuditRingBuffer(100))
	if err != nil {
		t.Fatalf("NewQRDBStore: %v", err)
	}
	sink := newKeyUseAuditSink(store)
	ctx := context.Background()
	for _, ev := range []qrdbsdk.NodeAuditEvent{
		{Actor: "local", Resource: "keys", Action: "key_use", Outcome: "allow",
			Attributes: map[string]any{"backend": "software", "key_id": "signer", "operation": "sign", "reason": "allowed", "version": "1"}},
		{Actor: "local", Resource: "keys", Action: "key_use", Outcome: "deny",
			Attributes: map[string]any{"backend": "software", "key_id": "signer", "operation": "export_key", "reason": "policy_denied", "version": "1"}},
	} {
		if err := sink.Emit(ctx, ev); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	}

	auditSvc := services.NewAuditService(store)
	auditSvc.SetAuthorizer(&auditReadGrantAuthorizer{subject: "auditor"})
	auditSvc.SetContext(xkmssdk.QRDBWithIdentity(ctx, &xkmssdk.QRDBIdentity{Subject: "auditor", TenantID: "system"}))
	entries, err := auditSvc.GetEntries(&services.AuditFilter{Operation: "key_use", KeyID: "signer"})
	if err != nil {
		t.Fatalf("GetEntries: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("audit service shows %d key-use entries, want 2: %+v", len(entries), entries)
	}
	outcomes := map[bool]string{}
	for _, e := range entries {
		if e.Backend != "software" {
			t.Errorf("entry backend = %q, want software", e.Backend)
		}
		outcomes[e.Success], _ = e.Details["operation"].(string)
	}
	if outcomes[true] != "sign" || outcomes[false] != "export_key" {
		t.Errorf("allowed/denied operations = %v, want sign allowed and export_key denied", outcomes)
	}

	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Action: "key_use", Outcome: "deny"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(page.Events) != 1 || page.Events[0].Attributes["key_id"] != "signer" {
		t.Errorf("sink query for denials = %+v, want the one export_key denial", page.Events)
	}
}
