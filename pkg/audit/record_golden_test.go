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

package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// updateAuditRecordGolden regenerates the audit-record golden fixture. The
// audit record go-xkms emits (audit.Event mapped onto go-qrdb's
// NodeAuditEvent, JSON) is a stored format (SPEC row
// public-surface-stability). Before the version 1 release-candidate freeze it
// may change: regenerate with -update.
var updateAuditRecordGolden = flag.Bool("update", false,
	"regenerate the audit-record golden fixture under testdata/stored-format")

const auditRecordGoldenPath = "testdata/stored-format/audit-record-v1.json"

var auditRecordGoldenTime = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// emitGoldenAuditRecord emits a fixed event through audit.Emit and returns
// the record the node sink stored.
func emitGoldenAuditRecord(t *testing.T) qrdbsdk.NodeAuditEvent {
	t.Helper()
	sink := qrdbsdk.NewAuditRingBuffer(4)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	err := audit.Emit(ctx, sink, &audit.Event{
		Timestamp:  auditRecordGoldenTime,
		Subject:    "alice",
		Action:     "sign",
		Resource:   "keys",
		ResourceID: "key-1",
		Outcome:    audit.OutcomeAllow,
		Details:    map[string]string{"transport": "grpc", "remote_addr": "10.0.0.7", "role": "operator"},
	})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Actor: "alice"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(page.Events) != 1 {
		t.Fatalf("sink holds %d records, want 1", len(page.Events))
	}
	return page.Events[0]
}

// TestAuditRecordGolden_EmitWritesTheGoldenRecord pins the record bytes.
func TestAuditRecordGolden_EmitWritesTheGoldenRecord(t *testing.T) {
	record, err := json.Marshal(emitGoldenAuditRecord(t))
	if err != nil {
		t.Fatal(err)
	}
	if *updateAuditRecordGolden {
		if err := os.MkdirAll(filepath.Dir(auditRecordGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(auditRecordGoldenPath, append(record, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden := readAuditRecordGolden(t)
	if !bytes.Equal(record, golden) {
		t.Fatalf("the audit record changed:\n got  %s\n want %s\n"+
			"before the release-candidate freeze regenerate with -update", record, golden)
	}
}

// TestAuditRecordGolden_DecodesTheGoldenRecord decodes the committed record
// with the current code and checks each field.
func TestAuditRecordGolden_DecodesTheGoldenRecord(t *testing.T) {
	var ev qrdbsdk.NodeAuditEvent
	if err := json.Unmarshal(readAuditRecordGolden(t), &ev); err != nil {
		t.Fatalf("decode audit record: %v", err)
	}
	checks := []struct{ name, got, want string }{
		{"actor", ev.Actor, "alice"},
		{"tenant", ev.TenantID, "acme"},
		{"action", ev.Action, "sign"},
		{"resource", ev.Resource, "keys"},
		{"outcome", ev.Outcome, audit.OutcomeAllow},
		{"client ip", ev.ClientIP, "10.0.0.7"},
		{"role", ev.Role, "operator"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if ev.Attributes["resource_id"] != "key-1" {
		t.Errorf("attribute resource_id = %v, want key-1", ev.Attributes["resource_id"])
	}
	if ev.Attributes["transport"] != "grpc" {
		t.Errorf("attribute transport = %v, want grpc", ev.Attributes["transport"])
	}
	if !ev.Timestamp.Equal(auditRecordGoldenTime) {
		t.Errorf("timestamp = %v, want %v", ev.Timestamp, auditRecordGoldenTime)
	}
}

func readAuditRecordGolden(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(auditRecordGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", auditRecordGoldenPath, err)
	}
	return bytes.TrimSuffix(b, []byte("\n"))
}
