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
	"fmt"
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

// goldenAuditEvent is the fixed event the audit goldens record.
func goldenAuditEvent() *audit.Event {
	return &audit.Event{
		Timestamp:  auditRecordGoldenTime,
		Subject:    "alice",
		Action:     "sign",
		Resource:   "keys",
		ResourceID: "key-1",
		Outcome:    audit.OutcomeAllow,
		Details:    map[string]string{"transport": "grpc", "remote_addr": "10.0.0.7", "role": "operator"},
	}
}

// chainedAuditEvent is the golden event's n-th successor in a trail, n
// minutes later; its record carries the hash of the one before it.
func chainedAuditEvent(n int) *audit.Event {
	ev := goldenAuditEvent()
	ev.Timestamp = auditRecordGoldenTime.Add(time.Duration(n) * time.Minute)
	ev.Action = "verify"
	return ev
}

// emitGoldenAuditRecord emits a fixed event through audit.Emit and returns
// the record the node sink stored.
func emitGoldenAuditRecord(t *testing.T) qrdbsdk.NodeAuditEvent {
	t.Helper()
	sink := qrdbsdk.NewAuditRingBuffer(4)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	err := audit.Emit(ctx, sink, goldenAuditEvent())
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
	checkGoldenAuditEvent(t, ev)
}

// checkGoldenAuditEvent checks each field of a recorded golden event.
func checkGoldenAuditEvent(t *testing.T, ev qrdbsdk.NodeAuditEvent) {
	t.Helper()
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

// auditTrailGoldenPath is a durable audit trail: the hash-chained NDJSON
// file the node's file logger (qrdbsdk.NewAuditFileLogger) wrote for the
// golden event and one chained successor, emitted through audit.Emit; the
// second record carries prev_hash. A trail an earlier release wrote
// must reopen, verify and answer queries after an upgrade.
const auditTrailGoldenPath = "testdata/stored-format/audit-trail-v1.ndjson"

// chainVerifier is the chain check the file logger offers beyond
// NodeAuditLogger.
type chainVerifier interface {
	VerifyChain(ctx context.Context) error
}

// TestAuditRecordGolden_FileLoggerReopensTheCommittedTrail reopens a copy of
// the committed trail with the durable file logger, verifies its hash chain,
// reads the golden event back through the logger's Query, and appends a new
// event that continues the chain.
func TestAuditRecordGolden_FileLoggerReopensTheCommittedTrail(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})

	if *updateAuditRecordGolden {
		path := filepath.Join(t.TempDir(), "audit.ndjson")
		sink, err := qrdbsdk.NewAuditFileLogger(path)
		if err != nil {
			t.Fatalf("NewAuditFileLogger: %v", err)
		}
		for _, ev := range []*audit.Event{goldenAuditEvent(), chainedAuditEvent(1)} {
			if err := audit.Emit(ctx, sink, ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(auditTrailGoldenPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	committed, err := os.ReadFile(auditTrailGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", auditTrailGoldenPath, err)
	}
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	if err := os.WriteFile(path, committed, 0o600); err != nil {
		t.Fatal(err)
	}

	sink, err := qrdbsdk.NewAuditFileLogger(path)
	if err != nil {
		t.Fatalf("the file logger does not reopen the committed trail: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	verifier, ok := sink.(chainVerifier)
	if !ok {
		t.Fatalf("the file logger %T offers no chain verification", sink)
	}
	if err := verifier.VerifyChain(ctx); err != nil {
		t.Fatalf("the committed trail does not verify: %v", err)
	}

	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Actor: "alice"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(page.Events) != 2 {
		t.Fatalf("the committed trail answers %d events for alice, want 2", len(page.Events))
	}
	checkGoldenAuditEvent(t, page.Events[0])
	if page.Events[1].Action != "verify" || !page.Events[1].Timestamp.Equal(chainedAuditEvent(1).Timestamp) {
		t.Errorf("second record = %s at %v, want the chained verify event", page.Events[1].Action, page.Events[1].Timestamp)
	}

	// The reopened trail continues: a new event appends to the old chain.
	if err := audit.Emit(ctx, sink, chainedAuditEvent(2)); err != nil {
		t.Fatalf("Emit onto the reopened trail: %v", err)
	}
	if err := verifier.VerifyChain(ctx); err != nil {
		t.Fatalf("the chain does not verify after an append to the committed trail: %v", err)
	}
	page, err = sink.Query(ctx, qrdbsdk.NodeAuditFilter{Actor: "alice"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	want := []*audit.Event{goldenAuditEvent(), chainedAuditEvent(1), chainedAuditEvent(2)}
	for _, f := range trailEventFaults(page.Events, want) {
		t.Error(f)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(after, committed) {
		t.Error("the append rewrote the committed records")
	}
	if n := bytes.Count(after, []byte("\n")); n != len(want) {
		t.Errorf("the trail file holds %d records after one append to %d, want %d", n, len(want)-1, len(want))
	}
}

// trailEventFaults reports each way the events the logger answers differ,
// in order, from want by action and timestamp, so a logger that records a
// duplicate in place of the appended event, or records an event twice, is
// caught and not only a wrong count.
func trailEventFaults(got []qrdbsdk.NodeAuditEvent, want []*audit.Event) []string {
	var faults []string
	if len(got) != len(want) {
		faults = append(faults, fmt.Sprintf("the trail answers %d events, want %d", len(got), len(want)))
	}
	for i := 0; i < len(got) && i < len(want); i++ {
		if got[i].Action != want[i].Action || !got[i].Timestamp.Equal(want[i].Timestamp) {
			faults = append(faults, fmt.Sprintf("record %d = %s at %v, want %s at %v", i, got[i].Action, got[i].Timestamp, want[i].Action, want[i].Timestamp))
		}
	}
	return faults
}

// TestTrailEventFaults_CatchesADuplicateAppend holds the append check to the
// appended event: a trail whose third record repeats the second, or that
// holds the appended event twice, is reported; the right trail is not.
func TestTrailEventFaults_CatchesADuplicateAppend(t *testing.T) {
	want := []*audit.Event{goldenAuditEvent(), chainedAuditEvent(1), chainedAuditEvent(2)}
	rec := func(ev *audit.Event) qrdbsdk.NodeAuditEvent {
		return qrdbsdk.NodeAuditEvent{Action: ev.Action, Timestamp: ev.Timestamp}
	}
	right := []qrdbsdk.NodeAuditEvent{rec(want[0]), rec(want[1]), rec(want[2])}
	if faults := trailEventFaults(right, want); len(faults) != 0 {
		t.Fatalf("the right trail: %v", faults)
	}
	for name, got := range map[string][]qrdbsdk.NodeAuditEvent{
		"second repeated in place of the append": {rec(want[0]), rec(want[1]), rec(want[1])},
		"appended event recorded twice":          {rec(want[0]), rec(want[1]), rec(want[2]), rec(want[2])},
		"appended event lost":                    {rec(want[0]), rec(want[1])},
	} {
		if faults := trailEventFaults(got, want); len(faults) == 0 {
			t.Errorf("%s: no fault reported", name)
		}
	}
}

// TestAuditRecordGolden_FileLoggerRefusesABrokenHistoricalLink copies the
// committed trail, changes only the second record's prev_hash, and requires
// the file logger to refuse the trail on reopen or on chain verification, so
// the reopen test above holds only while the logger checks the committed
// chain link.
func TestAuditRecordGolden_FileLoggerRefusesABrokenHistoricalLink(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	committed, err := os.ReadFile(auditTrailGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", auditTrailGoldenPath, err)
	}
	lines := bytes.SplitAfter(committed, []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("the committed trail holds %d lines, want at least 2", len(lines))
	}
	var second struct {
		PrevHash string `json:"prev_hash"`
	}
	if err := json.Unmarshal(lines[1], &second); err != nil {
		t.Fatalf("decode the second record: %v", err)
	}
	if second.PrevHash == "" {
		t.Fatal("the second record of the committed trail carries no prev_hash")
	}
	flipped := []byte(second.PrevHash)
	if flipped[0] == '0' {
		flipped[0] = '1'
	} else {
		flipped[0] = '0'
	}
	field := []byte(`"prev_hash":"` + second.PrevHash + `"`)
	if bytes.Count(lines[1], field) != 1 {
		t.Fatalf("the second record does not hold %s exactly once", field)
	}
	lines[1] = bytes.Replace(lines[1], field, []byte(`"prev_hash":"`+string(flipped)+`"`), 1)

	path := filepath.Join(t.TempDir(), "audit.ndjson")
	if err := os.WriteFile(path, bytes.Join(lines, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	sink, err := qrdbsdk.NewAuditFileLogger(path)
	if err != nil {
		return // refused on reopen
	}
	t.Cleanup(func() { _ = sink.Close() })
	verifier, ok := sink.(chainVerifier)
	if !ok {
		t.Fatalf("the file logger %T offers no chain verification", sink)
	}
	if err := verifier.VerifyChain(ctx); err == nil {
		t.Fatal("the file logger accepts the committed trail with the second record's prev_hash changed")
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
