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

package tlog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

type tenantKey struct{}

// tenantCtx binds a log call to tenantID, as the node's service context
// does.
func tenantCtx(ctx context.Context, tenantID string) (context.Context, error) {
	return context.WithValue(ctx, tenantKey{}, tenantID), nil
}

// fakeVlog is an in-memory VlogClient whose logs are per tenant, the
// tenant taken from the call's context. A call without a tenant fails.
type fakeVlog struct {
	mu      sync.Mutex
	logs    map[string]map[string][][]byte
	creates int
	calls   int
	// origins records each create request's log origin.
	origins   []string
	createErr error
	listErr   error
	appendErr error
	// raceCreate makes the first VlogCreate fail after another node made
	// the log.
	raceCreate bool
}

func newFakeVlog() *fakeVlog { return &fakeVlog{logs: map[string]map[string][][]byte{}} }

func (f *fakeVlog) tenantLogs(ctx context.Context) (map[string][][]byte, error) {
	f.calls++
	tenant, ok := ctx.Value(tenantKey{}).(string)
	if !ok || tenant == "" {
		return nil, errors.New("no tenant on the call")
	}
	if f.logs[tenant] == nil {
		f.logs[tenant] = map[string][][]byte{}
	}
	return f.logs[tenant], nil
}

func (f *fakeVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	logs, err := f.tenantLogs(ctx)
	if err != nil {
		return nil, err
	}
	f.creates++
	f.origins = append(f.origins, req.Origin)
	if f.raceCreate {
		f.raceCreate = false
		logs[req.Log] = [][]byte{}
		return nil, errors.New("VLOG_LOG_EXISTS")
	}
	if f.createErr != nil {
		return nil, f.createErr
	}
	if _, ok := logs[req.Log]; ok {
		return nil, errors.New("VLOG_LOG_EXISTS")
	}
	logs[req.Log] = [][]byte{}
	return &vlogwire.CreateResult{Log: req.Log}, nil
}

func (f *fakeVlog) VlogList(ctx context.Context, _ *vlogwire.ListRequest) (*vlogwire.ListResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	logs, err := f.tenantLogs(ctx)
	if err != nil {
		return nil, err
	}
	if f.listErr != nil {
		return nil, f.listErr
	}
	res := &vlogwire.ListResult{}
	for name := range logs {
		res.Logs = append(res.Logs, name)
	}
	return res, nil
}

func (f *fakeVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	logs, err := f.tenantLogs(ctx)
	if err != nil {
		return nil, err
	}
	if f.appendErr != nil {
		return nil, f.appendErr
	}
	entries, ok := logs[req.Log]
	if !ok {
		return nil, errors.New("log not found")
	}
	logs[req.Log] = append(entries, req.Entries...)
	return &vlogwire.AppendResult{FirstIndex: uint64(len(entries)), Count: len(req.Entries)}, nil
}

func (f *fakeVlog) entries(tenant string) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logs[tenant][IssuanceLogName]
}

func issuedEntry(tenant string) *ca.IssuedEntry {
	return &ca.IssuedEntry{
		Kind:              ca.EntryKindCertIssued,
		CertificateSHA256: sha256.Sum256([]byte("cert")),
		Serial:            big.NewInt(0xabc),
		Profile:           "tls-server",
		TenantID:          tenant,
	}
}

func TestNewIssuanceLog_RefusesMissingParts(t *testing.T) {
	if _, err := NewIssuanceLog(nil, tenantCtx); !errors.Is(err, ErrNoVlogClient) {
		t.Fatalf("NewIssuanceLog(nil client) = %v, want ErrNoVlogClient", err)
	}
	if _, err := NewIssuanceLog(newFakeVlog(), nil); !errors.Is(err, ErrNoCallContext) {
		t.Fatalf("NewIssuanceLog(nil call context) = %v, want ErrNoCallContext", err)
	}
}

func TestIssuanceLog_AppendsEntry(t *testing.T) {
	f := newFakeVlog()
	l, err := NewIssuanceLog(f, tenantCtx)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
			t.Fatalf("AppendIssued: %v", err)
		}
	}
	if f.creates != 1 {
		t.Fatalf("log created %d times, want 1", f.creates)
	}
	entries := f.entries("tenant-a")
	if len(entries) != 2 {
		t.Fatalf("log holds %d entries, want 2", len(entries))
	}
	var got map[string]string
	if err := json.Unmarshal(entries[0], &got); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("cert"))
	want := map[string]string{
		"kind":               ca.EntryKindCertIssued,
		"certificate_sha256": hex.EncodeToString(sum[:]),
		"serial":             "abc",
		"profile":            "tls-server",
		"tenant":             "tenant-a",
	}
	if len(got) != len(want) {
		t.Fatalf("entry = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("entry[%q] = %q, want %q", k, got[k], v)
		}
	}
}

// TestIssuanceLog_TenantIsolation: each entry goes to its own tenant's
// log, never another's; a tenantless entry goes to the system tenant's.
func TestIssuanceLog_TenantIsolation(t *testing.T) {
	f := newFakeVlog()
	l, _ := NewIssuanceLog(f, tenantCtx)
	for _, tenant := range []string{"tenant-a", "tenant-b", "tenant-a", ""} {
		if err := l.AppendIssued(context.Background(), issuedEntry(tenant)); err != nil {
			t.Fatalf("AppendIssued(%q): %v", tenant, err)
		}
	}
	wantTenant := map[string]string{"tenant-a": "tenant-a", "tenant-b": "tenant-b", SystemTenant: ""}
	for tenant, want := range map[string]int{"tenant-a": 2, "tenant-b": 1, SystemTenant: 1} {
		entries := f.entries(tenant)
		if len(entries) != want {
			t.Fatalf("tenant %q log holds %d entries, want %d", tenant, len(entries), want)
		}
		for _, e := range entries {
			var got map[string]string
			if err := json.Unmarshal(e, &got); err != nil {
				t.Fatal(err)
			}
			if got["tenant"] != wantTenant[tenant] {
				t.Fatalf("tenant %q log holds an entry of tenant %q", tenant, got["tenant"])
			}
		}
	}
	if f.creates != 3 {
		t.Fatalf("logs created %d times, want one per tenant (3)", f.creates)
	}
	wantOrigins := []string{IssuanceLogOrigin("tenant-a"), IssuanceLogOrigin("tenant-b"), IssuanceLogOrigin(SystemTenant)}
	if !slices.Equal(f.origins, wantOrigins) {
		t.Fatalf("create origins %q, want %q (one origin per tenant log)", f.origins, wantOrigins)
	}
}

func TestIssuanceLog_UsesExistingLog(t *testing.T) {
	f := newFakeVlog()
	f.logs["tenant-a"] = map[string][][]byte{IssuanceLogName: {[]byte("earlier")}}
	l, _ := NewIssuanceLog(f, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
		t.Fatalf("AppendIssued: %v", err)
	}
	if f.creates != 0 {
		t.Fatalf("existing log re-created")
	}
	if n := len(f.entries("tenant-a")); n != 2 {
		t.Fatalf("log holds %d entries, want 2", n)
	}
}

func TestIssuanceLog_CreateRaceUsesOtherNodesLog(t *testing.T) {
	f := newFakeVlog()
	f.raceCreate = true
	l, _ := NewIssuanceLog(f, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
		t.Fatalf("AppendIssued: %v", err)
	}
	if n := len(f.entries("tenant-a")); n != 1 {
		t.Fatalf("log holds %d entries, want 1", n)
	}
}

func TestIssuanceLog_RefusesOnFailures(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name  string
		setup func(*fakeVlog)
	}{
		{"list fails", func(f *fakeVlog) { f.listErr = boom }},
		{"create fails", func(f *fakeVlog) { f.createErr = boom }},
		{"append fails", func(f *fakeVlog) { f.appendErr = boom }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeVlog()
			tc.setup(f)
			l, _ := NewIssuanceLog(f, tenantCtx)
			err := l.AppendIssued(context.Background(), issuedEntry("tenant-a"))
			if !errors.Is(err, boom) {
				t.Fatalf("AppendIssued = %v, want boom", err)
			}
			if len(f.entries("tenant-a")) != 0 {
				t.Fatal("entry written despite the failure")
			}
		})
	}
}

func TestIssuanceLog_RetriesCreateAfterFailure(t *testing.T) {
	f := newFakeVlog()
	f.createErr = errors.New("not leader")
	l, _ := NewIssuanceLog(f, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err == nil {
		t.Fatal("AppendIssued succeeded with a failing create")
	}
	f.createErr = nil
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
		t.Fatalf("AppendIssued after recovery: %v", err)
	}
	if n := len(f.entries("tenant-a")); n != 1 {
		t.Fatalf("log holds %d entries, want 1", n)
	}
}

// unconfirmedVlog answers an append with no entry appended.
type unconfirmedVlog struct{ *fakeVlog }

func (u unconfirmedVlog) VlogAppend(context.Context, *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	return &vlogwire.AppendResult{Count: 0}, nil
}

func TestIssuanceLog_RefusesUnconfirmedAppend(t *testing.T) {
	l, _ := NewIssuanceLog(unconfirmedVlog{newFakeVlog()}, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err == nil {
		t.Fatal("AppendIssued accepted an append of no entry")
	}
}

func TestIssuanceLog_RefusesInvalidEntry(t *testing.T) {
	wrongKind := issuedEntry("tenant-a")
	wrongKind.Kind = "revoked"
	noSerial := issuedEntry("tenant-a")
	noSerial.Serial = nil
	negative := issuedEntry("tenant-a")
	negative.Serial = big.NewInt(-1)
	for name, e := range map[string]*ca.IssuedEntry{"nil": nil, "kind": wrongKind, "serial": noSerial, "negative": negative} {
		t.Run(name, func(t *testing.T) {
			f := newFakeVlog()
			l, _ := NewIssuanceLog(f, tenantCtx)
			if err := l.AppendIssued(context.Background(), e); !errors.Is(err, ErrInvalidIssuedEntry) {
				t.Fatalf("AppendIssued = %v, want ErrInvalidIssuedEntry", err)
			}
			if f.calls != 0 {
				t.Fatal("log called for an invalid entry")
			}
		})
	}
}

func TestIssuanceLog_RefusesOnCallContextError(t *testing.T) {
	boom := errors.New("sealed")
	f := newFakeVlog()
	l, _ := NewIssuanceLog(f, func(context.Context, string) (context.Context, error) { return nil, boom })
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); !errors.Is(err, boom) {
		t.Fatalf("AppendIssued = %v, want the call-context error", err)
	}
	if f.calls != 0 {
		t.Fatal("log called despite the call-context error")
	}
}
