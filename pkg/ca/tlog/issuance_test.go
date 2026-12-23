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
)

type tenantKey struct{}

// tenantCtx binds a log call to tenantID, as the node's service context
// does.
func tenantCtx(ctx context.Context, tenantID string) (context.Context, error) {
	return context.WithValue(ctx, tenantKey{}, tenantID), nil
}

// issuanceVlog is an in-memory VlogClient whose logs are per tenant, the
// tenant taken from the call's context. A call without a tenant fails, and
// so does a call in any tenant but the system tenant, as go-qrdb refuses
// the node's service principal there.
type issuanceVlog struct {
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

func newIssuanceVlog() *issuanceVlog { return &issuanceVlog{logs: map[string]map[string][][]byte{}} }

func (f *issuanceVlog) tenantLogs(ctx context.Context) (map[string][][]byte, error) {
	f.calls++
	tenant, ok := ctx.Value(tenantKey{}).(string)
	if !ok || tenant == "" {
		return nil, errors.New("no tenant on the call")
	}
	if tenant != SystemTenant {
		return nil, errors.New("permission denied: identity not in target tenant")
	}
	if f.logs[tenant] == nil {
		f.logs[tenant] = map[string][][]byte{}
	}
	return f.logs[tenant], nil
}

func (f *issuanceVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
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

func (f *issuanceVlog) VlogList(ctx context.Context, _ *vlogwire.ListRequest) (*vlogwire.ListResult, error) {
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

func (f *issuanceVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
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

// entries returns the system tenant's issuance log.
func (f *issuanceVlog) entries() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logs[SystemTenant][IssuanceLogName]
}

func issuedEntry(tenant string) *IssuedEntry {
	return &IssuedEntry{
		Kind:              KindCertIssued,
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
	if _, err := NewIssuanceLog(newIssuanceVlog(), nil); !errors.Is(err, ErrNoCallContext) {
		t.Fatalf("NewIssuanceLog(nil call context) = %v, want ErrNoCallContext", err)
	}
}

func TestIssuanceLog_AppendsEntry(t *testing.T) {
	f := newIssuanceVlog()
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
	entries := f.entries()
	if len(entries) != 2 {
		t.Fatalf("log holds %d entries, want 2", len(entries))
	}
	var got map[string]string
	if err := json.Unmarshal(entries[0], &got); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("cert"))
	want := map[string]string{
		"kind":               KindCertIssued,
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

// TestIssuanceLog_EveryTenantInSystemLog: every tenant's entry, and a
// tenantless one, goes to the system tenant's single log, the only tenant
// the node's service principal may write in, and names its own tenant; no
// call is made in another tenant.
func TestIssuanceLog_EveryTenantInSystemLog(t *testing.T) {
	f := newIssuanceVlog()
	var callTenants []string
	l, _ := NewIssuanceLog(f, func(ctx context.Context, tenantID string) (context.Context, error) {
		callTenants = append(callTenants, tenantID)
		return tenantCtx(ctx, tenantID)
	})
	order := []string{"tenant-a", "tenant-b", "tenant-a", ""}
	for _, tenant := range order {
		if err := l.AppendIssued(context.Background(), issuedEntry(tenant)); err != nil {
			t.Fatalf("AppendIssued(%q): %v", tenant, err)
		}
	}
	entries := f.entries()
	if len(entries) != len(order) {
		t.Fatalf("system log holds %d entries, want %d", len(entries), len(order))
	}
	for i, e := range entries {
		var got map[string]string
		if err := json.Unmarshal(e, &got); err != nil {
			t.Fatal(err)
		}
		if got["tenant"] != order[i] {
			t.Fatalf("entry %d names tenant %q, want %q", i, got["tenant"], order[i])
		}
	}
	if len(f.logs) != 1 {
		t.Fatalf("logs kept in %d tenants, want only the system tenant", len(f.logs))
	}
	for _, tenant := range callTenants {
		if tenant != SystemTenant {
			t.Fatalf("log call made in tenant %q, want only %q", tenant, SystemTenant)
		}
	}
	if f.creates != 1 {
		t.Fatalf("log created %d times, want 1", f.creates)
	}
	if want := []string{IssuanceLogOrigin(SystemTenant)}; !slices.Equal(f.origins, want) {
		t.Fatalf("create origins %q, want %q", f.origins, want)
	}
}

func TestIssuanceLog_UsesExistingLog(t *testing.T) {
	f := newIssuanceVlog()
	f.logs[SystemTenant] = map[string][][]byte{IssuanceLogName: {[]byte("earlier")}}
	l, _ := NewIssuanceLog(f, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
		t.Fatalf("AppendIssued: %v", err)
	}
	if f.creates != 0 {
		t.Fatalf("existing log re-created")
	}
	if n := len(f.entries()); n != 2 {
		t.Fatalf("log holds %d entries, want 2", n)
	}
}

func TestIssuanceLog_CreateRaceUsesOtherNodesLog(t *testing.T) {
	f := newIssuanceVlog()
	f.raceCreate = true
	l, _ := NewIssuanceLog(f, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
		t.Fatalf("AppendIssued: %v", err)
	}
	if n := len(f.entries()); n != 1 {
		t.Fatalf("log holds %d entries, want 1", n)
	}
}

func TestIssuanceLog_RefusesOnFailures(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name  string
		setup func(*issuanceVlog)
	}{
		{"list fails", func(f *issuanceVlog) { f.listErr = boom }},
		{"create fails", func(f *issuanceVlog) { f.createErr = boom }},
		{"append fails", func(f *issuanceVlog) { f.appendErr = boom }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newIssuanceVlog()
			tc.setup(f)
			l, _ := NewIssuanceLog(f, tenantCtx)
			err := l.AppendIssued(context.Background(), issuedEntry("tenant-a"))
			if !errors.Is(err, boom) {
				t.Fatalf("AppendIssued = %v, want boom", err)
			}
			if len(f.entries()) != 0 {
				t.Fatal("entry written despite the failure")
			}
		})
	}
}

func TestIssuanceLog_RetriesCreateAfterFailure(t *testing.T) {
	f := newIssuanceVlog()
	f.createErr = errors.New("not leader")
	l, _ := NewIssuanceLog(f, tenantCtx)
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err == nil {
		t.Fatal("AppendIssued succeeded with a failing create")
	}
	f.createErr = nil
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); err != nil {
		t.Fatalf("AppendIssued after recovery: %v", err)
	}
	if n := len(f.entries()); n != 1 {
		t.Fatalf("log holds %d entries, want 1", n)
	}
}

// unconfirmedVlog answers an append with no entry appended.
type unconfirmedVlog struct{ *issuanceVlog }

func (u unconfirmedVlog) VlogAppend(context.Context, *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	return &vlogwire.AppendResult{Count: 0}, nil
}

func TestIssuanceLog_RefusesUnconfirmedAppend(t *testing.T) {
	l, _ := NewIssuanceLog(unconfirmedVlog{newIssuanceVlog()}, tenantCtx)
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
	for name, e := range map[string]*IssuedEntry{"nil": nil, "kind": wrongKind, "serial": noSerial, "negative": negative} {
		t.Run(name, func(t *testing.T) {
			f := newIssuanceVlog()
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
	f := newIssuanceVlog()
	l, _ := NewIssuanceLog(f, func(context.Context, string) (context.Context, error) { return nil, boom })
	if err := l.AppendIssued(context.Background(), issuedEntry("tenant-a")); !errors.Is(err, boom) {
		t.Fatalf("AppendIssued = %v, want the call-context error", err)
	}
	if f.calls != 0 {
		t.Fatal("log called despite the call-context error")
	}
}
