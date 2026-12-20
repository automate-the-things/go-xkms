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

// fakeVlog is an in-memory VlogClient.
type fakeVlog struct {
	mu        sync.Mutex
	logs      map[string][][]byte
	creates   int
	createErr error
	listErr   error
	appendErr error
	// raceCreate makes the first VlogCreate fail after another node made
	// the log.
	raceCreate bool
	ctxs       []context.Context
}

func newFakeVlog() *fakeVlog { return &fakeVlog{logs: map[string][][]byte{}} }

func (f *fakeVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	f.ctxs = append(f.ctxs, ctx)
	if f.raceCreate {
		f.raceCreate = false
		f.logs[req.Log] = nil
		return nil, errors.New("VLOG_LOG_EXISTS")
	}
	if f.createErr != nil {
		return nil, f.createErr
	}
	if _, ok := f.logs[req.Log]; ok {
		return nil, errors.New("VLOG_LOG_EXISTS")
	}
	f.logs[req.Log] = nil
	return &vlogwire.CreateResult{Log: req.Log}, nil
}

func (f *fakeVlog) VlogList(ctx context.Context, _ *vlogwire.ListRequest) (*vlogwire.ListResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	if f.listErr != nil {
		return nil, f.listErr
	}
	res := &vlogwire.ListResult{}
	for name := range f.logs {
		res.Logs = append(res.Logs, name)
	}
	return res, nil
}

func (f *fakeVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	if f.appendErr != nil {
		return nil, f.appendErr
	}
	entries, ok := f.logs[req.Log]
	if !ok {
		return nil, errors.New("log not found")
	}
	f.logs[req.Log] = append(entries, req.Entries...)
	return &vlogwire.AppendResult{FirstIndex: uint64(len(entries)), Count: len(req.Entries)}, nil
}

func issuedEntry() *ca.IssuedEntry {
	return &ca.IssuedEntry{
		Kind:              ca.EntryKindCertIssued,
		CertificateSHA256: sha256.Sum256([]byte("cert")),
		Serial:            big.NewInt(0xabc),
		Profile:           "tls-server",
		TenantID:          "tenant-a",
	}
}

func TestNewIssuanceLog_RefusesNilClient(t *testing.T) {
	if _, err := NewIssuanceLog(nil, nil); !errors.Is(err, ErrNoVlogClient) {
		t.Fatalf("NewIssuanceLog(nil) = %v, want ErrNoVlogClient", err)
	}
}

func TestIssuanceLog_AppendsEntry(t *testing.T) {
	f := newFakeVlog()
	l, err := NewIssuanceLog(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := l.AppendIssued(context.Background(), issuedEntry()); err != nil {
			t.Fatalf("AppendIssued: %v", err)
		}
	}
	if f.creates != 1 {
		t.Fatalf("log created %d times, want 1", f.creates)
	}
	entries := f.logs[IssuanceLogName]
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

func TestIssuanceLog_UsesExistingLog(t *testing.T) {
	f := newFakeVlog()
	f.logs[IssuanceLogName] = [][]byte{[]byte("earlier")}
	l, _ := NewIssuanceLog(f, nil)
	if err := l.AppendIssued(context.Background(), issuedEntry()); err != nil {
		t.Fatalf("AppendIssued: %v", err)
	}
	if f.creates != 0 {
		t.Fatalf("existing log re-created")
	}
	if n := len(f.logs[IssuanceLogName]); n != 2 {
		t.Fatalf("log holds %d entries, want 2", n)
	}
}

func TestIssuanceLog_CreateRaceUsesOtherNodesLog(t *testing.T) {
	f := newFakeVlog()
	f.raceCreate = true
	l, _ := NewIssuanceLog(f, nil)
	if err := l.AppendIssued(context.Background(), issuedEntry()); err != nil {
		t.Fatalf("AppendIssued: %v", err)
	}
	if n := len(f.logs[IssuanceLogName]); n != 1 {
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
			l, _ := NewIssuanceLog(f, nil)
			err := l.AppendIssued(context.Background(), issuedEntry())
			if !errors.Is(err, boom) {
				t.Fatalf("AppendIssued = %v, want boom", err)
			}
			if len(f.logs[IssuanceLogName]) != 0 {
				t.Fatal("entry written despite the failure")
			}
		})
	}
}

func TestIssuanceLog_RetriesCreateAfterFailure(t *testing.T) {
	f := newFakeVlog()
	f.createErr = errors.New("not leader")
	l, _ := NewIssuanceLog(f, nil)
	if err := l.AppendIssued(context.Background(), issuedEntry()); err == nil {
		t.Fatal("AppendIssued succeeded with a failing create")
	}
	f.createErr = nil
	if err := l.AppendIssued(context.Background(), issuedEntry()); err != nil {
		t.Fatalf("AppendIssued after recovery: %v", err)
	}
	if n := len(f.logs[IssuanceLogName]); n != 1 {
		t.Fatalf("log holds %d entries, want 1", n)
	}
}

// unconfirmedVlog answers an append with no entry appended.
type unconfirmedVlog struct{ *fakeVlog }

func (u unconfirmedVlog) VlogAppend(context.Context, *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	return &vlogwire.AppendResult{Count: 0}, nil
}

func TestIssuanceLog_RefusesUnconfirmedAppend(t *testing.T) {
	l, _ := NewIssuanceLog(unconfirmedVlog{newFakeVlog()}, nil)
	if err := l.AppendIssued(context.Background(), issuedEntry()); err == nil {
		t.Fatal("AppendIssued accepted an append of no entry")
	}
}

func TestIssuanceLog_RefusesInvalidEntry(t *testing.T) {
	wrongKind := issuedEntry()
	wrongKind.Kind = "revoked"
	noSerial := issuedEntry()
	noSerial.Serial = nil
	negative := issuedEntry()
	negative.Serial = big.NewInt(-1)
	for name, e := range map[string]*ca.IssuedEntry{"nil": nil, "kind": wrongKind, "serial": noSerial, "negative": negative} {
		t.Run(name, func(t *testing.T) {
			f := newFakeVlog()
			l, _ := NewIssuanceLog(f, nil)
			if err := l.AppendIssued(context.Background(), e); !errors.Is(err, ErrInvalidIssuedEntry) {
				t.Fatalf("AppendIssued = %v, want ErrInvalidIssuedEntry", err)
			}
			if len(f.logs) != 0 {
				t.Fatal("log touched for an invalid entry")
			}
		})
	}
}

type ctxKey struct{}

func TestIssuanceLog_CallContext(t *testing.T) {
	f := newFakeVlog()
	l, _ := NewIssuanceLog(f, func(ctx context.Context) (context.Context, error) {
		return context.WithValue(ctx, ctxKey{}, "service"), nil
	})
	if err := l.AppendIssued(context.Background(), issuedEntry()); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f.ctxs, func(c context.Context) bool { return c.Value(ctxKey{}) == "service" }) || slices.ContainsFunc(f.ctxs, func(c context.Context) bool { return c.Value(ctxKey{}) != "service" }) {
		t.Fatal("a log call was not made under the call context")
	}

	boom := errors.New("sealed")
	f2 := newFakeVlog()
	l2, _ := NewIssuanceLog(f2, func(context.Context) (context.Context, error) { return nil, boom })
	if err := l2.AppendIssued(context.Background(), issuedEntry()); !errors.Is(err, boom) {
		t.Fatalf("AppendIssued = %v, want the call-context error", err)
	}
	if len(f2.ctxs) != 0 {
		t.Fatal("log called despite the call-context error")
	}
}
