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
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
)

// TestIssuanceLog_EntryEncoderIsInternal pins the package's public surface:
// the CA encodes and appends its records through AppendIssued; no SPEC row
// defines a separately callable entry encoder, so none is exported.
func TestIssuanceLog_EntryEncoderIsInternal(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "issuance.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse issuance.go: %v", err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		if fn.Name.IsExported() && fn.Name.Name != "NewIssuanceLog" && fn.Name.Name != "IssuanceLogOrigin" {
			t.Errorf("issuance.go exports function %s outside the issuance log's API", fn.Name.Name)
		}
	}
}

// blockingListVlog blocks VlogList for one tenant until release is closed.
type blockingListVlog struct {
	*issuanceVlog
	blockTenant string
	entered     chan struct{}
	release     chan struct{}
}

func (b *blockingListVlog) VlogList(ctx context.Context, req *vlogwire.ListRequest) (*vlogwire.ListResult, error) {
	if tenant, _ := ctx.Value(tenantKey{}).(string); tenant == b.blockTenant {
		close(b.entered)
		<-b.release
	}
	return b.issuanceVlog.VlogList(ctx, req)
}

// TestIssuanceLog_SlowTenantInitDoesNotBlockOthers: while one tenant's
// first log lookup hangs, another tenant's issuance is appended.
func TestIssuanceLog_SlowTenantInitDoesNotBlockOthers(t *testing.T) {
	fake := &blockingListVlog{issuanceVlog: newIssuanceVlog(), blockTenant: "slow", entered: make(chan struct{}), release: make(chan struct{})}
	l, err := NewIssuanceLog(fake, tenantCtx)
	if err != nil {
		t.Fatal(err)
	}
	slowDone := make(chan error, 1)
	go func() { slowDone <- l.AppendIssued(context.Background(), issuedEntry("slow")) }()
	<-fake.entered

	fastDone := make(chan error, 1)
	go func() { fastDone <- l.AppendIssued(context.Background(), issuedEntry("fast")) }()
	select {
	case err := <-fastDone:
		if err != nil {
			t.Fatalf("fast tenant AppendIssued: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(fake.release)
		t.Fatal("fast tenant's issuance waited on the slow tenant's log set-up")
	}
	close(fake.release)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow tenant AppendIssued: %v", err)
	}
	if n := len(fake.entries("fast")); n != 1 {
		t.Fatalf("fast tenant log has %d entries, want 1", n)
	}
}
