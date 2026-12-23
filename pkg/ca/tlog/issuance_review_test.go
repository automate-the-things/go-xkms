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
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sync"
	"testing"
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

// TestIssuanceLog_ConcurrentFirstUseCreatesOnce: issuances racing on the
// log's first use create it once and every entry is appended.
func TestIssuanceLog_ConcurrentFirstUseCreatesOnce(t *testing.T) {
	f := newIssuanceVlog()
	l, err := NewIssuanceLog(f, tenantCtx)
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- l.AppendIssued(context.Background(), issuedEntry(fmt.Sprintf("tenant-%d", i)))
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("AppendIssued: %v", err)
		}
	}
	if f.creates != 1 {
		t.Fatalf("log created %d times, want 1", f.creates)
	}
	if got := len(f.entries()); got != n {
		t.Fatalf("log holds %d entries, want %d", got, n)
	}
}
