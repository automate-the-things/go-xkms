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

package backend

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestErrors_NoKeyDestroyedSentinel keeps the destroyed-key classification
// internal: the backend package's public error set does not carry it.
func TestErrors_NoKeyDestroyedSentinel(t *testing.T) {
	const name = "errors.go"
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if s, ok := n.(*ast.ValueSpec); ok {
			for _, id := range s.Names {
				if id.Name == "ErrKeyDestroyed" {
					t.Errorf("%s exports %s", name, id.Name)
				}
			}
		}
		return true
	})
}
