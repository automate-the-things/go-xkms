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

package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestErrPKCS11NotCompiledIn_DeclaredInEveryBuild proves the refusal sentinel
// is declared with and without -tags pkcs11, so a caller's errors.Is check
// compiles against both profiles. This file carries no build tag.
func TestErrPKCS11NotCompiledIn_DeclaredInEveryBuild(t *testing.T) {
	wrapped := fmt.Errorf("server: %w", ErrPKCS11NotCompiledIn)
	if !errors.Is(wrapped, ErrPKCS11NotCompiledIn) {
		t.Fatalf("errors.Is(%v, ErrPKCS11NotCompiledIn) = false", wrapped)
	}
	if !strings.Contains(ErrPKCS11NotCompiledIn.Error(), "-tags pkcs11") {
		t.Fatalf("ErrPKCS11NotCompiledIn = %q, want it to name -tags pkcs11", ErrPKCS11NotCompiledIn)
	}
}
