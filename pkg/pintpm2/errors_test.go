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

package pintpm2

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A PIN change that committed before a later step failed must stay
// distinguishable from a rejected change through any wrapping, and must keep
// the cause reachable for errors.Is.
func TestPINChangeCommittedError_MarksTheChangeAndKeepsTheCause(t *testing.T) {
	cause := fmt.Errorf("cache: %w", ErrFIDO2HashCacheFailed)
	err := fmt.Errorf("change user PIN: %w", &PINChangeCommittedError{Err: cause})

	var committed interface{ PINChangeCommitted() bool }
	if !errors.As(err, &committed) || !committed.PINChangeCommitted() {
		t.Fatalf("errors.As(%v) found no committed PIN change", err)
	}
	if !errors.Is(err, ErrFIDO2HashCacheFailed) {
		t.Fatalf("errors.Is(%v, ErrFIDO2HashCacheFailed) = false, want the cause reachable", err)
	}
	var typed *PINChangeCommittedError
	if !errors.As(err, &typed) || !errors.Is(typed.Unwrap(), cause) {
		t.Fatalf("Unwrap() did not return the cause %v", cause)
	}
	msg := err.Error()
	if !strings.Contains(msg, "PIN changed, then: ") || !strings.Contains(msg, cause.Error()) {
		t.Fatalf("Error() = %q, want it to say the PIN changed and name the cause", msg)
	}

	if errors.As(cause, &committed) {
		t.Fatal("a bare cache failure must not read as a committed PIN change")
	}
}
