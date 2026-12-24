// Copyright (c) 2026 Automate The Things, LLC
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

package pbconv

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// A version conflict keeps its sentinel and its status across the wire; any
// other refusal with the same code does not become one.
func TestVersionConflictStatus_RoundTrip(t *testing.T) {
	conflict := fmt.Errorf("the caller checked version 1: %w", keyversion.ErrVersionConflict)
	got := VersionConflictFromStatus(VersionConflictStatus(codes.FailedPrecondition, conflict))
	if !errors.Is(got, keyversion.ErrVersionConflict) {
		t.Fatalf("errors.Is(%v, ErrVersionConflict) = false", got)
	}
	if code := status.Code(got); code != codes.FailedPrecondition {
		t.Fatalf("code %v, want FailedPrecondition", code)
	}
	if st, _ := status.FromError(got); st.Message() != conflict.Error() {
		t.Fatalf("message %q, want %q", st.Message(), conflict.Error())
	}

	other := VersionConflictFromStatus(VersionConflictStatus(codes.FailedPrecondition, errors.New("key disabled")))
	if errors.Is(other, keyversion.ErrVersionConflict) {
		t.Fatal("a refusal without the conflict reason reads as a version conflict")
	}
	plain := errors.New("not a status")
	if VersionConflictFromStatus(plain) != plain {
		t.Fatal("a non-status error is not returned as is")
	}
}
