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

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestRSAKeySizeRoundTrip pins that an RSA key size refusal survives the
// wire: the status a server builds restores the typed error on the client,
// with its code and requested size intact.
func TestRSAKeySizeRoundTrip(t *testing.T) {
	cause := fmt.Errorf("wrap: %w", &types.RSAKeySizeError{Requested: 1024})
	wire := WithRSAKeySize(status.Error(codes.InvalidArgument, cause.Error()), cause)

	// Only the proto survives a real hop: rebuild the status from it.
	st, _ := status.FromError(wire)
	got := RSAKeySizeFromStatus(status.ErrorProto(st.Proto()))

	var sizeErr *types.RSAKeySizeError
	if !errors.As(got, &sizeErr) {
		t.Fatalf("restored error %v does not carry *types.RSAKeySizeError", got)
	}
	if sizeErr.Requested != 1024 {
		t.Fatalf("Requested = %d, want 1024", sizeErr.Requested)
	}
	if code := status.Code(got); code != codes.InvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument", code)
	}
}

// TestRSAKeySizeLeavesOtherErrors pins that neither half touches an error
// that is not an RSA key size refusal.
func TestRSAKeySizeLeavesOtherErrors(t *testing.T) {
	plain := status.Error(codes.InvalidArgument, "bad")
	if got := WithRSAKeySize(plain, errors.New("bad")); got != plain {
		t.Fatalf("WithRSAKeySize changed an unrelated error: %v", got)
	}
	got := RSAKeySizeFromStatus(plain)
	var sizeErr *types.RSAKeySizeError
	if errors.As(got, &sizeErr) {
		t.Fatalf("RSAKeySizeFromStatus restored a size error from %v", plain)
	}
}
