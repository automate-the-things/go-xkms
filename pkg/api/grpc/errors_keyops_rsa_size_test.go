// Copyright (c) 2026 Jeremy Hahn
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

package grpc

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMapKeyOpError_RSAWrappingKeySizeIsInvalidArgument pins that a wrapping
// key whose modulus is outside the RSA size range reports InvalidArgument,
// matching the 400 REST reports, rather than Internal.
func TestMapKeyOpError_RSAWrappingKeySizeIsInvalidArgument(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"bare", &types.RSAKeySizeError{Requested: 1024}},
		{"via WrapKey", &xkms.ErrOperationWrap{Sentinel: xkms.ErrOperationFailed, Err: &types.RSAKeySizeError{Requested: 1024}}},
		{"via a detail wrapper", &xkms.ErrOperationWrap{Sentinel: xkms.ErrOperationFailed, Err: &errs.Detail{
			Err: &types.RSAKeySizeError{Requested: 8192}, Detail: "wrapping key",
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mapped := mapKeyOpError(context.Background(), nil, tt.err)
			if got := status.Code(mapped); got != codes.InvalidArgument {
				t.Errorf("code = %v, want %v", got, codes.InvalidArgument)
			}
			// The refusal keeps its type across the wire, so a client (the
			// PKCS#11 module) reports it as a size refusal.
			st, _ := status.FromError(mapped)
			var sizeErr *types.RSAKeySizeError
			if !errors.As(pbconv.RSAKeySizeFromStatus(status.ErrorProto(st.Proto())), &sizeErr) {
				t.Errorf("status %v does not carry the RSA key size refusal", mapped)
			}
		})
	}
}
