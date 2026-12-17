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

package mcp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMapKeyOpError_RSAWrappingKeySizeIsInvalidParams pins that a wrapping
// key whose modulus is outside the RSA size range reports Invalid params
// with its text kept, matching REST's 400 and gRPC's InvalidArgument.
func TestMapKeyOpError_RSAWrappingKeySizeIsInvalidParams(t *testing.T) {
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
			var keyErr *KeyOpError
			require.ErrorAs(t, mapKeyOpError(tt.err), &keyErr)
			assert.Equal(t, ErrCodeInvalidParams, keyErr.Code)
			assert.False(t, keyErr.Internal())
		})
	}
}
