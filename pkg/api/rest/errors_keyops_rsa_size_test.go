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

package rest

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMapKeyOpError_RSAWrappingKeySizeIsBadRequest pins that a wrapping key
// whose modulus is outside the RSA size range is a request the caller can
// correct: the WrapKey and ExportKey paths carry the size refusal behind
// ErrOperationFailed or a detail wrapper, and it must render as 400 rather
// than the 500 a server fault gets.
func TestMapKeyOpError_RSAWrappingKeySizeIsBadRequest(t *testing.T) {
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
			w := httptest.NewRecorder()
			mapKeyOpError(w, tt.err)
			if w.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
			}
		})
	}
}
