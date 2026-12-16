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

package unix

import (
	"math"
	"testing"
)

// A uint64 ID above 2^53 has no exact float64; the path must carry the
// ID's own digits.
func TestSubstitutePathParams_FullWidthIDs(t *testing.T) {
	type orderReq struct {
		OrderID uint64 `json:"orderId"`
	}
	for _, tt := range []struct {
		id   uint64
		want string
	}{
		{9007199254740993, "http://localhost/admin/orders/9007199254740993"},
		{math.MaxUint64, "http://localhost/admin/orders/18446744073709551615"},
	} {
		if got := substitutePathParams("http://localhost/admin/orders/{orderId}", orderReq{OrderID: tt.id}); got != tt.want {
			t.Errorf("substitutePathParams(%d) = %q, want %q", tt.id, got, tt.want)
		}
	}
}
