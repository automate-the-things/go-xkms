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

package transport

import (
	"math"
	"testing"
)

// A uint64 ID above 2^53 has no exact float64; the query must carry the
// ID's own digits.
func TestEncodeQuery_FullWidthIDs(t *testing.T) {
	type req struct {
		AccountID uint64 `json:"account_id,omitempty"`
	}
	params := []QueryParam{{Field: "account_id", Key: "account_id"}}
	for _, tt := range []struct {
		id   uint64
		want string
	}{
		{9007199254740993, "?account_id=9007199254740993"},
		{math.MaxUint64, "?account_id=18446744073709551615"},
	} {
		got, err := EncodeQuery(req{AccountID: tt.id}, params)
		if err != nil {
			t.Fatalf("EncodeQuery(%d): %v", tt.id, err)
		}
		if got != tt.want {
			t.Errorf("EncodeQuery(%d) = %q, want %q", tt.id, got, tt.want)
		}
	}
}
