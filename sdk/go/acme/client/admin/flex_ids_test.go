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

package admin

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestIDs_DecodeFromProtoJSONStrings decodes the uint64 IDs of an order and an
// EAB key as the gRPC transport receives them: protojson writes a uint64 as a
// quoted string. Both a string and a number must decode, at full width.
func TestIDs_DecodeFromProtoJSONStrings(t *testing.T) {
	for _, raw := range []string{
		`{"id":"9007199254740993","account_id":"18446744073709551615"}`,
		`{"id":9007199254740993,"account_id":18446744073709551615}`,
	} {
		var o OrderInfo
		require.NoError(t, json.Unmarshal([]byte(raw), &o), raw)
		require.Equal(t, uint64(9007199254740993), uint64(o.ID), raw)
		require.Equal(t, uint64(18446744073709551615), uint64(o.AccountID), raw)
	}

	for _, raw := range []string{`{"account_id":"42"}`, `{"account_id":42}`} {
		var e EABInfo
		require.NoError(t, json.Unmarshal([]byte(raw), &e), raw)
		require.Equal(t, uint64(42), uint64(e.AccountID), raw)
	}
}

// TestIDs_NullKeepsTheDecodedValue pins that a JSON null leaves an ID as it
// was, as a plain uint64 field does: a partial document with
// "account_id": null must not erase an order's or an EAB's account ID.
func TestIDs_NullKeepsTheDecodedValue(t *testing.T) {
	o := OrderInfo{ID: 7, AccountID: 9}
	require.NoError(t, json.Unmarshal([]byte(`{"id":null,"account_id":null}`), &o))
	require.Equal(t, uint64(7), o.ID)
	require.Equal(t, uint64(9), o.AccountID)

	e := EABInfo{AccountID: 42}
	require.NoError(t, json.Unmarshal([]byte(`{"account_id":null}`), &e))
	require.Equal(t, uint64(42), e.AccountID)

	f := FlexUint64(5)
	require.NoError(t, json.Unmarshal([]byte(`null`), &f))
	require.Equal(t, FlexUint64(5), f)
}
