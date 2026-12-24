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
	"time"

	"github.com/stretchr/testify/require"
)

// TestCAStatus_UnmarshalKeepsAbsentFields decodes into a CAStatus that already
// holds values. Like encoding/json for a plain struct, fields the document
// does not carry keep their values, and null changes nothing.
func TestCAStatus_UnmarshalKeepsAbsentFields(t *testing.T) {
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	base := CAStatus{Identity: "ca-1", Version: "v1", StartedAt: started, SignatureAlgo: "ES384"}

	got := base
	require.NoError(t, json.Unmarshal([]byte(`{"signature_algo":"ES256"}`), &got))
	want := base
	want.SignatureAlgo = "ES256"
	require.Equal(t, want, got, "a partial document keeps the fields it does not carry")

	got = base
	require.NoError(t, json.Unmarshal([]byte(`null`), &got))
	require.Equal(t, base, got, "null leaves the value as it was")

	got = base
	require.NoError(t, json.Unmarshal([]byte(`{"version":"v2"}`), &got))
	want = base
	want.Version = "v2"
	require.Equal(t, want, got, "a document without either algorithm name keeps the algorithm")

	got = CAStatus{}
	require.NoError(t, json.Unmarshal([]byte(`{"signature_algorithm":"EdDSA","signature_algo":"ES256"}`), &got))
	require.Equal(t, "EdDSA", got.SignatureAlgo, "the REST name wins when both are sent")
}
