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

package dispersal_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/dispersal"
)

// TestCustodyClaimsCannotBeFilledIn: a caller outside the package can neither
// set a field of the custody claims nor decode one from data, so it cannot
// call a key measured that no verification measured.
func TestCustodyClaimsCannotBeFilledIn(t *testing.T) {
	typ := reflect.TypeFor[dispersal.CustodyClaims]()
	for i := range typ.NumField() {
		require.False(t, typ.Field(i).IsExported(), "a caller can set CustodyClaims.%s", typ.Field(i).Name)
	}

	var decoded map[string]dispersal.CustodyClaims
	require.NoError(t, json.Unmarshal([]byte(`{"key": {
		"StorageClass": "local-hardware", "StorageClassClass": "measured",
		"Exportability": "non-exportable", "ExportabilityClass": "measured"
	}}`), &decoded))
	require.Contains(t, decoded, "key")
	require.Equal(t, dispersal.CustodyClaims{}, decoded["key"], "decoding fills in no claim")
}
