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

package wire_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
)

// TestTransparencyLogClient_Requests pins the route of every verb, and that a
// request's failure and a nil request are errors.
func TestTransparencyLogClient_Requests(t *testing.T) {
	const parent = "/api/v1/transparency-log/"
	want := map[string]string{
		"append":            "POST " + parent + "-/entries",
		"head":              "GET " + parent + "external/head?tenant_id=tenant-a",
		"inclusion proof":   "GET " + parent + "external/inclusion-proof?index=0&size=1&tenant_id=tenant-a",
		"consistency proof": "GET " + parent + "external/consistency-proof?size1=1&size2=1&tenant_id=tenant-a",
	}
	failure := errors.New("refused")
	var got string
	var fail error
	c := wire.TransparencyLogClient{Do: func(_ context.Context, method, path string, _ any) ([]byte, error) {
		got = method + " " + path
		return []byte(`{}`), fail
	}}
	calls := tlogtest.Calls(context.Background(), c, tlogtest.Tenant)
	require.Len(t, calls, len(want))
	for name, call := range calls {
		fail = nil
		require.NoError(t, call(), name)
		assert.Equal(t, want[name], got, name)
		fail = failure
		assert.ErrorIs(t, call(), failure, name)
	}
	for name, call := range tlogtest.NilCalls(context.Background(), c) {
		assert.ErrorIs(t, call(), wire.ErrNilRequest, name)
	}
}
