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

package embedded

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
)

// newTransparencyLogTransport connects a transport to the shared fixture.
func newTransparencyLogTransport(t *testing.T, actions ...string) *Transport {
	t.Helper()
	svc, _ := tlogtest.NewService(t, actions...)
	tr, err := New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	tlogtest.RoundTrip(ctx, t, newTransparencyLogTransport(t, auth.ActionGet, auth.ActionAppendExternal))
}

// TestTransparencyLog_Refusals proves the embedded path applies the
// permissions and the tenant binding the network transports apply, and that
// a closed transport or a service without the verbs says so.
func TestTransparencyLog_Refusals(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	tr := newTransparencyLogTransport(t, auth.ActionGet, auth.ActionAppendExternal)
	for name, call := range tlogtest.Calls(ctx, tr, tlogtest.ForeignTenant) {
		assert.ErrorContains(t, call(), "tenant: not found", name)
	}
	for name, call := range tlogtest.Calls(ctx, newTransparencyLogTransport(t), "") {
		var denied *qrdbsdk.PermissionDeniedError
		assert.ErrorAs(t, call(), &denied, name)
	}
	for name, call := range tlogtest.Calls(ctx, &Transport{}, "") {
		assert.ErrorIs(t, call(), ErrNotConnected, name)
	}
	for name, call := range tlogtest.Calls(ctx, &Transport{connected: true}, "") {
		assert.ErrorIs(t, call(), ErrTransparencyLogUnsupported, name)
	}
}
