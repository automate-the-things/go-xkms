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

package xkms_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// newTransparencyLogClient connects an embedded client to svc.
func newTransparencyLogClient(t *testing.T, svc *pkgxkms.XKMSService) transport.Client {
	t.Helper()
	tr, err := embedded.New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	svc, _ := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	tlogtest.RoundTrip(auth.WithIdentity(context.Background(), tlogtest.Caller()), t, newTransparencyLogClient(t, svc))
}

// refusedAs asserts err is a T under its SDK name.
func refusedAs[T error](t *testing.T, err error) {
	t.Helper()
	var want T
	assert.ErrorAs(t, err, &want)
}

// TestTransparencyLog_TypedRefusals proves an application tells the refusals
// apart by their SDK names.
func TestTransparencyLog_TypedRefusals(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	svc, _ := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal, auth.ActionRevokeManifestHead)
	c := newTransparencyLogClient(t, svc)

	_, err := c.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: xkms.TransparencyLogExternal})
	refusedAs[*xkms.TransparencyLogNotFoundError](t, err)

	doc := transport.TransparencyLogAppendRequest{
		Kind: xkms.TransparencyLogKindExternal, Event: "deploy", SHA256: tlogtest.SHA256,
	}
	appended, err := c.TransparencyLogAppend(ctx, &doc)
	require.NoError(t, err)
	assert.Equal(t, xkms.TransparencyLogExternal, appended.Log)

	refuse := func(edit func(*transport.TransparencyLogAppendRequest)) error {
		req := doc
		edit(&req)
		_, err := c.TransparencyLogAppend(ctx, &req)
		return err
	}
	refusedAs[*xkms.TransparencyLogReservedKindError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Kind = "cert-issued" }))
	refusedAs[*xkms.TransparencyLogUnknownKindError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Kind = "other" }))
	refusedAs[*xkms.TransparencyLogOfKindError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Log = xkms.TransparencyLogManifest }))
	refusedAs[*xkms.TransparencyLogTenantError](t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.TenantID = tlogtest.ForeignTenant }))

	err = refuse(func(r *transport.TransparencyLogAppendRequest) { r.SHA256 = "ab" })
	refusedAs[*xkms.TransparencyLogInvalidEntryError](t, err)
	assert.ErrorIs(t, err, xkms.ErrTransparencyLogDigest)
	assert.ErrorIs(t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Event = "" }), xkms.ErrTransparencyLogEvent)
	assert.ErrorIs(t, refuse(func(r *transport.TransparencyLogAppendRequest) { r.Reason = "x" }), xkms.ErrTransparencyLogField)
	assert.ErrorIs(t, refuse(func(r *transport.TransparencyLogAppendRequest) {
		r.Kind, r.Event = xkms.TransparencyLogKindManifestHeadRevoked, ""
	}), xkms.ErrTransparencyLogReason)

	_, err = c.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{Log: xkms.TransparencyLogExternal, Index: 1, Size: 1})
	refusedAs[*xkms.TransparencyLogIndexOutOfRangeError](t, err)
	_, err = c.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{Log: xkms.TransparencyLogExternal, Size1: 1, Size2: 9})
	refusedAs[*xkms.TransparencyLogSizeOutOfRangeError](t, err)

	for name, call := range tlogtest.Calls(context.Background(), c, "") {
		assert.ErrorIs(t, call(), xkms.ErrTransparencyLogUnauthenticated, name)
	}
	for name, call := range tlogtest.Calls(ctx, newTransparencyLogClient(t, &pkgxkms.XKMSService{}), "") {
		assert.ErrorIs(t, call(), xkms.ErrTransparencyLogNotConfigured, name)
	}
}
