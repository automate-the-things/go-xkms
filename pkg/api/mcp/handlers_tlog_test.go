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
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// tlogTools calls the transparency.log.* tools through InvokeMethod.
type tlogTools struct{ s *Server }

func invokeTlog[R any](ctx context.Context, s *Server, method string, req any) (*R, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	result, err := s.InvokeMethod(ctx, method, raw)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	resp := new(R)
	return resp, json.Unmarshal(encoded, resp)
}

func (c tlogTools) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	return invokeTlog[transport.TransparencyLogAppendResponse](ctx, c.s, "transparency.log.append", req)
}

func (c tlogTools) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	return invokeTlog[transport.TransparencyLogHeadResponse](ctx, c.s, "transparency.log.head", req)
}

func (c tlogTools) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	return invokeTlog[transport.TransparencyLogInclusionProofResponse](ctx, c.s, "transparency.log.inclusion_proof", req)
}

func (c tlogTools) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	return invokeTlog[transport.TransparencyLogConsistencyProofResponse](ctx, c.s, "transparency.log.consistency_proof", req)
}

// newTlogTools returns the tools over the shared fixture with RBAC on,
// granting exactly the named transparency_log actions.
func newTlogTools(t *testing.T, actions ...string) tlogTools {
	t.Helper()
	svc, authorizer := tlogtest.NewService(t, actions...)
	// NewServer asks for a default backend, which the fixture's service has
	// not.
	host := setupTestXKMS(t)
	t.Cleanup(cleanupXKMS)
	s, err := NewServer(&Config{
		XKMSService: host, Authenticator: auth.NewNoOpAuthenticator(), Authorizer: authorizer, EnableRBAC: true,
	})
	require.NoError(t, err)
	s.xkmsService = svc
	return tlogTools{s}
}

func assertTlogCode(t *testing.T, want int, err error, msg string) {
	t.Helper()
	var opErr *KeyOpError
	if assert.ErrorAs(t, err, &opErr, msg) {
		assert.Equal(t, want, opErr.Code, "%s: %v", msg, err)
	}
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	tlogtest.RoundTrip(ctx, t, newTlogTools(t, auth.ActionGet, auth.ActionAppendExternal))
}

// TestTransparencyLog_Refusals proves each refusal reaches the client under
// its own code, without the authorizer's text.
func TestTransparencyLog_Refusals(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), tlogtest.Caller())
	tools := newTlogTools(t, auth.ActionGet, auth.ActionAppendExternal)

	for name, call := range tlogtest.Calls(ctx, tools, tlogtest.ForeignTenant) {
		assertTlogCode(t, sdkssh.JSONRPCCodeNotFound, call(), "another tenant's "+name)
	}
	for name, call := range tlogtest.Calls(ctx, newTlogTools(t), "") {
		assertTlogCode(t, ErrCodeForbidden, call(), name+" without a grant")
	}

	_, err := newTlogTools(t, auth.ActionGet).TransparencyLogAppend(ctx, tlogtest.Append())
	assertTlogCode(t, ErrCodeForbidden, err, "append without the kind's permission")
	assert.NotContains(t, err.Error(), tlogtest.DenialReason)

	reserved := tlogtest.Append()
	reserved.Kind, reserved.Event = tlog.KindCertIssued, ""
	_, err = tools.TransparencyLogAppend(ctx, reserved)
	assertTlogCode(t, ErrCodeInvalidParams, err, "reserved kind")

	_, err = tools.s.InvokeMethod(ctx, "transparency.log.head", json.RawMessage(`{"log":7}`))
	assertTlogCode(t, ErrCodeInvalidParams, err, "malformed parameters")

	unconfigured := tlogTools{createTestServer(t)}
	for name, call := range tlogtest.Calls(ctx, unconfigured, "") {
		assertTlogCode(t, ErrCodeServiceUnavailable, call(), name+" without a log")
	}
}

// TestTransparencyLog_InternalErrorWithheld proves an unclassified fault
// keeps its detail for the server's log and shows the client none of it.
func TestTransparencyLog_InternalErrorWithheld(t *testing.T) {
	err := mapTransparencyLogError(assert.AnError, "transparency log head")
	assertTlogCode(t, ErrCodeInternalError, err, "unclassified")
	assert.ErrorIs(t, err, assert.AnError)
	code, message := ClientError(err)
	assert.Equal(t, ErrCodeInternalError, code)
	assert.Equal(t, ErrInternal.Error(), message)
}
