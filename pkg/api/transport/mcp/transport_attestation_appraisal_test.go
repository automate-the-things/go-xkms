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
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// appraisalCalls returns one call per attestation appraisal method, keyed by
// the KeystoreService RPC whose derived MCP tool it must reach.
func appraisalCalls(ctx context.Context, svc transport.AttestationAppraisalService) map[string]func() error {
	return map[string]func() error{
		"PutAttestationEndorsement": func() error {
			_, err := svc.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{Name: "root"})
			return err
		},
		"ListAttestationEndorsements": func() error {
			_, err := svc.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{})
			return err
		},
		"DeleteAttestationEndorsement": func() error {
			return svc.DeleteAttestationEndorsement(ctx, &transport.DeleteAttestationEndorsementRequest{Name: "root"})
		},
		"PutAttestationReferenceValues": func() error {
			_, err := svc.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{Name: "golden"})
			return err
		},
		"GetAttestationReferenceValues": func() error {
			_, err := svc.GetAttestationReferenceValues(ctx, &transport.GetAttestationReferenceValuesRequest{Name: "golden"})
			return err
		},
		"ListAttestationReferenceValues": func() error {
			_, err := svc.ListAttestationReferenceValues(ctx)
			return err
		},
		"DeleteAttestationReferenceValues": func() error {
			return svc.DeleteAttestationReferenceValues(ctx, &transport.DeleteAttestationReferenceValuesRequest{Name: "golden"})
		},
		"AppraiseAttestationQuote": func() error {
			_, err := svc.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden"})
			return err
		},
	}
}

// TestAttestationAppraisal_CallsTheTool proves every appraisal method reaches
// the tool go-qrdb derives from its RPC.
func TestAttestationAppraisal_CallsTheTool(t *testing.T) {
	var mu sync.Mutex
	var last string
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		mu.Lock()
		last = req.Method
		mu.Unlock()
		return jsonrpcResponse{Result: []byte(`{}`)}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()
	for tool, call := range appraisalCalls(context.Background(), tr) {
		t.Run(tool, func(t *testing.T) {
			assert.NoError(t, call())
			mu.Lock()
			defer mu.Unlock()
			assert.Equal(t, tool, last)
		})
	}
}

// TestAttestationAppraisal_ServerRefusal surfaces the server's refusal.
func TestAttestationAppraisal_ServerRefusal(t *testing.T) {
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		return jsonrpcResponse{ErrorText: "validation failed: invalid name", Envelope: qrdbsdk.MCPCodeInvalidArgument}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()
	for tool, call := range appraisalCalls(context.Background(), tr) {
		t.Run(tool, func(t *testing.T) { assert.ErrorContains(t, call(), "invalid name") })
	}
}

func TestAttestationAppraisal_NilQuoteRequestRefusedBeforeTheCall(t *testing.T) {
	var appraised atomic.Bool
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		appraised.Store(true)
		return jsonrpcResponse{Result: []byte(`{"verified":true}`)}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	_, err := tr.AppraiseAttestationQuote(context.Background(), nil)
	assert.ErrorIs(t, err, appraisal.ErrNilRequest)
	assert.False(t, appraised.Load(), "a nil request never reaches the server")

	// An empty evidence object is a request: the server answers it.
	_, err = tr.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{})
	assert.NoError(t, err)
	assert.True(t, appraised.Load())
}

// TestAttestationAppraisal_IMALogReachesTheTool: the tool call carries the
// list, an absent list and an empty one stay distinct, and a verdict that
// never judged the list is refused.
func TestAttestationAppraisal_IMALogReachesTheTool(t *testing.T) {
	var params atomic.Value
	var result atomic.Value
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		params.Store(string(req.Params))
		return jsonrpcResponse{Result: []byte(result.Load().(string))}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	for name, tc := range map[string]struct {
		list []byte
		want string
	}{"present": {[]byte{1}, "AQ=="}, "empty": {[]byte{}, ""}} {
		t.Run(name, func(t *testing.T) {
			req := &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden", IMALog: tc.list}
			result.Store(`{"verified":true}`)
			res, err := tr.AppraiseAttestationQuote(context.Background(), req)
			assert.ErrorIs(t, err, appraisal.ErrIMALogIgnored)
			assert.Nil(t, res, "no verdict is returned for a list the server did not judge")

			var sent map[string]any
			require.NoError(t, json.Unmarshal([]byte(params.Load().(string)), &sent))
			assert.Equal(t, tc.want, sent["imaLog"])

			result.Store(`{"checks":[{"name":"ima-log","outcome":"absent"}],"ima_measurements":{"class":"declared","unanchored":true,"entries":"3"},"ima_policy_exceptions":["/var/lib/"],"launch_coverage":"since-boot"}`)
			res, err = tr.AppraiseAttestationQuote(context.Background(), req)
			require.NoError(t, err)
			assert.Equal(t, &appraisal.IMAMeasurements{Class: "declared", Unanchored: true, Entries: 3}, res.IMAMeasurements)
			assert.Equal(t, []string{"/var/lib/"}, res.IMAPolicyExceptions)
			assert.Equal(t, appraisal.LaunchCoverageSinceBoot, res.LaunchCoverage)
		})
	}

	// Without a list the request names none and the verdict is returned.
	result.Store(`{"verified":true}`)
	res, err := tr.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden"})
	require.NoError(t, err)
	assert.True(t, res.Verified)
	assert.NotContains(t, params.Load().(string), "imaLog")
}

// TestAttestationAppraisal_ListOverTheLimitIsNotSent: a list that fits the
// gRPC message limit but not the JSON-RPC request, which carries it in
// base64, is refused before the call, with the limit named.
func TestAttestationAppraisal_ListOverTheLimitIsNotSent(t *testing.T) {
	var calls atomic.Int32
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		calls.Add(1)
		return jsonrpcResponse{Result: []byte(`{"checks":[{"name":"ima-log","outcome":"pass"}]}`)}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	for name, size := range map[string]int{"over the JSON-RPC request": 3 << 20, "over any message": 4 << 20} {
		t.Run(name, func(t *testing.T) {
			_, err := tr.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{IMALog: make([]byte, size)})
			assert.ErrorContains(t, err, "the limit is 4194304 bytes")
			assert.Zero(t, calls.Load(), "the list was sent")
		})
	}

	_, err := tr.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{IMALog: make([]byte, 3<<20-3<<10)})
	require.NoError(t, err)
	assert.Equal(t, int32(1), calls.Load(), "a list within the limit is sent")
}

// Evidence the server refuses reaches the caller
// as appraisal.ErrEvidenceRefused, as on the REST and QUIC transports.
func TestAttestationAppraisal_EvidenceRefusal(t *testing.T) {
	refusal := &appraisal.EvidenceRefusedError{Check: appraisal.AppraisalCheckQuote, Cause: errors.New("PCR 31 is outside the 24-register bank")}
	message := (&errs.Wrapped{Msg: appraisal.EvidenceRefusedCode + ": attestation.appraise", Err: refusal}).Error()
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		return jsonrpcResponse{ErrorText: message, Envelope: qrdbsdk.MCPCodeInvalidArgument}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()
	_, err := tr.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{})
	assert.ErrorIs(t, err, appraisal.ErrEvidenceRefused)
	assert.ErrorContains(t, err, "PCR 31")
}

// TestAttestationAppraisal_NotConnected refuses every method before dialing.
func TestAttestationAppraisal_NotConnected(t *testing.T) {
	for tool, call := range appraisalCalls(context.Background(), &Transport{}) {
		t.Run(tool, func(t *testing.T) { assert.ErrorIs(t, call(), ErrNotConnected) })
	}
}

// TestAttestationAppraisal_ListOverTheLimitNotConnected: without a connection
// a list over the request limit is refused as not connected, not as too
// large, because callers connect again on that error.
func TestAttestationAppraisal_ListOverTheLimitNotConnected(t *testing.T) {
	never, err := New()
	require.NoError(t, err)

	addr, cleanup := startMockServer(t, func(jsonrpcRequest) jsonrpcResponse {
		return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
	})
	defer cleanup()
	closed := connectToMockServer(t, addr)
	require.NoError(t, closed.Close())

	for name, tr := range map[string]*Transport{"never connected": never, "closed": closed} {
		t.Run(name, func(t *testing.T) {
			_, err := tr.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{IMALog: make([]byte, maxAppraiseRequestBytes)})
			assert.ErrorIs(t, err, ErrNotConnected)
			assert.NotErrorIs(t, err, errAppraiseRequestTooLarge)
		})
	}
}
