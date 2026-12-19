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
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// appraisalCalls returns one call per attestation appraisal method, keyed by
// the MCP tool it must reach.
func appraisalCalls(ctx context.Context, svc transport.AttestationAppraisalService) map[string]func() error {
	return map[string]func() error{
		"attestation.endorsement.put": func() error {
			_, err := svc.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{Name: "root"})
			return err
		},
		"attestation.endorsement.list": func() error {
			_, err := svc.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{})
			return err
		},
		"attestation.endorsement.delete": func() error {
			return svc.DeleteAttestationEndorsement(ctx, &transport.DeleteAttestationEndorsementRequest{Name: "root"})
		},
		"attestation.reference_values.put": func() error {
			_, err := svc.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{Name: "golden"})
			return err
		},
		"attestation.reference_values.get": func() error {
			_, err := svc.GetAttestationReferenceValues(ctx, &transport.GetAttestationReferenceValuesRequest{Name: "golden"})
			return err
		},
		"attestation.reference_values.list": func() error {
			_, err := svc.ListAttestationReferenceValues(ctx)
			return err
		},
		"attestation.reference_values.delete": func() error {
			return svc.DeleteAttestationReferenceValues(ctx, &transport.DeleteAttestationReferenceValuesRequest{Name: "golden"})
		},
		"attestation.appraise": func() error {
			_, err := svc.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden"})
			return err
		},
	}
}

// TestAttestationAppraisal_CallsTheTool proves every appraisal method reaches
// its attestation.* tool.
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

// TestAttestationAppraisal_IMALogIgnoredByAnOlderServer refuses a verified
// result from a server that dropped the request's IMA list: it carries no
// ima-log check (#3376). A result that carries one is returned.
func TestAttestationAppraisal_IMALogIgnoredByAnOlderServer(t *testing.T) {
	var answer atomic.Value
	answer.Store(`{"verified":true}`)
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: []byte(`{"status":"ok"}`)}
		}
		return jsonrpcResponse{Result: []byte(answer.Load().(string))}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	req := &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden", IMALog: []byte{1}}
	res, err := tr.AppraiseAttestationQuote(context.Background(), req)
	assert.ErrorIs(t, err, appraisal.ErrIMALogIgnored)
	assert.Nil(t, res, "a verdict that never read the list is not returned")

	// A verified verdict whose ima-log check is absent affirms a list the
	// server could not judge (#3395).
	answer.Store(`{"verified":true,"checks":[{"name":"ima-log","outcome":"absent"}]}`)
	res, err = tr.AppraiseAttestationQuote(context.Background(), req)
	assert.ErrorIs(t, err, appraisal.ErrIMALogVerdictContradicted)
	assert.Nil(t, res)

	answer.Store(`{"verified":false,"checks":[{"name":"ima-log","outcome":"absent"}]}`)
	res, err = tr.AppraiseAttestationQuote(context.Background(), req)
	assert.NoError(t, err)
	if assert.NotNil(t, res) {
		assert.False(t, res.Verified)
	}

	answer.Store(`{"verified":true,"checks":[{"name":"ima-log","outcome":"pass"}]}`)
	res, err = tr.AppraiseAttestationQuote(context.Background(), req)
	assert.NoError(t, err)
	if assert.NotNil(t, res) {
		assert.True(t, res.Verified)
	}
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
