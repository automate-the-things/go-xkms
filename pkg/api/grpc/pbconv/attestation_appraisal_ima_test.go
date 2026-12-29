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

package pbconv

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// overWire marshals m and reads it back into out, as a transport does.
func overWire(t *testing.T, m, out proto.Message) {
	t.Helper()
	wire, err := proto.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, proto.Unmarshal(wire, out))
}

// TestAppraiseAttestationQuoteRequest_IMALogRoundTrip: the list crosses the
// wire unchanged, and an absent list and an empty one stay distinct.
func TestAppraiseAttestationQuoteRequest_IMALogRoundTrip(t *testing.T) {
	for name, list := range map[string][]byte{"absent": nil, "empty": {}, "list": {0x0a, 0, 0, 0, 0xff}} {
		t.Run(name, func(t *testing.T) {
			sent := &transport.AppraiseAttestationQuoteRequest{Quote: []byte("q"), IMALog: list}
			received := &pb.AppraiseAttestationQuoteRequest{}
			overWire(t, AppraiseAttestationQuoteRequestToProto(sent), received)
			got := AppraiseAttestationQuoteRequestFromProto(received)
			assert.Equal(t, list == nil, got.IMALog == nil, "absent and empty lists must stay distinct")
			assert.Equal(t, list, got.IMALog)
		})
	}
}

// filledIMAMeasurements sets every field of the claim to a value of its
// own, found by reflection, so a field added later is covered too.
func filledIMAMeasurements(t *testing.T) *appraisal.IMAMeasurements {
	t.Helper()
	m := &appraisal.IMAMeasurements{}
	v := reflect.ValueOf(m).Elem()
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		switch f := v.Field(i); f.Interface().(type) {
		case string:
			f.SetString("value of " + name)
		case bool:
			f.SetBool(true)
		case int:
			f.SetInt(int64(i) + 1)
		case []string:
			f.Set(reflect.ValueOf([]string{"/usr/bin/" + name, "/opt/%FF " + name}))
		default:
			t.Fatalf("field %s has type %s: extend this test and the conversion", name, f.Type())
		}
	}
	return m
}

// TestAttestationResult_IMAClaimsRoundTrip: both os claims cross the wire
// with every field, a nil claim stays apart from one that found nothing,
// and an empty exception list reads as none, as in the result's JSON form.
// The launch coverage next to them crosses unchanged in each case.
func TestAttestationResult_IMAClaimsRoundTrip(t *testing.T) {
	for name, tc := range map[string]struct {
		measurements               *appraisal.IMAMeasurements
		exceptions, wantExceptions []string
	}{
		"nil":    {},
		"empty":  {measurements: &appraisal.IMAMeasurements{}, exceptions: []string{}},
		"filled": {measurements: filledIMAMeasurements(t), exceptions: []string{"/var/lib/", "/data/"}, wantExceptions: []string{"/var/lib/", "/data/"}},
	} {
		t.Run(name, func(t *testing.T) {
			received := &pb.AttestationResult{}
			overWire(t, AttestationResultToProto(&transport.AttestationResult{
				LaunchCoverage:  appraisal.LaunchCoverageSinceBoot,
				IMAMeasurements: tc.measurements, IMAPolicyExceptions: tc.exceptions,
			}), received)
			got := AttestationResultFromProto(received)
			assert.Equal(t, appraisal.LaunchCoverageSinceBoot, got.LaunchCoverage)
			assert.Equal(t, tc.measurements, got.IMAMeasurements)
			assert.Equal(t, tc.wantExceptions, got.IMAPolicyExceptions)
		})
	}

	// The message has exactly the claim's fields, each set by the conversion.
	message := imaMeasurementsToProto(filledIMAMeasurements(t)).ProtoReflect()
	fields := message.Descriptor().Fields()
	assert.Equal(t, reflect.TypeFor[appraisal.IMAMeasurements]().NumField(), fields.Len())
	for i := range fields.Len() {
		assert.True(t, message.Has(fields.Get(i)), "field %s is not converted", fields.Get(i).Name())
	}
}

// TestAttestationResult_IMATemplateNameOutsideUTF8: the list supplies the
// template name, so bytes a protobuf string refuses must not cost the caller
// the result. They read as they do in the result's JSON form.
func TestAttestationResult_IMATemplateNameOutsideUTF8(t *testing.T) {
	m := &appraisal.IMAMeasurements{Class: "declared", UnsupportedTemplate: "ima-\xff\xfe"}
	received := &pb.AttestationResult{}
	overWire(t, AttestationResultToProto(&transport.AttestationResult{IMAMeasurements: m}), received)

	encoded, err := json.Marshal(m)
	require.NoError(t, err)
	var want appraisal.IMAMeasurements
	require.NoError(t, json.Unmarshal(encoded, &want))
	assert.Equal(t, &want, AttestationResultFromProto(received).IMAMeasurements)
}

// imaServer answers every appraisal with a fixed result and keeps the list
// it received.
type imaServer struct {
	pb.UnimplementedKeystoreServiceServer
	result   *transport.AttestationResult
	received []byte
}

func (s *imaServer) AppraiseAttestationQuote(_ context.Context, r *pb.AppraiseAttestationQuoteRequest) (*pb.AttestationResult, error) {
	s.received = AppraiseAttestationQuoteRequestFromProto(r).IMALog
	return AttestationResultToProto(s.result), nil
}

// TestAttestationAppraisalClient_RequiresIMALogAcknowledged: a client that
// sent a list, empty or not, refuses a result that never judged it and a
// verified one whose ima-log check did not pass; without a list the same
// results are returned.
func TestAttestationAppraisalClient_RequiresIMALogAcknowledged(t *testing.T) {
	check := func(name string, outcome appraisal.AppraisalOutcome) []appraisal.AppraisalCheck {
		return []appraisal.AppraisalCheck{{Name: name, Outcome: outcome}}
	}
	for name, tc := range map[string]struct {
		checks  []appraisal.AppraisalCheck
		wantErr error
	}{
		"no ima-log check": {check(appraisal.AppraisalCheckQuote, appraisal.AppraisalPass), appraisal.ErrIMALogIgnored},
		"skipped":          {check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalSkipped), appraisal.ErrIMALogIgnored},
		"contradicted":     {check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalAbsent), appraisal.ErrIMALogVerdictContradicted},
		"judged":           {check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalPass), nil},
	} {
		t.Run(name, func(t *testing.T) {
			server := &imaServer{result: &transport.AttestationResult{Verified: true, Checks: tc.checks}}
			client := AttestationAppraisalClient{Client: serveOIDC(t, server).Client}
			for _, list := range [][]byte{{}, {0x0a, 0, 0, 0}} {
				result, err := client.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{IMALog: list})
				assert.Equal(t, list, server.received, "the server reads the list the caller sent")
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
					assert.Nil(t, result)
					continue
				}
				require.NoError(t, err)
				assert.True(t, result.Verified)
			}
			result, err := client.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{})
			require.NoError(t, err)
			assert.True(t, result.Verified)
			assert.Nil(t, server.received)
		})
	}
}

// TestAttestationAppraisalClient_RefusesEvidenceOverTheMessageLimit: a
// message that fills the default limit arrives; one byte more is refused by a
// server with that limit, and the error keeps the server's code and text and
// adds both sizes; a server with a larger limit answers the same request.
func TestAttestationAppraisalClient_RefusesEvidenceOverTheMessageLimit(t *testing.T) {
	result := &transport.AttestationResult{
		Checks: []appraisal.AppraisalCheck{{Name: appraisal.AppraisalCheckIMALog, Outcome: appraisal.AppraisalPass}},
	}
	server := &imaServer{result: result}
	raw := serveOIDC(t, server).Client
	client := AttestationAppraisalClient{Client: raw}

	req := &transport.AppraiseAttestationQuoteRequest{IMALog: make([]byte, defaultMessageLimitBytes-1<<10)}
	overhead := proto.Size(AppraiseAttestationQuoteRequestToProto(req)) - len(req.IMALog)
	req.IMALog = make([]byte, defaultMessageLimitBytes-overhead)
	_, err := client.AppraiseAttestationQuote(t.Context(), req)
	require.NoError(t, err, "a message of exactly the limit is accepted")
	require.Len(t, server.received, len(req.IMALog))

	server.received = nil
	req.IMALog = append(req.IMALog, 0)
	_, refusal := raw.AppraiseAttestationQuote(t.Context(), AppraiseAttestationQuoteRequestToProto(req))
	require.Error(t, refusal)
	assert.Equal(t, codes.ResourceExhausted, status.Code(refusal))
	assert.ErrorContains(t, refusal, "4194304")

	_, err = client.AppraiseAttestationQuote(t.Context(), req)
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.ErrorContains(t, err, status.Convert(refusal).Message(), "the server's text, with its limit, is kept")
	assert.ErrorContains(t, err, fmt.Sprintf("the attestation request is %d bytes (IMA list %d bytes)", defaultMessageLimitBytes+1, len(req.IMALog)))
	assert.Nil(t, server.received, "no message over the limit reaches the service")

	larger := &imaServer{result: result}
	client = AttestationAppraisalClient{Client: serveOIDC(t, larger, grpc.MaxRecvMsgSize(2*defaultMessageLimitBytes)).Client}
	_, err = client.AppraiseAttestationQuote(t.Context(), req)
	require.NoError(t, err, "a server with a larger limit accepts the request")
	assert.Len(t, larger.received, len(req.IMALog))
}

// refusingServer refuses every appraisal with a fixed error.
type refusingServer struct {
	pb.UnimplementedKeystoreServiceServer
	err error
}

func (s *refusingServer) AppraiseAttestationQuote(context.Context, *pb.AppraiseAttestationQuoteRequest) (*pb.AttestationResult, error) {
	return nil, s.err
}

// TestAttestationAppraisalClient_AddsSizesOnlyToALargeExhaustedRequest: a
// rate limit answers with the code of the message limit, so a request within
// the default limit gets the server's error as it is; a larger one keeps the
// status details, and an error with another code is never changed.
func TestAttestationAppraisalClient_AddsSizesOnlyToALargeExhaustedRequest(t *testing.T) {
	limited, err := status.New(codes.ResourceExhausted, "rate limit exceeded").WithDetails(&errdetails.ErrorInfo{Reason: "RATE_LIMITED"})
	require.NoError(t, err)
	small, large := []byte{0x0a}, make([]byte, defaultMessageLimitBytes)
	for name, tc := range map[string]struct {
		answer    error
		list      []byte
		wantSizes bool
	}{
		"rate limit, small request": {limited.Err(), small, false},
		"rate limit, large request": {limited.Err(), large, true},
		"other code, large request": {status.Error(codes.PermissionDenied, "denied"), large, false},
	} {
		t.Run(name, func(t *testing.T) {
			client := AttestationAppraisalClient{Client: serveOIDC(t, &refusingServer{err: tc.answer}, grpc.MaxRecvMsgSize(2*defaultMessageLimitBytes)).Client}
			_, err := client.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{IMALog: tc.list})
			require.Error(t, err)
			want, got := status.Convert(tc.answer), status.Convert(err)
			assert.Equal(t, want.Code(), got.Code())
			assert.Len(t, got.Details(), len(want.Details()))
			if !tc.wantSizes {
				assert.Equal(t, want.Message(), got.Message())
				return
			}
			assert.Contains(t, got.Message(), want.Message())
			assert.Contains(t, got.Message(), "(IMA list 4194304 bytes)")
		})
	}
}
