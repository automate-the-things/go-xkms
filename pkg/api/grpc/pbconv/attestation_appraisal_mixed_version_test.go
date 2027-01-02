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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// answeringClient answers AppraiseAttestationQuote with resp, as a server
// of some version would.
type answeringClient struct {
	pb.KeystoreServiceClient
	resp *pb.AttestationResult
}

func (c answeringClient) AppraiseAttestationQuote(context.Context, *pb.AppraiseAttestationQuoteRequest, ...grpc.CallOption) (*pb.AttestationResult, error) {
	return c.resp, nil
}

// A server that predates launch logs drops the log unread and answers a
// verified result with no launch-log check: a client that sent a log
// refuses that answer rather than take it as a judged launch, and keeps
// accepting it for a quote sent without a log.
func TestAttestationAppraisalClient_RefusesAResultThatIgnoredTheLaunchLog(t *testing.T) {
	ctx := context.Background()
	old := AttestationAppraisalClient{Client: answeringClient{resp: &pb.AttestationResult{
		Verified: true,
		Checks:   []*pb.AttestationAppraisalCheck{{Name: appraisal.AppraisalCheckQuote, Outcome: string(appraisal.AppraisalPass)}},
	}}}
	withLog := &transport.AppraiseAttestationQuoteRequest{LaunchLog: []appraisal.MeasurementLogEntry{}}

	result, err := old.AppraiseAttestationQuote(ctx, withLog)
	require.ErrorIs(t, err, ErrLaunchLogNotAppraised)
	assert.Nil(t, result)

	result, err = old.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{})
	require.NoError(t, err)
	assert.True(t, result.Verified, "a quote sent without a log reads an old server's result as before")

	current := AttestationAppraisalClient{Client: answeringClient{resp: &pb.AttestationResult{
		Checks: []*pb.AttestationAppraisalCheck{
			{Name: appraisal.AppraisalCheckQuote, Outcome: string(appraisal.AppraisalPass)},
			{Name: appraisal.AppraisalCheckLaunchLog, Outcome: string(appraisal.AppraisalAbsent)},
		},
	}}}
	result, err = current.AppraiseAttestationQuote(ctx, withLog)
	require.NoError(t, err)
	assert.False(t, result.Verified)

	// A current server's forged-quote verdict that ended before any
	// launch-log check keeps its classification and its identifier.
	forged := AttestationAppraisalClient{Client: answeringClient{resp: &pb.AttestationResult{
		Id: "r1", FormatVersion: 1, CryptographicFailure: true,
		Checks: []*pb.AttestationAppraisalCheck{{Name: appraisal.AppraisalCheckQuote, Outcome: string(appraisal.AppraisalForged)}},
	}}}
	result, err = forged.AppraiseAttestationQuote(ctx, withLog)
	require.NoError(t, err)
	assert.True(t, result.CryptographicFailure)
	assert.Equal(t, "r1", result.ID)

	// Only that verdict is exempt: a format version alone does not say the
	// server read the log.
	for name, resp := range map[string]*pb.AttestationResult{
		"Verified":               {Id: "r1", FormatVersion: 1, Verified: true},
		"VerifiedByALaterFormat": {Id: "r1", FormatVersion: 2, Verified: true},
		"NotVerifiedNorForged":   {Id: "r1", FormatVersion: 1},
		"VerifiedAndForged":      {Id: "r1", FormatVersion: 1, Verified: true, CryptographicFailure: true},
		"ForgedWithoutAVersion":  {CryptographicFailure: true},
		"ForgedBaselineOnly": {Id: "r1", FormatVersion: 1, CryptographicFailure: true, Checks: []*pb.AttestationAppraisalCheck{
			{Name: appraisal.AppraisalCheckBaseline, Outcome: string(appraisal.AppraisalForged)},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			resp.Checks = append(resp.Checks, &pb.AttestationAppraisalCheck{Name: appraisal.AppraisalCheckQuote, Outcome: string(appraisal.AppraisalPass)})
			c := AttestationAppraisalClient{Client: answeringClient{resp: resp}}
			result, err := c.AppraiseAttestationQuote(ctx, withLog)
			require.ErrorIs(t, err, ErrLaunchLogNotAppraised)
			assert.NotContains(t, err.Error(), "predates", "a current server's result can lack the check too")
			assert.Nil(t, result)

			result, err = c.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{})
			require.NoError(t, err, "a quote sent without a log is not affected")
			assert.Equal(t, resp.GetVerified(), result.Verified)
		})
	}
}
