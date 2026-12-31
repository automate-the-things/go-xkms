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

package pbconv

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// appraisingClient answers AppraiseAttestationQuote with err; the gRPC and
// Unix transports both reach the server through this generated client.
type appraisingClient struct {
	pb.KeystoreServiceClient
	err error
}

func (c appraisingClient) AppraiseAttestationQuote(context.Context, *pb.AppraiseAttestationQuoteRequest, ...grpc.CallOption) (*pb.AttestationResult, error) {
	return nil, c.err
}

// outOfRangePCRRefusal is a server evidence refusal, as a mock returns it.
func outOfRangePCRRefusal() error {
	return &appraisal.EvidenceRefusedError{Check: appraisal.AppraisalCheckQuote, Cause: errors.New("PCR 31 is outside the 24-register bank")}
}

func TestAttestationAppraisalClient_RestoresEvidenceRefusal(t *testing.T) {
	ctx := context.Background()
	refused := AttestationAppraisalClient{Client: appraisingClient{err: EvidenceRefusalStatus(codes.InvalidArgument, outOfRangePCRRefusal())}}
	_, err := refused.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{})
	require.Error(t, err)
	assert.ErrorIs(t, err, appraisal.ErrEvidenceRefused)
	assert.ErrorContains(t, err, "PCR 31")

	invalid := AttestationAppraisalClient{Client: appraisingClient{err: EvidenceRefusalStatus(codes.InvalidArgument, errors.New("attestation: evidence refused"))}}
	_, err = invalid.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{})
	require.Error(t, err)
	assert.NotErrorIs(t, err, appraisal.ErrEvidenceRefused, "only the refusal detail marks a refusal")
}

// TestEvidenceRefusalFromStatus_RequiresDomain: only the refusal reason under
// the refusal domain is an evidence refusal; any other error is returned
// unchanged.
func TestEvidenceRefusalFromStatus_RequiresDomain(t *testing.T) {
	detailed := func(reason, domain string) error {
		st, err := status.New(codes.InvalidArgument, "attestation: evidence refused").WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: domain})
		require.NoError(t, err)
		return st.Err()
	}
	require.ErrorIs(t, EvidenceRefusalFromStatus(detailed(appraisal.EvidenceRefusedCode, EvidenceRefusalDomain)), appraisal.ErrEvidenceRefused)

	for name, err := range map[string]error{
		"reason with another domain": detailed(appraisal.EvidenceRefusedCode, "example.org"),
		"domain with another reason": detailed("QUOTA_EXCEEDED", EvidenceRefusalDomain),
		"plain error":                errors.New("attestation: evidence refused"),
	} {
		t.Run(name, func(t *testing.T) {
			got := EvidenceRefusalFromStatus(err)
			assert.Same(t, err, got, "the error is returned unchanged")
			assert.NotErrorIs(t, got, appraisal.ErrEvidenceRefused)
		})
	}
}
