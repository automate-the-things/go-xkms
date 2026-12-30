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

package grpc

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestSignCSR_ForwardsTenantAndSPIFFEKind proves the gRPC request's tenant
// and SPIFFE kind reach the servicer (go-xkms#1659).
func TestSignCSR_ForwardsTenantAndSPIFFEKind(t *testing.T) {
	svc := NewService(nil, nil, nil)
	signer := &mockCASignCSR{cert: generateTestCert(t)}
	svc.SetCA(signer)

	_, err := svc.SignCSR(context.Background(), &pb.SignCSRRequest{
		CsrPem:     []byte("csr"),
		TenantId:   "tenant-a",
		SpiffeKind: spiffe.KindService,

		ValiditySeconds: 600,
	})
	require.NoError(t, err)
	require.NotNil(t, signer.got)
	assert.Equal(t, "tenant-a", signer.got.TenantID)
	assert.Equal(t, spiffe.KindService, signer.got.SPIFFEKind)
	assert.Equal(t, int64(600), signer.got.ValiditySeconds)
}

// TestSignCSR_MapsSPIFFEKindRefusals proves each typed SignCSR refusal keeps
// its meaning on the wire instead of collapsing to Internal.
func TestSignCSR_MapsSPIFFEKindRefusals(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"unknown kind", &xkms.ErrValidation{Sentinel: xkms.ErrSPIFFEKindUnknown}, codes.InvalidArgument},
		{"kind without tenant", &xkms.ErrValidation{Sentinel: xkms.ErrSPIFFEKindWithoutTenant}, codes.InvalidArgument},
		{"kind without trust domain", &xkms.ErrValidation{Sentinel: xkms.ErrSPIFFEKindWithoutTrustDomain}, codes.InvalidArgument},
		{"invalid name", &xkms.ErrValidation{Sentinel: xkms.ErrSPIFFENameInvalid}, codes.InvalidArgument},
		{"fleet agent claim requested", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrFleetAgentClaimRequested}, codes.InvalidArgument},
		{"svc without permission", &xkms.SPIFFEKindPermissionError{
			Kind: spiffe.KindService, Permission: "certs:issue_service", Err: errors.New("denied"),
		}, codes.PermissionDenied},
		{"service lifetime in days", &xkms.ErrValidation{Sentinel: xkms.ErrServiceValidityDays}, codes.InvalidArgument},
		{"service lifetime too long", &xkms.ErrValidation{Sentinel: workloadidentity.ErrSVIDLifetimeInvalid}, codes.InvalidArgument},
		{"service of a tenant without a ca", workloadidentity.ErrSVIDTenantCARequired, codes.PermissionDenied},
		{"service of an inactive tenant", xkms.ErrServiceTenantInactive, codes.PermissionDenied},
		{"foreign tenant", qrdbsdk.ErrTenantMissing, codes.NotFound},
		{"ak profile refused", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrAKProfileRefused}, codes.PermissionDenied},
		{"ek profile refused", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrEKProfileRefused}, codes.PermissionDenied},
		{"publisher profile refused", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrPublisherProfileRefused}, codes.PermissionDenied},
		{"ca failure", errors.New("sign failed"), codes.Internal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCASignCSR{err: tt.err})

			_, err := svc.SignCSR(context.Background(), &pb.SignCSRRequest{CsrPem: []byte("csr")})
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, tt.want, st.Code())
		})
	}
}

// TestIssueCertificate_AKProfileRefusedIsPermissionDenied proves generic
// issuance refusing an AK profile reaches the wire as PermissionDenied, a
// permanent policy refusal, not Internal (owner ruling 2026, #3140); any
// other CA failure stays Internal.
func TestIssueCertificate_AKProfileRefusedIsPermissionDenied(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"ak profile refused", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrAKProfileRefused}, codes.PermissionDenied},
		{"ek profile refused", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrEKProfileRefused}, codes.PermissionDenied},
		{"publisher profile refused", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrPublisherProfileRefused}, codes.PermissionDenied},
		{"ca failure", errors.New("issue failed"), codes.Internal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCAIssue{err: tt.err})

			_, err := svc.IssueCertificate(context.Background(), &pb.IssueCertificateRequest{
				CommonName: "ak", Profile: "tcg-ak",
			})
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, tt.want, st.Code())
		})
	}
}

// TestCA_ProfileRefusalIsInvalidArgument proves a profile's refusal of the
// request (a lifetime above the tls-peer maximum among them) reaches the wire
// as InvalidArgument on both SignCSR and IssueCertificate, not Internal
// (docs/certificate-authority/api.md, "CSR fails policy").
func TestCA_ProfileRefusalIsInvalidArgument(t *testing.T) {
	for _, sentinel := range []error{
		ca.ErrValidityExceedsProfile, ca.ErrInvalidValidity, ca.ErrCARequestNotPermitted,
		ca.ErrExtKeyUsageNotPermitted, ca.ErrKeyUsageNotPermitted,
		ca.ErrSubjectNotCommonNameOnly, ca.ErrSubjectAltNameNotPermitted,
	} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCASignCSR{err: &xkms.ErrCAOperation{Operation: "sign csr", Err: sentinel}})
			_, err := svc.SignCSR(context.Background(), &pb.SignCSRRequest{CsrPem: []byte("csr"), Profile: "tls-peer", ValidityDays: 399})
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, codes.InvalidArgument, st.Code(), "SignCSR")

			svc = NewService(nil, nil, nil)
			svc.SetCA(&mockCAIssue{err: &xkms.ErrCAOperation{Operation: "issue certificate", Err: sentinel}})
			_, err = svc.IssueCertificate(context.Background(), &pb.IssueCertificateRequest{CommonName: "peer", Profile: "tls-peer", ValidityDays: 399})
			st, ok = status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, codes.InvalidArgument, st.Code(), "IssueCertificate")
		})
	}
}
