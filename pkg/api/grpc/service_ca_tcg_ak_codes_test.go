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
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// akRefusalCodes is the status a client acts on for each AK refusal:
// InvalidArgument means fix the evidence, PermissionDenied an EK no
// trusted manufacturer vouches for, FailedPrecondition request a new
// challenge, ResourceExhausted retry later.
var akRefusalCodes = map[error]codes.Code{
	ca.ErrTCGAKResidencyUnverified: codes.InvalidArgument,
	ca.ErrTCGAKInvalidPublicArea:   codes.InvalidArgument,
	ca.ErrTCGMissingEKCert:         codes.InvalidArgument,
	ca.ErrTCGInvalidEKCert:         codes.InvalidArgument,
	ca.ErrTCGEKCertUntrusted:       codes.PermissionDenied,
	ca.ErrTCGAKChallengeUnknown:    codes.FailedPrecondition,
	ca.ErrTCGAKChallengeExpired:    codes.FailedPrecondition,
	ca.ErrTCGAKActivationFailed:    codes.FailedPrecondition,
	ca.ErrTCGAKChallengeLimit:      codes.ResourceExhausted,
}

func TestChallengeAKCertificate_RefusalCodes(t *testing.T) {
	svc := NewService(nil, nil, nil)
	req := &pb.ChallengeAKCertificateRequest{CommonName: "test", AkPublicArea: []byte("area"), EkCertificate: []byte("ek")}
	for caErr, want := range akRefusalCodes {
		t.Run(caErr.Error(), func(t *testing.T) {
			svc.SetCA(&mockCAChallengeAK{err: fmt.Errorf("challenge: %w", caErr)})
			_, err := svc.ChallengeAKCertificate(context.Background(), req)
			if got := status.Code(err); got != want {
				t.Fatalf("code = %v, want %v (err %v)", got, want, err)
			}
		})
	}
}

func TestIssueAKCertificate_RefusalCodes(t *testing.T) {
	svc := NewService(nil, nil, nil)
	req := &pb.IssueAKCertificateRequest{ChallengeId: "id", ActivatedSecret: []byte("secret")}
	for caErr, want := range akRefusalCodes {
		t.Run(caErr.Error(), func(t *testing.T) {
			svc.SetCA(&mockCAIssueAK{err: fmt.Errorf("issue: %w", caErr)})
			_, err := svc.IssueAKCertificate(context.Background(), req)
			if got := status.Code(err); got != want {
				t.Fatalf("code = %v, want %v (err %v)", got, want, err)
			}
		})
	}
}

// akNotLeaderError is a follower's refusal of the challenge store write as
// the servicer returns it: the not-leader cause under the CA's storage
// sentinel.
func akNotLeaderError(op string) error {
	return &xkms.ErrCAOperation{Operation: op, Err: &errs.Joined{
		Lead:   ca.ErrStorageError,
		Detail: "store attestation key challenge",
		Cause:  &qrdbtransport.NotLeaderError{ShardID: 7, LeaderID: 3, LeaderAddress: "10.0.0.3:63001"},
	}}
}

// assertNotLeaderStatus checks err is the typed not-leader redirect, not a
// flattened AK refusal.
func assertNotLeaderStatus(t *testing.T, err error) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("error %v is not a gRPC status", err)
	}
	if st.Code() != codes.FailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err %v)", st.Code(), err)
	}
	info := notLeaderErrorInfo(t, st)
	if info.Reason != notLeaderReason || info.Metadata["leader_address"] != "10.0.0.3:63001" {
		t.Fatalf("ErrorInfo = %+v, want the not-leader redirect", info)
	}
}

func TestChallengeAKCertificate_NotLeaderRedirects(t *testing.T) {
	svc := NewService(nil, nil, nil)
	svc.SetCA(&mockCAChallengeAK{err: akNotLeaderError("challenge ak certificate")})
	_, err := svc.ChallengeAKCertificate(context.Background(), &pb.ChallengeAKCertificateRequest{CommonName: "test", AkPublicArea: []byte("area"), EkCertificate: []byte("ek")})
	assertNotLeaderStatus(t, err)
}

func TestIssueAKCertificate_NotLeaderRedirects(t *testing.T) {
	svc := NewService(nil, nil, nil)
	svc.SetCA(&mockCAIssueAK{err: akNotLeaderError("issue ak certificate")})
	_, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{ChallengeId: "id", ActivatedSecret: []byte("secret")})
	assertNotLeaderStatus(t, err)
}
