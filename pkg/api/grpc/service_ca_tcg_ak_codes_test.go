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

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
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
