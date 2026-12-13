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
	"testing"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// recordingCAIssueAK records the request the service forwards.
type recordingCAIssueAK struct {
	got *transport.IssueAKCertificateRequest
}

func (m *recordingCAIssueAK) IssueAKCertificate(_ context.Context, req *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	m.got = req
	return &transport.IssueAKCertificateResponse{CertificateDER: []byte("der")}, nil
}

// TestIssueAKCertificate_EmptySecretReachesTheCA: an empty answer for a
// supplied challenge ID is a guess the CA must see and consume, so the
// service forwards it instead of refusing it first.
func TestIssueAKCertificate_EmptySecretReachesTheCA(t *testing.T) {
	svc := NewService(nil, nil, nil)
	m := &recordingCAIssueAK{}
	svc.SetCA(m)
	if _, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{ChallengeId: "id"}); err != nil {
		t.Fatalf("IssueAKCertificate() error = %v, want the CA's answer", err)
	}
	if m.got == nil || m.got.ChallengeID != "id" {
		t.Fatalf("the CA did not receive the empty answer for challenge id: %+v", m.got)
	}
}
