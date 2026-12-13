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

package xkms

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

var (
	errFakeAKChallengeUnknown = errors.New("fake: unknown attestation key challenge")
	errFakeAKActivationFailed = errors.New("fake: attestation key activation failed")
)

// consumingTCGCA models the CA's activation contract: every answer for a
// known challenge ID consumes the challenge, whatever the answer.
type consumingTCGCA struct {
	*mockTCGCA
	pending map[string][]byte
}

func (c *consumingTCGCA) ActivateAKCertificateRaw(_ context.Context, challengeID string, activatedSecret []byte, _ string) ([]byte, error) {
	secret, ok := c.pending[challengeID]
	if !ok {
		return nil, errFakeAKChallengeUnknown
	}
	delete(c.pending, challengeID)
	if len(activatedSecret) == 0 || !bytes.Equal(secret, activatedSecret) {
		return nil, errFakeAKActivationFailed
	}
	return c.akCertDER, nil
}

// TestIssueAKCertificate_EmptySecretConsumesTheChallenge proves the service
// hands an empty answer to the CA rather than refusing it first: an empty
// secret for a supplied challenge ID is one guess, and the right secret
// sent after it finds no challenge.
func TestIssueAKCertificate_EmptySecretConsumesTheChallenge(t *testing.T) {
	tcg := &consumingTCGCA{
		mockTCGCA: &mockTCGCA{akCertDER: createTestCertDER(t)},
		pending:   map[string][]byte{"challenge-1": []byte("secret")},
	}
	svc := setupServiceWithTCGCA(t, tcg)
	ctx := context.Background()

	if _, err := svc.IssueAKCertificate(ctx, &transport.IssueAKCertificateRequest{ChallengeID: "challenge-1"}); !errors.Is(err, errFakeAKActivationFailed) {
		t.Fatalf("empty secret: error = %v, want the CA's activation failure", err)
	}
	if _, err := svc.IssueAKCertificate(ctx, &transport.IssueAKCertificateRequest{ChallengeID: "challenge-1", ActivatedSecret: []byte("secret")}); !errors.Is(err, errFakeAKChallengeUnknown) {
		t.Fatalf("replay after empty secret: error = %v, want unknown challenge", err)
	}
}
