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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMapCAError_AKRefusals: a client must tell bad evidence (fix the
// request), a refused answer (request a new challenge) and the pending
// limit (retry later) apart, as the REST statuses do.
func TestMapCAError_AKRefusals(t *testing.T) {
	const resourceExhausted = -32005 // the REST 429, gRPC ResourceExhausted
	cases := map[error]int{
		ca.ErrTCGAKResidencyUnverified: ErrCodeInvalidParams,
		ca.ErrTCGAKInvalidPublicArea:   ErrCodeInvalidParams,
		ca.ErrTCGMissingEKCert:         ErrCodeInvalidParams,
		ca.ErrTCGInvalidEKCert:         ErrCodeInvalidParams,
		ca.ErrTCGEKCertUntrusted:       ErrCodeForbidden,
		ca.ErrTCGAKChallengeUnknown:    ErrCodeForbidden,
		ca.ErrTCGAKChallengeExpired:    ErrCodeForbidden,
		ca.ErrTCGAKActivationFailed:    ErrCodeForbidden,
		ca.ErrTCGAKChallengeLimit:      resourceExhausted,
	}
	for caErr, want := range cases {
		t.Run(caErr.Error(), func(t *testing.T) {
			err := mapCAError(&xkms.ErrCAOperation{Operation: "issue ak certificate", Err: caErr})
			var keyErr *KeyOpError
			if !errors.As(err, &keyErr) {
				t.Fatalf("mapCAError() = %T, want *KeyOpError", err)
			}
			if keyErr.Code != want {
				t.Fatalf("code = %d, want %d", keyErr.Code, want)
			}
			if !errors.Is(err, caErr) {
				t.Fatal("mapped error lost the CA sentinel")
			}
		})
	}
}
