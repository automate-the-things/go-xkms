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

package auth_factors

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

// TestWebAuthnFactorVerifier_CredentialEncodings checks the verifier against
// each form a factor's Credential could take: only the raw credential ID,
// which every enrolment path stores, matches the verified credential.
func TestWebAuthnFactorVerifier_CredentialEncodings(t *testing.T) {
	f := newBindingFixture(t)
	rawID := append([]byte(nil), f.a.factor.Credential...)

	t.Run("raw", func(t *testing.T) {
		sessionID, assertion := f.assert(t, "", f.a)
		if err := f.verify(sessionID, assertion, f.a.factor); err != nil {
			t.Fatalf("Verify(raw credential ID) = %v", err)
		}
	})

	encoded := map[string]string{
		"base64url_unpadded": base64.RawURLEncoding.EncodeToString(rawID),
		"base64url_padded":   base64.URLEncoding.EncodeToString(rawID),
		"base64_std":         base64.StdEncoding.EncodeToString(rawID),
		"hex":                hex.EncodeToString(rawID),
	}
	for name, text := range encoded {
		t.Run(name, func(t *testing.T) {
			factor := *f.a.factor
			factor.Credential = []byte(text)
			sessionID, assertion := f.assert(t, "", f.a)
			err := f.verify(sessionID, assertion, &factor)
			var mismatch *CredentialMismatchError
			if !errors.As(err, &mismatch) {
				t.Fatalf("Verify(%s text) = %v, want *CredentialMismatchError", name, err)
			}
		})
	}
}
