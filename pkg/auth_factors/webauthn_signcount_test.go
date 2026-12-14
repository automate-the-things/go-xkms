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
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// storedUse returns the stored sign counter and LastUsedAt of the account's credential.
func (f *bindingFixture) storedUse(t *testing.T, acct bindingAccount) (uint32, time.Time) {
	t.Helper()
	creds, err := f.v.service.GetCredentials(context.Background(), acct.user.WebAuthnID())
	if err != nil {
		t.Fatalf("GetCredentials: %v", err)
	}
	for _, c := range creds {
		if bytes.Equal(c.ID, acct.factor.Credential) {
			return c.Authenticator.SignCount, c.LastUsedAt
		}
	}
	t.Fatal("stored credential not found")
	return 0, time.Time{}
}

func TestWebAuthnFactorVerifier_SignCount_UnchangedOnBindingRefusal(t *testing.T) {
	f := newBindingFixture(t)
	t.Run("other user's factor", func(t *testing.T) {
		count, used := f.storedUse(t, f.a)
		sessionID, assertion := f.assert(t, f.a.email, f.a)
		var mismatch *CredentialMismatchError
		if err := f.verify(sessionID, assertion, f.b.factor); !errors.As(err, &mismatch) {
			t.Fatalf("Verify = %v, want *CredentialMismatchError", err)
		}
		gotCount, gotUsed := f.storedUse(t, f.a)
		if gotCount != count || !gotUsed.Equal(used) {
			t.Fatalf("binding refusal moved the credential: sign count %d -> %d, LastUsedAt %v -> %v", count, gotCount, used, gotUsed)
		}
	})
	t.Run("factor of another user", func(t *testing.T) {
		count, used := f.storedUse(t, f.a)
		sessionID, assertion := f.assert(t, "", f.a)
		factor := *f.a.factor
		factor.UserID = f.b.factor.UserID
		var mismatch *FactorUserMismatchError
		if err := f.verify(sessionID, assertion, &factor); !errors.As(err, &mismatch) {
			t.Fatalf("Verify = %v, want *FactorUserMismatchError", err)
		}
		gotCount, gotUsed := f.storedUse(t, f.a)
		if gotCount != count || !gotUsed.Equal(used) {
			t.Fatalf("binding refusal moved the credential: sign count %d -> %d, LastUsedAt %v -> %v", count, gotCount, used, gotUsed)
		}
	})
}

func TestWebAuthnFactorVerifier_SignCount_MovesOnSuccess(t *testing.T) {
	f := newBindingFixture(t)
	_, used := f.storedUse(t, f.a)
	sessionID, assertion := f.assert(t, f.a.email, f.a)
	if err := f.verify(sessionID, assertion, f.a.factor); err != nil {
		t.Fatalf("Verify(own factor) = %v", err)
	}
	if _, gotUsed := f.storedUse(t, f.a); !gotUsed.After(used) {
		t.Fatalf("successful login left LastUsedAt at %v", gotUsed)
	}
}
