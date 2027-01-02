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

package cryptoagility

import (
	"errors"
	"testing"
	"time"
)

var enforceNow = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func signingPolicy(allowed []Name, retired ...Retirement) *Policy {
	return &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, Allowed: allowed, Retired: retired}}}
}

func TestPermit_NilAndUnlistedPoliciesLimitNothing(t *testing.T) {
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA256", nil, nil); err != nil {
		t.Fatalf("nil policies: %v", err)
	}
	other := &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, Allowed: []Name{"AES-256-GCM"}}}}
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA256", other, other); err != nil {
		t.Fatalf("unlisted use: %v", err)
	}
}

func TestPermit_RefusesOutsidePolicy(t *testing.T) {
	op := signingPolicy([]Name{"ECDSA-SHA384"})
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA384", op, nil); err != nil {
		t.Fatalf("allowed name: %v", err)
	}
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA256", op, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("operator refusal = %v, want ErrNoAllowedAlgorithm", err)
	}
	// The tenant narrows the operator's set.
	ten := signingPolicy([]Name{"Ed25519"})
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA384", nil, ten); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("tenant refusal = %v, want ErrNoAllowedAlgorithm", err)
	}
	// A name the use does not know is outside any policy that lists it.
	if err := Permit(UseKeyServiceSignature, "AES-256-GCM", op, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("foreign name = %v, want ErrNoAllowedAlgorithm", err)
	}
	if err := Permit(UseKeyServiceSignature, "", op, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("unnamed algorithm = %v, want ErrNoAllowedAlgorithm", err)
	}
}

func TestPermit_RetiredNameIsOutOfNewUse(t *testing.T) {
	op := signingPolicy(nil, Retirement{Name: "ECDSA-SHA256", VerifyUntil: enforceNow.Add(time.Hour)})
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA256", op, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("retired name in new use = %v, want ErrNoAllowedAlgorithm", err)
	}
	if err := Permit(UseKeyServiceSignature, "ECDSA-SHA384", op, nil); err != nil {
		t.Fatalf("other name: %v", err)
	}
}

func TestPermitVerify_RetiredNameVerifiesUntilItsDate(t *testing.T) {
	until := enforceNow.Add(time.Hour)
	op := signingPolicy([]Name{"ECDSA-SHA384"}, Retirement{Name: "ECDSA-SHA256", VerifyUntil: until})
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA256", op, nil, enforceNow); err != nil {
		t.Fatalf("inside grace: %v", err)
	}
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA256", op, nil, until); err != nil {
		t.Fatalf("at the grace date: %v", err)
	}
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA256", op, nil, until.Add(time.Second)); !errors.Is(err, ErrAlgorithmRetired) {
		t.Fatalf("after grace = %v, want ErrAlgorithmRetired", err)
	}
	// The tenant's retirement holds even when the operator allows the name.
	ten := signingPolicy(nil, Retirement{Name: "ECDSA-SHA384", VerifyUntil: until})
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA384", op, ten, enforceNow); err != nil {
		t.Fatalf("tenant grace: %v", err)
	}
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA384", op, ten, until.Add(time.Minute)); !errors.Is(err, ErrAlgorithmRetired) {
		t.Fatalf("tenant after grace = %v, want ErrAlgorithmRetired", err)
	}
}

func TestPermitVerify_NoGraceDateStopsWithUse(t *testing.T) {
	op := signingPolicy(nil, Retirement{Name: "ECDSA-SHA256"})
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA256", op, nil, enforceNow); !errors.Is(err, ErrAlgorithmRetired) {
		t.Fatalf("no grace date = %v, want ErrAlgorithmRetired", err)
	}
}

func TestPermitVerify_RefusesOutsidePolicy(t *testing.T) {
	op := signingPolicy([]Name{"ECDSA-SHA384"})
	if err := PermitVerify(UseKeyServiceSignature, "ECDSA-SHA384", op, nil, enforceNow); err != nil {
		t.Fatalf("allowed name: %v", err)
	}
	if err := PermitVerify(UseKeyServiceSignature, "Ed25519", op, nil, enforceNow); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("outside policy = %v, want ErrNoAllowedAlgorithm", err)
	}
	if err := PermitVerify(UseKeyServiceSignature, "Ed25519", nil, nil, enforceNow); err != nil {
		t.Fatalf("nil policies: %v", err)
	}
}

func TestPermitAny_KeyCreation(t *testing.T) {
	op := signingPolicy([]Name{"ECDSA-SHA384"})
	if err := PermitAny(UseKeyServiceSignature, []Name{"ECDSA-SHA256", "ECDSA-SHA384"}, op, nil); err != nil {
		t.Fatalf("one allowed name: %v", err)
	}
	if err := PermitAny(UseKeyServiceSignature, []Name{"Ed25519"}, op, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("no allowed name = %v, want ErrNoAllowedAlgorithm", err)
	}
	if err := PermitAny(UseKeyServiceSignature, nil, op, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("no names = %v, want ErrNoAllowedAlgorithm", err)
	}
	if err := PermitAny(UseKeyServiceSignature, nil, nil, nil); err != nil {
		t.Fatalf("nil policies: %v", err)
	}
	retired := signingPolicy(nil, Retirement{Name: "Ed25519", VerifyUntil: enforceNow.Add(time.Hour)})
	if err := PermitAny(UseKeyServiceSignature, []Name{"Ed25519"}, retired, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("retired only = %v, want ErrNoAllowedAlgorithm", err)
	}
}

func TestPolicyListsUse(t *testing.T) {
	op := signingPolicy(nil)
	if !ListsUse(UseKeyServiceSignature, op, nil) || !ListsUse(UseKeyServiceSignature, nil, op) {
		t.Fatal("listed use not reported")
	}
	if ListsUse(UseStoredSecret, op, nil) || ListsUse(UseStoredSecret, nil, nil) {
		t.Fatal("unlisted use reported")
	}
}
