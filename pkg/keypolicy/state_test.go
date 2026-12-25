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

package keypolicy

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestScheduleDeletionDefaultWindow(t *testing.T) {
	r := &Record{KeyID: "k1"}
	if err := r.ScheduleDeletion(0, now); err != nil {
		t.Fatalf("ScheduleDeletion: %v", err)
	}
	if got := r.EffectiveStatus(); got != StatusPendingDeletion {
		t.Fatalf("status = %q, want %q", got, StatusPendingDeletion)
	}
	if DefaultDeletionWindow != 30*24*time.Hour {
		t.Fatalf("DefaultDeletionWindow = %v, want 30 days", DefaultDeletionWindow)
	}
	if want := now.Add(DefaultDeletionWindow).Unix(); r.DeletionDate != want {
		t.Fatalf("DeletionDate = %d, want %d", r.DeletionDate, want)
	}
}

func TestScheduleDeletionWindowMinimum(t *testing.T) {
	if MinDeletionWindow != 7*24*time.Hour {
		t.Fatalf("MinDeletionWindow = %v, want 7 days", MinDeletionWindow)
	}
	r := &Record{KeyID: "k1"}
	err := r.ScheduleDeletion(MinDeletionWindow-time.Second, now)
	if !errors.Is(err, ErrDeletionWindowTooShort) {
		t.Fatalf("err = %v, want ErrDeletionWindowTooShort", err)
	}
	if r.EffectiveStatus() != StatusEnabled || r.DeletionDate != 0 {
		t.Fatalf("a refused schedule changed the record: %+v", r)
	}
	if err := r.ScheduleDeletion(MinDeletionWindow, now); err != nil {
		t.Fatalf("ScheduleDeletion at the minimum: %v", err)
	}
	if want := now.Add(MinDeletionWindow).Unix(); r.DeletionDate != want {
		t.Fatalf("DeletionDate = %d, want %d", r.DeletionDate, want)
	}
}

func TestScheduleDeletionTwiceRefused(t *testing.T) {
	r := &Record{KeyID: "k1"}
	if err := r.ScheduleDeletion(0, now); err != nil {
		t.Fatalf("ScheduleDeletion: %v", err)
	}
	first := r.DeletionDate
	err := r.ScheduleDeletion(MinDeletionWindow, now)
	if !errors.Is(err, ErrDeletionPending) {
		t.Fatalf("err = %v, want ErrDeletionPending", err)
	}
	if r.DeletionDate != first {
		t.Fatal("a second schedule moved the deletion date")
	}
}

func TestCancelDeletion(t *testing.T) {
	r := &Record{KeyID: "k1"}
	if err := r.CancelDeletion(now); !errors.Is(err, ErrNotPendingDeletion) {
		t.Fatalf("cancel of an enabled key: err = %v, want ErrNotPendingDeletion", err)
	}
	if err := r.ScheduleDeletion(0, now); err != nil {
		t.Fatalf("ScheduleDeletion: %v", err)
	}
	if err := r.CancelDeletion(now); err != nil {
		t.Fatalf("CancelDeletion: %v", err)
	}
	if got := r.EffectiveStatus(); got != StatusEnabled {
		t.Fatalf("status after cancel = %q, want %q", got, StatusEnabled)
	}
	if r.DeletionDate != 0 {
		t.Fatalf("DeletionDate after cancel = %d, want 0", r.DeletionDate)
	}
}

// TestDeletionStateMachine runs every key state through schedule and cancel
// and checks cancel restores the exact pre-deletion state.
func TestDeletionStateMachine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status Status
		want   Status
	}{
		{"implicit enabled", "", StatusEnabled},
		{"enabled", StatusEnabled, StatusEnabled},
		{"disabled", StatusDisabled, StatusDisabled},
		{"revoked", StatusRevoked, StatusRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Record{KeyID: "k1", Status: tc.status}
			if err := r.ScheduleDeletion(0, now); err != nil {
				t.Fatalf("ScheduleDeletion: %v", err)
			}
			if got := r.EffectiveStatus(); got != StatusPendingDeletion {
				t.Fatalf("status after schedule = %q, want %q", got, StatusPendingDeletion)
			}
			if err := r.ScheduleDeletion(0, now); !errors.Is(err, ErrDeletionPending) {
				t.Fatalf("second schedule: err = %v, want ErrDeletionPending", err)
			}
			if err := r.CancelDeletion(now); err != nil {
				t.Fatalf("CancelDeletion: %v", err)
			}
			if got := r.EffectiveStatus(); got != tc.want {
				t.Fatalf("status after cancel = %q, want %q", got, tc.want)
			}
			if r.DeletionDate != 0 {
				t.Fatalf("DeletionDate after cancel = %d, want 0", r.DeletionDate)
			}
			if err := r.CancelDeletion(now); !errors.Is(err, ErrNotPendingDeletion) {
				t.Fatalf("second cancel: err = %v, want ErrNotPendingDeletion", err)
			}
			if got := r.EffectiveStatus(); got != tc.want {
				t.Fatalf("status after second cancel = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCancelDeletion_NoStoredStateFailsClosed checks a pending record with no
// stored pre-deletion state cancels to disabled, never enabled.
func TestCancelDeletion_NoStoredStateFailsClosed(t *testing.T) {
	r := &Record{KeyID: "k1", Status: StatusPendingDeletion, DeletionDate: now.Unix()}
	if err := r.CancelDeletion(now); err != nil {
		t.Fatalf("CancelDeletion: %v", err)
	}
	if got := r.EffectiveStatus(); got != StatusDisabled {
		t.Fatalf("status after cancel = %q, want %q", got, StatusDisabled)
	}
}

func TestPurgeDue(t *testing.T) {
	r := &Record{KeyID: "k1"}
	if r.PurgeDue(now.Add(365 * 24 * time.Hour)) {
		t.Fatal("an enabled key is due for purge")
	}
	if err := r.ScheduleDeletion(MinDeletionWindow, now); err != nil {
		t.Fatalf("ScheduleDeletion: %v", err)
	}
	if r.PurgeDue(now.Add(MinDeletionWindow - time.Second)) {
		t.Fatal("due for purge inside the window")
	}
	if !r.PurgeDue(now.Add(MinDeletionWindow)) {
		t.Fatal("not due for purge at the end of the window")
	}
}

func TestDeletionStatePersists(t *testing.T) {
	r := &Record{KeyID: "k1"}
	if err := r.ScheduleDeletion(0, now); err != nil {
		t.Fatalf("ScheduleDeletion: %v", err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got Record
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Status != StatusPendingDeletion || got.DeletionDate != r.DeletionDate {
		t.Fatalf("round trip = %+v, want status and deletion date kept", got)
	}
}

func TestCheckByState(t *testing.T) {
	refused := []Operation{OpEncrypt, OpDecrypt, OpSign, OpWrapKey, OpUnwrapKey, OpDeriveKey, OpGenerateMAC, OpVerifyMAC, OpExportKey}
	for _, status := range []Status{StatusDisabled, StatusRevoked, StatusPendingDeletion} {
		r := &Record{KeyID: "k1", Status: status}
		for _, op := range refused {
			var ue *KeyUnavailableError
			if err := r.Check("alice", op, 1, now); !errors.As(err, &ue) || ue.Status != status {
				t.Errorf("%s %s: err = %v, want KeyUnavailableError", status, op, err)
			}
		}
	}
	for _, status := range []Status{StatusRevoked, StatusPendingDeletion} {
		var ue *KeyUnavailableError
		if err := (&Record{KeyID: "k1", Status: status}).Check("alice", OpVerify, 1, now); !errors.As(err, &ue) {
			t.Errorf("%s verify: err = %v, want KeyUnavailableError", status, err)
		}
	}
	if err := (&Record{KeyID: "k1", Status: StatusDisabled}).Check("alice", OpVerify, 1, now); err != nil {
		t.Errorf("disabled verify: err = %v, want nil", err)
	}
}
