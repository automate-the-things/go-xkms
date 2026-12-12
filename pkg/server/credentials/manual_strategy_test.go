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

package credentials

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// TestNew_ManualStrategyWithoutBarrierStarts proves a node configured for the
// manual strategy starts with no barrier. go-qrdb refuses a typed-nil store
// ("credentials: nil barrier"), so the nil *seal.Barrier the node holds for
// the manual strategy must not reach it as a non-nil interface.
func TestNew_ManualStrategyWithoutBarrierStarts(t *testing.T) {
	var barrier *seal.Barrier
	svc, err := New(&Config{Strategy: StrategyManual}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New(manual, nil barrier): %v", err)
	}
	if err := svc.SubmitCredential(t.Context(), "pin", []byte("1234")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}
	got, err := retrieveString(t.Context(), svc, "pin")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if got != "1234" {
		t.Errorf("RetrieveCredentialBuffer = %q, want %q", got, "1234")
	}
}
