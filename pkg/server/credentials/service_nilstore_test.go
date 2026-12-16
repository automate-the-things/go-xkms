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
	"context"
	"testing"
)

// go-qrdb's NewVersionedCredentialService takes a Store interface: a nil
// *seal.Barrier passed straight through arrives as a NON-nil interface, and
// the SDK refuses it. Without a barrier, New must hand it a plain nil Store so
// the manual strategy works with no barrier at all.
func TestNew_ManualWithoutBarrier_PassesPlainNilStore(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New(manual, nil barrier): %v", err)
	}
	ctx := context.Background()
	if err := svc.SubmitCredential(ctx, "pkcs11-user-pin", []byte("1234")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}
	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 1 || names[0] != "pkcs11-user-pin" {
		t.Fatalf("ListCredentials = %v, want [pkcs11-user-pin]", names)
	}
}
