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

//go:build azurekv

package azurekv

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestRotateKey_SymmetricSecretIsRefused checks that a symmetric key held by
// a secret is not rotated: Unseal reads the latest secret version, so a new
// version would make sealed data unreadable. The refusal is typed, writes
// nothing, and data sealed before it still unseals (go-xkms#3292).
func TestRotateKey_SymmetricSecretIsRefused(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("seal-rotate", "tenant-a")

	if _, err := b.GenerateSymmetricKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey() error = %v", err)
	}
	sealed, err := b.Seal(ctx, []byte("sealed before rotation"), &types.SealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}

	if err := b.RotateKey(ctx, attrs); !errors.Is(err, ErrUnsupportedOperation) {
		t.Fatalf("RotateKey() error = %v, want ErrUnsupportedOperation", err)
	}
	if got := secrets.SetSecretCallCount(); got != 1 {
		t.Fatalf("SetSecret calls = %d, want 1 (the create only)", got)
	}
	plain, err := b.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("Unseal() after a refused rotation error = %v", err)
	}
	if !bytes.Equal(plain, []byte("sealed before rotation")) {
		t.Fatal("Unseal() returned other data")
	}

	// Another tenant is not told the secret exists.
	other := symmetricTenantAttrs("seal-rotate", "tenant-b")
	if err := b.RotateKey(ctx, other); err == nil || errors.Is(err, ErrUnsupportedOperation) {
		t.Fatalf("RotateKey() by another tenant error = %v, want the owner refusal", err)
	}
}

// TestRotateKey_SymmetricMissingIsNotFound checks that rotating a symmetric
// key no secret holds reports backend.ErrKeyNotFound and creates nothing.
func TestRotateKey_SymmetricMissingIsNotFound(t *testing.T) {
	b, _, secrets := tenantCheckBackend(t)
	err := b.RotateKey(context.Background(), symmetricTenantAttrs("absent", "tenant-a"))
	if !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("RotateKey() error = %v, want backend.ErrKeyNotFound", err)
	}
	if got := secrets.SetSecretCallCount(); got != 0 {
		t.Fatalf("SetSecret calls = %d, want 0", got)
	}
}
