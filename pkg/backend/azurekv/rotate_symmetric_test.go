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
)

// TestRotateKey_SymmetricWritesNewSecretVersion checks that a symmetric key
// is rotated by writing a new value of the same size on the existing secret,
// with the owner tags, never by deleting the secret (go-xkms#3292).
func TestRotateKey_SymmetricWritesNewSecretVersion(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("seal-rotate", "tenant-a")

	if _, err := b.GenerateSymmetricKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey() error = %v", err)
	}
	before, err := b.GetSymmetricKey(ctx, attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() error = %v", err)
	}
	oldRaw, _ := before.Raw()

	if err := b.RotateKey(ctx, attrs); err != nil {
		t.Fatalf("RotateKey() error = %v", err)
	}
	if got := secrets.SetSecretCallCount(); got != 2 {
		t.Fatalf("SetSecret calls = %d, want 2 (create, then one new version)", got)
	}

	after, err := b.GetSymmetricKey(ctx, attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() after rotation error = %v", err)
	}
	newRaw, _ := after.Raw()
	if len(newRaw) != len(oldRaw) {
		t.Fatalf("rotated key is %d bytes, want %d", len(newRaw), len(oldRaw))
	}
	if bytes.Equal(newRaw, oldRaw) {
		t.Fatal("rotated key has the old value")
	}

	// The new version carries the owner: another tenant is refused it.
	other := symmetricTenantAttrs("seal-rotate", "tenant-b")
	if _, err := b.GetSymmetricKey(ctx, other); err == nil {
		t.Fatal("GetSymmetricKey() by another tenant succeeded after rotation")
	}
	if err := b.RotateKey(ctx, other); err == nil {
		t.Fatal("RotateKey() by another tenant succeeded")
	}
	if got := secrets.SetSecretCallCount(); got != 2 {
		t.Fatalf("SetSecret calls = %d after a refused rotation, want 2", got)
	}
}

// TestRotateKey_SymmetricWriteFailureKeepsOldValue checks that a failed
// write of the new version fails the rotation and leaves the old value.
func TestRotateKey_SymmetricWriteFailureKeepsOldValue(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("seal-rotate-fail", "tenant-a")

	if _, err := b.GenerateSymmetricKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey() error = %v", err)
	}
	before, _ := b.GetSymmetricKey(ctx, attrs)
	oldRaw, _ := before.Raw()

	secrets.SetSetError(errors.New("vault unavailable"))
	if err := b.RotateKey(ctx, attrs); err == nil {
		t.Fatal("RotateKey() succeeded while the secret could not be written")
	}
	secrets.SetSetError(nil)

	after, err := b.GetSymmetricKey(ctx, attrs)
	if err != nil {
		t.Fatalf("GetSymmetricKey() after failed rotation error = %v", err)
	}
	if got, _ := after.Raw(); !bytes.Equal(got, oldRaw) {
		t.Fatal("a failed rotation changed the key")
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
