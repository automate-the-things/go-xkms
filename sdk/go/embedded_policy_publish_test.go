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
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestEmbeddedKeyUse_FirstUseOfARevokedKeyIsRefused proves the key-policy
// store is in place before the singleton is published: another goroutine's
// use the moment it is visible is refused for a revoked key, never admitted
// because no policy store was set yet.
func TestEmbeddedKeyUse_FirstUseOfARevokedKeyIsRefused(t *testing.T) {
	dir := t.TempDir()
	rec := &audittest.Recorder{}
	policies, err := NewKeyPolicyStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("NewKeyPolicyStore: %v", err)
	}
	cfg := EmbeddedServiceConfig{KeyDir: dir, KeyUseAudit: rec, KeyPolicies: policies}
	svc, err := NewEmbeddedService(cfg)
	if err != nil {
		t.Fatalf("NewEmbeddedService: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{})
	if _, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "embedded-revoked", Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "embedded-revoked", Reason: "compromised"}); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}

	var firstErr error
	called := false
	embeddedPublished = func() {
		called = true
		s, err := pkgxkms.Get()
		if err != nil {
			firstErr = err
			return
		}
		_, firstErr = s.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "embedded-revoked", Data: []byte("data")})
	}
	t.Cleanup(func() { embeddedPublished = func() {} })
	if _, err := NewEmbeddedService(cfg); err != nil {
		t.Fatalf("NewEmbeddedService: %v", err)
	}
	if !called {
		t.Fatal("the publication hook did not run")
	}
	var unavailable *keypolicy.KeyUnavailableError
	if !errors.As(firstErr, &unavailable) {
		t.Fatalf("first use of a revoked key = %v, want a refusal", firstErr)
	}
}
