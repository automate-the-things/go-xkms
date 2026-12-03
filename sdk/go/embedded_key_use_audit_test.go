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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func embeddedKeyUseEvents(rec *audittest.Recorder) []*audit.Event {
	var out []*audit.Event
	for _, ev := range rec.Events() {
		if ev.Action == pkgxkms.KeyUseAuditAction {
			out = append(out, ev)
		}
	}
	return out
}

// TestEmbeddedKeyUseAudit_ActorIsTheLocalService proves a key use through
// the embedded client, which carries no network identity, is audited with
// the explicit local service principal rather than an empty actor.
func TestEmbeddedKeyUseAudit_ActorIsTheLocalService(t *testing.T) {
	rec := &audittest.Recorder{}
	client, err := NewEmbeddedClient(EmbeddedServiceConfig{KeyDir: t.TempDir(), KeyUseAudit: rec})
	if err != nil {
		t.Fatalf("NewEmbeddedClient: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := context.Background()
	if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "embedded-signer", Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := client.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "embedded-signer", Data: []byte("data")}); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	events := embeddedKeyUseEvents(rec)
	if len(events) != 1 {
		t.Fatalf("key-use events = %d, want 1", len(events))
	}
	if events[0].Subject != auth.LocalServiceSubject {
		t.Errorf("actor = %q, want %q", events[0].Subject, auth.LocalServiceSubject)
	}
	if events[0].Details["version"] != "1" {
		t.Errorf("version = %q, want 1", events[0].Details["version"])
	}
}

// TestEmbeddedKeyUseAudit_CallerIdentityIsKept proves a caller identity the
// host bound is the actor; the local principal only fills an absent one.
func TestEmbeddedKeyUseAudit_CallerIdentityIsKept(t *testing.T) {
	rec := &audittest.Recorder{}
	client, err := NewEmbeddedClient(EmbeddedServiceConfig{KeyDir: t.TempDir(), KeyUseAudit: rec})
	if err != nil {
		t.Fatalf("NewEmbeddedClient: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice"})
	if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "embedded-signer", Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := client.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "embedded-signer", Data: []byte("data")}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	events := embeddedKeyUseEvents(rec)
	if len(events) != 1 || events[0].Subject != "alice" {
		t.Fatalf("events = %+v, want one with actor alice", events)
	}
}
