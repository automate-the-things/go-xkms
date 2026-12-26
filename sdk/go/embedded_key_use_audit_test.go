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
// the embedded client by an identity that names no subject is audited with
// the explicit local service principal rather than an empty actor.
func TestEmbeddedKeyUseAudit_ActorIsTheLocalService(t *testing.T) {
	rec := &audittest.Recorder{}
	client, err := NewEmbeddedClient(EmbeddedServiceConfig{KeyDir: t.TempDir(), KeyUseAudit: rec})
	if err != nil {
		t.Fatalf("NewEmbeddedClient: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{})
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

// TestEmbeddedKeyUseAudit_ServicerActorIsTheLocalService proves a key use
// made straight on the servicer NewEmbeddedService returns, with no
// transport in between, by an identity that names no subject is audited under
// the local service principal too.
func TestEmbeddedKeyUseAudit_ServicerActorIsTheLocalService(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir(), KeyUseAudit: rec})
	if err != nil {
		t.Fatalf("NewEmbeddedService: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{})
	if _, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "embedded-signer", Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "embedded-signer", Data: []byte("data")}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	events := embeddedKeyUseEvents(rec)
	if len(events) != 1 {
		t.Fatalf("key-use events = %d, want 1", len(events))
	}
	if events[0].Subject != auth.LocalServiceSubject {
		t.Errorf("actor = %q, want %q", events[0].Subject, auth.LocalServiceSubject)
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

// TestEmbeddedKeyUseAudit_NoSinkFailsClosed proves an embedded service built
// without a host key-use audit sink is not given a private one: a key use
// fails closed instead of running audited to a sink the host cannot read.
func TestEmbeddedKeyUseAudit_NoSinkFailsClosed(t *testing.T) {
	client, err := NewEmbeddedClient(EmbeddedServiceConfig{KeyDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewEmbeddedClient: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{})
	if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "embedded-signer", Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	resp, err := client.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "embedded-signer", Data: []byte("data")})
	if !errors.Is(err, pkgxkms.ErrKeyUseAuditNotConfigured) {
		t.Fatalf("Sign error = %v, want ErrKeyUseAuditNotConfigured", err)
	}
	if resp != nil {
		t.Errorf("Sign returned a response without an audit sink")
	}
}

// TestEmbeddedKeyUseAudit_ConcurrentFirstUseHasTheSink proves the embedded
// singleton is never published without the host's sink: a caller that picks
// it up the moment it appears gets a service whose key uses are audited, not
// one that fails closed with ErrKeyUseAuditNotConfigured.
func TestEmbeddedKeyUseAudit_ConcurrentFirstUseHasTheSink(t *testing.T) {
	dir := t.TempDir()
	rec := &audittest.Recorder{}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: dir, KeyUseAudit: rec})
	if err != nil {
		t.Fatalf("NewEmbeddedService: %v", err)
	}
	t.Cleanup(pkgxkms.Reset)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{})
	if _, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "embedded-signer", Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Another goroutine's first use lands the moment the singleton is
	// published, before NewEmbeddedService returns.
	var firstErr error
	called := false
	embeddedPublished = func() {
		called = true
		s, err := pkgxkms.Get()
		if err != nil {
			firstErr = err
			return
		}
		_, firstErr = s.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "embedded-signer", Data: []byte("data")})
	}
	t.Cleanup(func() { embeddedPublished = func() {} })
	if _, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: dir, KeyUseAudit: rec}); err != nil {
		t.Fatalf("NewEmbeddedService: %v", err)
	}
	if !called {
		t.Fatal("the publication hook did not run")
	}
	if firstErr != nil {
		t.Fatalf("first use of the published singleton: %v", firstErr)
	}
}
