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
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// noProviderBackend is a backend whose key provider is nil.
type noProviderBackend struct{ Backend }

func (noProviderBackend) KeyProvider() types.KeyProvider { return nil }

// A nil backend is refused at registration, and a backend whose key
// provider is nil declares nothing: anonymous discovery, ListBackends and
// GetBackend neither panic nor leave the service's read lock held
// (finding 9 of the round-16 review).
func TestDiscoveryToleratesBackendWithoutKeyProvider(t *testing.T) {
	if _, err := NewService(&ServiceConfig{
		Backends:       map[string]Backend{"software": newMockKeyStore("software"), "broken": nil},
		DefaultBackend: "software",
	}); !errors.Is(err, ErrNilBackend) {
		t.Fatalf("NewService with a nil backend = %v, want ErrNilBackend", err)
	}

	svc, err := NewService(&ServiceConfig{
		Backends: map[string]Backend{
			"software": newMockKeyStore("software"),
			"broken":   noProviderBackend{Backend: newMockKeyStore("broken")},
		},
		DefaultBackend: "software",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	if _, err := svc.Algorithms(ctx); err != nil {
		t.Fatalf("Algorithms: %v", err)
	}
	infos, err := svc.ListBackends(ctx)
	if err != nil {
		t.Fatalf("ListBackends: %v", err)
	}
	for _, info := range infos {
		if info.ID == "broken" {
			t.Fatalf("ListBackends listed the backend without a key provider")
		}
	}
	if _, err := svc.GetBackend(ctx, "broken"); !errors.Is(err, ErrBackendNotFound) {
		t.Fatalf("GetBackend(broken) = %v, want ErrBackendNotFound", err)
	}

	// The read lock was released on every exit: a registry write proceeds.
	locked := make(chan struct{})
	go func() {
		svc.mu.Lock()
		registered := len(svc.backends)
		svc.mu.Unlock()
		if registered == 2 {
			close(locked)
		}
	}()
	select {
	case <-locked:
	case <-time.After(5 * time.Second):
		t.Fatal("the service lock is still held after discovery")
	}
}

// RegisterServiceBackend refuses a nil backend.
func TestRegisterServiceBackendRefusesNil(t *testing.T) {
	setupService(t)
	if err := RegisterServiceBackend("broken", nil); !errors.Is(err, ErrNilBackend) {
		t.Fatalf("RegisterServiceBackend(nil) = %v, want ErrNilBackend", err)
	}
}
