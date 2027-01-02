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

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	acmeentities "github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmestorage "github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// TestStartACMEServer_WithoutBarrierRefusesBindings proves that xkmsd without
// a barrier serves ACME and warns, and that its storage factory neither
// stores an external account binding nor opens the MAC key of one, in the
// shared store and in a tenant's.
func TestStartACMEServer_WithoutBarrierRefusesBindings(t *testing.T) {
	srv, _ := newEmbeddedQRDBServerWithCA(t)
	if srv.BarrierRegistry() != nil {
		t.Fatal("fixture setup: the server has a barrier, want none")
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))

	as, err := startACMEServer(srv, &config.Config{ACME: acmeSuccessConfig(t)}, logger)
	if err != nil {
		t.Fatalf("startACMEServer: %v", err)
	}
	shutdown := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return as.Shutdown(ctx)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			if err := shutdown(); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
		}
	})

	tenants, ok := as.StorageFactory().(interface {
		ForTenant(tenantID string) (acmestorage.Factory, error)
	})
	if !ok {
		t.Fatalf("storage factory %T is not tenant-aware", as.StorageFactory())
	}
	tenantStore, err := tenants.ForTenant("tenant-a")
	if err != nil {
		t.Fatalf("ForTenant: %v", err)
	}

	for _, tc := range []struct {
		name     string
		tenantID string
		store    acmestorage.Factory
	}{
		{name: "shared store", store: as.StorageFactory()},
		{name: "tenant store", tenantID: "tenant-a", store: tenantStore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bindings, err := tc.store.ExternalAccountBindingDAO()
			if err != nil {
				t.Fatalf("ExternalAccountBindingDAO: %v", err)
			}
			binding := &acmeentities.ExternalAccountBinding{
				ID: "kid-1", TenantID: tc.tenantID, MACKey: "bWFjLWtleQ", MACAlgorithm: "HS256",
				Status: acmeentities.EABStatusActive,
			}
			if err := bindings.Save(t.Context(), binding); !errors.Is(err, acmeobjstore.ErrNoBindingKeySealer) {
				t.Fatalf("Save = %v, want ErrNoBindingKeySealer", err)
			}
			if stored, err := bindings.Get(t.Context(), binding.EntityID()); err == nil {
				t.Fatalf("the refused binding was stored: %+v", stored)
			}

			opener, ok := bindings.(acmestorage.BindingKeyOpener)
			if !ok {
				t.Fatalf("binding DAO %T does not open MAC keys", bindings)
			}
			key, err := opener.OpenMACKey(t.Context(), &acmeentities.ExternalAccountBinding{
				ID: "kid-2", TenantID: tc.tenantID, SealedMACKey: []byte("sealed elsewhere"),
			})
			if !errors.Is(err, acmeobjstore.ErrNoBindingKeySealer) || key != "" {
				t.Fatalf("OpenMACKey = %q, %v; want no key and ErrNoBindingKeySealer", key, err)
			}
		})
	}

	// The log is read once the server no longer writes to it.
	stopped = true
	if err := shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !strings.Contains(logs.String(), "ACME external account bindings are unavailable") {
		t.Errorf("no warning that bindings are unavailable, got log:\n%s", logs.String())
	}
}
