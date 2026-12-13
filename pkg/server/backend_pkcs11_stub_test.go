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

//go:build !pkcs11

package server

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func newStubServerForPKCS11(pkcs11Cfg *config.PKCS11Config) *Server {
	return &Server{
		config: &config.Config{
			Backends: config.BackendsConfig{PKCS11: pkcs11Cfg},
		},
		backends:     make(map[string]xkms.Backend),
		keyProviders: make(map[string]types.KeyProvider),
		logger:       slog.Default(),
	}
}

// TestInitPKCS11BackendStub_RefusesEnabled proves a binary built without
// -tags pkcs11 refuses a configuration that enables the PKCS#11 backend,
// naming the tag, and registers no pkcs11 backend.
func TestInitPKCS11BackendStub_RefusesEnabled(t *testing.T) {
	s := newStubServerForPKCS11(&config.PKCS11Config{Enabled: true, Library: "/nonexistent/lib.so"})
	err := s.initPKCS11Backend()
	if !errors.Is(err, errPKCS11NotCompiledIn) {
		t.Fatalf("initPKCS11Backend() = %v, want %v", err, errPKCS11NotCompiledIn)
	}
	wrapped := &ErrBackendInit{Backend: "PKCS#11", Err: err}
	if got, want := wrapped.Error(), "failed to initialize PKCS#11 backend: PKCS#11 backend enabled in config but not compiled in (use -tags pkcs11)"; got != want {
		t.Fatalf("refusal = %q, want %q", got, want)
	}
	if _, ok := s.backends["pkcs11"]; ok {
		t.Fatal("a refused pkcs11 backend was registered")
	}
}

// TestInitPKCS11BackendStub_DisabledOrAbsent proves the stub accepts a
// configuration that leaves PKCS#11 out or disabled.
func TestInitPKCS11BackendStub_DisabledOrAbsent(t *testing.T) {
	for name, cfg := range map[string]*config.PKCS11Config{
		"absent":   nil,
		"disabled": {Enabled: false, Library: "/nonexistent/lib.so"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := newStubServerForPKCS11(cfg).initPKCS11Backend(); err != nil {
				t.Fatalf("initPKCS11Backend() = %v, want nil", err)
			}
		})
	}
}
