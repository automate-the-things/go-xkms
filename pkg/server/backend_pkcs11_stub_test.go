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
// requirePKCS11NotCompiledIn fails t unless err is the server's typed
// missing-backend error for PKCS#11: errors.Is matches ErrBackendNotCompiled
// and errors.As finds *ErrNotCompiledIn naming the backend and the tag.
func requirePKCS11NotCompiledIn(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrBackendNotCompiled) {
		t.Fatalf("%s = %v, want errors.Is ErrBackendNotCompiled", what, err)
	}
	var nc *ErrNotCompiledIn
	if !errors.As(err, &nc) {
		t.Fatalf("%s = %v, want a *ErrNotCompiledIn", what, err)
	}
	if nc.Backend != "PKCS#11" || nc.Tag != "pkcs11" {
		t.Fatalf("%s names backend %q tag %q, want PKCS#11 and pkcs11", what, nc.Backend, nc.Tag)
	}
}

func TestInitPKCS11BackendStub_RefusesEnabled(t *testing.T) {
	s := newStubServerForPKCS11(&config.PKCS11Config{Enabled: true, Library: "/nonexistent/lib.so"})
	err := s.initPKCS11Backend()
	requirePKCS11NotCompiledIn(t, "initPKCS11Backend()", err)
	wrapped := &ErrBackendInit{Backend: "PKCS#11", Err: err}
	if got, want := wrapped.Error(), "failed to initialize PKCS#11 backend: server: backend not compiled in: PKCS#11 (use -tags pkcs11)"; got != want {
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

// TestRefusePKCS11NotCompiledIn_Stub proves a binary built without -tags
// pkcs11 refuses an enabled backends.pkcs11 or rng.mode pkcs11 with the one
// server's typed missing-backend error, before any backend-PIN step, and passes a configuration
// that enables neither.
func TestRefusePKCS11NotCompiledIn_Stub(t *testing.T) {
	enabled := newStubServerForPKCS11(&config.PKCS11Config{Enabled: true})
	requirePKCS11NotCompiledIn(t, "backends.pkcs11 enabled: refusePKCS11NotCompiledIn()", enabled.refusePKCS11NotCompiledIn())

	for _, mode := range []string{"pkcs11", "PKCS11", "Pkcs11"} {
		rng := newStubServerForPKCS11(nil)
		rng.config.RNG.Mode = mode
		requirePKCS11NotCompiledIn(t, "rng.mode "+mode+": refusePKCS11NotCompiledIn()", rng.refusePKCS11NotCompiledIn())

		fallback := newStubServerForPKCS11(nil)
		fallback.config.RNG.Mode = "software"
		fallback.config.RNG.FallbackMode = mode
		requirePKCS11NotCompiledIn(t, "rng.fallback_mode "+mode+": refusePKCS11NotCompiledIn()", fallback.refusePKCS11NotCompiledIn())
	}

	for _, s := range []*Server{
		newStubServerForPKCS11(nil),
		newStubServerForPKCS11(&config.PKCS11Config{Enabled: false}),
	} {
		if err := s.refusePKCS11NotCompiledIn(); err != nil {
			t.Fatalf("refusePKCS11NotCompiledIn() = %v, want nil", err)
		}
	}

	_, err := enabled.defaultPKCS11PINOpener(nil)
	requirePKCS11NotCompiledIn(t, "defaultPKCS11PINOpener()", err)
}

// configurePINPolicyPKCS11 gives cfg a PKCS#11 PIN the backend-PIN policy
// acts on. A build without pkcs11 refuses an enabled backends.pkcs11 before
// the PIN step, so the PIN sits on the auto-mode PKCS#11 RNG, which this
// build does not refuse.
func configurePINPolicyPKCS11(cfg *config.Config, pin *types.SecretValue) {
	cfg.RNG.Mode = "auto"
	cfg.RNG.PKCS11 = &config.RNGPKCS11Config{PINRequired: true, PIN: pin}
}
