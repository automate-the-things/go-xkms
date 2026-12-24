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

//go:build !imx_edgelock

package server

import (
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func newStubServerForIMXEdgeLock(defaultBackend string) *Server {
	return &Server{
		config:       &config.Config{Default: config.DefaultConfig(defaultBackend)},
		backends:     make(map[string]xkms.Backend),
		keyProviders: make(map[string]types.KeyProvider),
		logger:       slog.Default(),
	}
}

// TestInitIMXEdgeLockBackendStub_RefusesNamed proves a binary built without
// -tags imx_edgelock refuses a configuration that names the i.MX EdgeLock
// backend, with the server's typed missing-backend error naming the tag, and
// registers nothing under its name.
func TestInitIMXEdgeLockBackendStub_RefusesNamed(t *testing.T) {
	for _, name := range []string{"imxedgelock", "IMXEdgeLock", " imxedgelock "} {
		s := newStubServerForIMXEdgeLock(name)
		err := s.initIMXEdgeLockBackend()
		if !errors.Is(err, ErrBackendNotCompiled) {
			t.Fatalf("default_backend %q: initIMXEdgeLockBackend() = %v, want errors.Is ErrBackendNotCompiled", name, err)
		}
		var nc *ErrNotCompiledIn
		if !errors.As(err, &nc) {
			t.Fatalf("default_backend %q: initIMXEdgeLockBackend() = %v, want a *ErrNotCompiledIn", name, err)
		}
		if nc.Backend != "i.MX EdgeLock" || nc.Tag != "imx_edgelock" {
			t.Fatalf("default_backend %q: names backend %q tag %q, want i.MX EdgeLock and imx_edgelock", name, nc.Backend, nc.Tag)
		}
		if !strings.Contains(err.Error(), "imx_edgelock") {
			t.Fatalf("default_backend %q: error %q does not name the tag", name, err)
		}
		if len(s.keyProviders) != 0 || len(s.backends) != 0 {
			t.Fatalf("default_backend %q: a backend was registered", name)
		}
	}
}

// TestInitIMXEdgeLockBackendStub_IgnoresOthers proves the stub refuses only a
// configuration that names the backend.
func TestInitIMXEdgeLockBackendStub_IgnoresOthers(t *testing.T) {
	for _, name := range []string{"", "software", "pkcs11", "tpm2"} {
		if err := newStubServerForIMXEdgeLock(name).initIMXEdgeLockBackend(); err != nil {
			t.Fatalf("default_backend %q: initIMXEdgeLockBackend() = %v, want nil", name, err)
		}
	}
}
