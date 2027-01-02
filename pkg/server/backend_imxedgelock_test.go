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

//go:build imx_edgelock

package server

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/imxedgelock"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func newServerForIMXEdgeLock(defaultBackend string) *Server {
	return &Server{
		config:       &config.Config{Default: config.DefaultConfig(defaultBackend)},
		backends:     make(map[string]xkms.Backend),
		keyProviders: make(map[string]types.KeyProvider),
		logger:       slog.Default(),
	}
}

// TestInitIMXEdgeLockBackend_RefusesNamedWithoutDriver proves a binary built
// with -tags imx_edgelock but without a driver refuses a configuration that
// names the i.MX EdgeLock backend, and registers nothing under its name.
func TestInitIMXEdgeLockBackend_RefusesNamedWithoutDriver(t *testing.T) {
	for _, name := range []string{"imxedgelock", "IMXEdgeLock", " imxedgelock "} {
		s := newServerForIMXEdgeLock(name)
		if err := s.initIMXEdgeLockBackend(); !errors.Is(err, imxedgelock.ErrDeviceUnsupported) {
			t.Fatalf("default_backend %q: initIMXEdgeLockBackend() = %v, want errors.Is ErrDeviceUnsupported", name, err)
		}
		if len(s.keyProviders) != 0 || len(s.backends) != 0 {
			t.Fatalf("default_backend %q: a backend was registered", name)
		}
	}
}

// TestNew_RefusesIMXEdgeLockBeforeStorage proves the tag alone does not make
// the backend usable: the check New makes before it opens storage returns the
// *xkms.FeatureNotCompiledError of the backend, and New fails with it.
func TestNew_RefusesIMXEdgeLockBeforeStorage(t *testing.T) {
	want := xkms.FeatureNotCompiledError{Feature: "imxedgelock", Toggle: "WITH_IMX_EDGELOCK", Tag: "imx_edgelock"}
	requireRefusal := func(what string, err error) {
		t.Helper()
		var refusal *xkms.FeatureNotCompiledError
		if !errors.As(err, &refusal) {
			t.Fatalf("%s = %v, want a *xkms.FeatureNotCompiledError", what, err)
		}
		if *refusal != want {
			t.Fatalf("%s = %+v, want %+v", what, *refusal, want)
		}
	}

	for _, name := range []string{"imxedgelock", "IMXEdgeLock", " imxedgelock "} {
		cfg := createMinimalConfig(t)
		cfg.Default = config.DefaultConfig(name)
		requireRefusal("refuseBackendsNotCompiledIn with default_backend "+name, refuseBackendsNotCompiledIn(cfg))
		_, err := newServerWithCleanup(t, cfg)
		requireRefusal("New with default_backend "+name, err)
	}
}

// TestInitIMXEdgeLockBackend_IgnoresOthers proves only a configuration that
// names the backend is refused.
func TestInitIMXEdgeLockBackend_IgnoresOthers(t *testing.T) {
	for _, name := range []string{"", "software", "pkcs11", "tpm2"} {
		if err := newServerForIMXEdgeLock(name).initIMXEdgeLockBackend(); err != nil {
			t.Fatalf("default_backend %q: initIMXEdgeLockBackend() = %v, want nil", name, err)
		}
	}
}
