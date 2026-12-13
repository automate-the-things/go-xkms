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
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// refusePKCS11NotCompiledIn refuses, during start-up validation and before
// the backend-PIN step, a configuration that enables a PKCS#11 backend this
// binary cannot load: the PIN step would otherwise demand a PIN for a backend
// that can never open.
func (s *Server) refusePKCS11NotCompiledIn() error {
	if s.pkcs11Enabled() {
		return &ErrBackendInit{Backend: "PKCS#11", Err: ErrPKCS11NotCompiledIn}
	}
	// Config.Validate accepts the mode in any case and keeps its spelling.
	if strings.EqualFold(s.config.RNG.Mode, "pkcs11") {
		return &ErrBackendInit{Backend: "RNG PKCS#11", Err: ErrPKCS11NotCompiledIn}
	}
	return nil
}

// initPKCS11Backend refuses an enabled PKCS#11 backend when PKCS#11 support
// is not compiled in: a node configured for a backend it cannot load does not
// start without it.
func (s *Server) initPKCS11Backend() error {
	if s.pkcs11Enabled() {
		return fmt.Errorf("%w", ErrPKCS11NotCompiledIn)
	}
	return nil
}

// defaultPKCS11PINOpener refuses: PKCS#11 is not compiled in.
func (s *Server) defaultPKCS11PINOpener(_ []byte) (types.KeyProvider, error) {
	return nil, fmt.Errorf("server: %w", ErrPKCS11NotCompiledIn)
}

// openPreNodePKCS11Backend opens nothing without PKCS#11 support: a node key
// on key_backend pkcs11 is then refused (clusterca.ErrNodeKeyBackendNotConfigured).
func (s *Server) openPreNodePKCS11Backend() error {
	return nil
}
