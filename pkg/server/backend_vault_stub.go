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

//go:build !vault

package server

import "github.com/jeremyhahn/go-xkms/pkg/xkms"

// initVaultBackend refuses an enabled Vault backend with
// *xkms.FeatureNotCompiledError: Vault support is not compiled in, and a
// node does not start without a backend it is configured for.
func (s *Server) initVaultBackend() error {
	if s.config.Backends.Vault == nil || !s.config.Backends.Vault.Enabled {
		return nil
	}
	_, err := xkms.RequireBackend(xkms.BackendVault)
	return err
}
