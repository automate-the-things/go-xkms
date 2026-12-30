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

//go:build !azurekv

package server

import "github.com/jeremyhahn/go-xkms/pkg/xkms"

// initAzureKVBackend refuses an enabled Azure Key Vault backend with
// *xkms.FeatureNotCompiledError: Azure Key Vault support is not compiled in, and a
// node does not start without a backend it is configured for.
func (s *Server) initAzureKVBackend() error {
	if s.config.Backends.AzureKV == nil || !s.config.Backends.AzureKV.Enabled {
		return nil
	}
	_, err := xkms.RequireBackend(xkms.BackendAzureKV)
	return err
}
