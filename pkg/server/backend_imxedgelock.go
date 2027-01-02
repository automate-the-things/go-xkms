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
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/backend/imxedgelock"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// initIMXEdgeLockBackend opens the i.MX EdgeLock backend when the
// configuration names it, and returns the error of imxedgelock.New:
// ErrDeviceUnsupported while no driver is in the binary. Until the backend has
// its own configuration block, default_backend is the one key that names it.
func (s *Server) initIMXEdgeLockBackend() error {
	name := strings.TrimSpace(string(s.config.Default))
	if !strings.EqualFold(name, string(types.BackendTypeIMXEdgeLock)) {
		return nil
	}
	_, err := imxedgelock.New(&imxedgelock.Config{})
	return err
}
