// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package tenantca

import (
	"context"
	"sync"
)

// StatusFunc reports whether a tenant is active in the authority that owns
// its operational status (in xkmsd, go-qrdb's tenant service).
type StatusFunc func(ctx context.Context, tenantID string) (active bool, err error)

var (
	statusMu        sync.RWMutex
	statusInstaller func(target any, fn StatusFunc) bool
)

// RegisterStatusInstaller records how the ACME handlers give a service its
// tenant status check. The handlers package calls it once, at init: the
// check is in-module wiring, never a field of their public Params.
func RegisterStatusInstaller(install func(target any, fn StatusFunc) bool) {
	statusMu.Lock()
	defer statusMu.Unlock()
	statusInstaller = install
}

// InstallStatus gives target, an ACME REST service, the tenant status check
// fn, before the service serves. It reports whether target took it.
func InstallStatus(target any, fn StatusFunc) bool {
	statusMu.RLock()
	install := statusInstaller
	statusMu.RUnlock()
	return install != nil && fn != nil && install(target, fn)
}
