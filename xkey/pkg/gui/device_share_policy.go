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

package gui

import (
	"context"
	"time"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/xkey/pkg/config"
)

// deviceSharePolicyFetchTimeout bounds one fetch of the backend's
// device-share policy after a connect.
const deviceSharePolicyFetchTimeout = 30 * time.Second

// refreshDeviceSharePolicyOnConnect starts fetching the connected backend's
// signed device-share policy into the offline cache when client serves one
// (#2628). The fetch runs off the connection's event path. A client that
// serves no policy starts nothing; the pairing decisions then read whatever
// verified statement is cached, and refuse without one when the policy
// section names a backend.
func (a *App) refreshDeviceSharePolicyOnConnect(client xkmssdk.Client) {
	src, ok := client.(config.DeviceSharePolicySource)
	if !ok {
		return
	}
	go a.refreshDeviceSharePolicy(src)
}

// refreshDeviceSharePolicy fetches src's signed statement into the cache
// in the config directory under the policy section's anchor, through
// config.RefreshDeviceSharePolicyCache. A failure leaves the cache as it
// was and is logged.
func (a *App) refreshDeviceSharePolicy(src config.DeviceSharePolicySource) {
	unified, err := config.Load()
	if err != nil {
		a.log.Warn("device-share policy: config unreadable; backend policy not refreshed", "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), deviceSharePolicyFetchTimeout)
	defer cancel()
	if err := config.RefreshDeviceSharePolicyCache(ctx, &unified.Policy, config.ConfigDir(), src); err != nil {
		a.log.Warn("device-share policy: backend policy not refreshed; the cached statement stays in force", "error", err)
	}
}
