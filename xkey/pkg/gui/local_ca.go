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

package gui

import (
	"context"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// localCACommonName is the subject common name of the GUI's local root CA.
const localCACommonName = "xKey Local CA"

// initLocalCA attaches the local trusted CA kept in the barrier store and serves it while no server is connected.
func (a *App) initLocalCA(svc *xkmssdk.XKMSService, barrierBackend xkmssdk.StorageBackend, localClient xkmssdk.Client) {
	if barrierBackend == nil {
		return
	}
	root, err := xkmssdk.NewLocalTrustedCA(context.Background(), barrierBackend, localCACommonName)
	if err != nil {
		a.log.Warn("failed to open the local CA", "error", err)
		return
	}
	if err := xkmssdk.SetServiceCA(svc, root); err != nil {
		a.log.Warn("failed to attach the local CA", "error", err)
		return
	}
	a.localCAClient = localClient
	// With no connection service, or no connected server, the local CA
	// serves: that is the fallback this CA exists for.
	if a.caService != nil && (a.connectionService == nil || a.connectionService.GetClient() == nil) {
		a.caService.SetClient(localClient)
	}
}
