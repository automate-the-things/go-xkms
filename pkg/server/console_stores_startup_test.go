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

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// The web console's Signing Keys and Trust Roots screens read stores the
// daemon's own composition (New, then composedStores) must install: without
// them the signing-key routes answer ErrNotConfigured and the console hides
// Trust Roots.
func TestNew_WiresConsoleAttestationAndTrustRootStores(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, err := New(qrdbBarrierConfig(t))
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	svc := server.xkmsService
	require.NotNil(t, svc.TrustRootStore(), "xkmsd must wire the trust-root store into the service")
	require.Same(t, server.trustRoots, svc.TrustRootStore())
	require.NotNil(t, svc.AttestationAppraiser(), "xkmsd must install the appraiser")

	// RBAC is the route gate's concern; this test exercises the store wiring.
	svc.SetAuthorizer(nil)
	resp, err := svc.ListSigningKeyBindings(releasesigningtest.Context(releasesigningtest.Tenant))
	require.NoError(t, err)
	require.NotNil(t, resp)
}
