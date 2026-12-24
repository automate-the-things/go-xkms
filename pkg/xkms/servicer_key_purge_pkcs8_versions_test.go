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

package xkms

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// A purge that stops after one version's key blob is gone, with its
// delete-intent marker left, still finds the other version live on the next
// tick. That tick purges the live version and the policy; the marker of the
// version the first tick stopped on goes with them, not after the policy.
func TestPurgeDueKeys_MultiVersionInterruptionLeavesNoMarker(t *testing.T) {
	guardModes(t, func(t *testing.T, guarded bool) {
		svc, faults, inner := purgeFaultService(t, "deleting/", guarded)
		const cn = "multi-version"
		storeExportableRSAKey(t, svc, "acme", cn)
		_, err := svc.RotateKey(identityCtx("acme"), &transport.RotateKeyRequest{Backend: "software", KeyID: cn})
		require.NoError(t, err)
		require.NoError(t, svc.DeleteKey(identityCtx("acme"), "software", cn))

		faults.armed.Store(true)
		require.Error(t, purgeTick(svc), "the interrupted backend delete is reported")
		faults.armed.Store(false)
		left := storedPathsOf(t, inner, cn)
		require.True(t, hasPathUnder(left, "deleting/"), "a version's marker is left: %v", left)
		require.True(t, hasPathUnder(left, "keys/"), "a version is still live: %v", left)

		requirePurgeFinished(t, svc, inner, cn)
	})
}
