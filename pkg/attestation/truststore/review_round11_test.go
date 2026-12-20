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

package truststore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An import into PurposeSynced of a root only a held list carries is
// refused as a root already present: the import permission never
// quarantines, and so never withdraws, an anchor a signed list grants.
func TestImport_ListHeldRootIsNotQuarantinedByAnImport(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Listed Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)

	err = store.Add(ctx, root, purposeOpts(PurposeSynced))
	require.ErrorIs(t, err, ErrCertificateExists, "an import quarantined a root a signed list carries")

	anchors, err := store.GetByPurpose(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(anchors), Fingerprint(root), "the list's root stopped anchoring after a refused import")
	quarantined, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(quarantined), Fingerprint(root))
}

// An anchor read never returns a root from a list grant read before a newer
// list dropped the root and its quarantine record was removed: the root was
// quarantined before the update and absent after it, so no state of the
// store ever anchored it.
func TestGetByPurpose_OldListGrantWithLaterQuarantineRemovalIsNotReturned(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Quarantined Listed Root")
	successor := generateTestCert(t, "Successor Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)
	_, err = store.SetPurpose(ctx, Fingerprint(root), PurposeSynced)
	require.NoError(t, err)

	store.anchorsRead = func() {
		store.anchorsRead = nil
		_, err := other.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 2, successor))
		require.NoError(t, err)
		require.NoError(t, other.Delete(ctx, Fingerprint(root)))
	}
	anchors, err := store.GetByPurpose(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(anchors), Fingerprint(root), "an old list grant was combined with a later quarantine removal")
	assert.Equal(t, []string{Fingerprint(successor)}, fingerprints(anchors))
}
