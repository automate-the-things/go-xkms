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

// A valid certificate quarantined between the read of the quarantined
// certificates and the read of the withdrawals is not reported as a
// certificate that does not parse: the reads are made again and the
// quarantined certificate is returned.
func TestCertificatesByPurpose_QuarantineDuringTheReadIsNotCorrupt(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	root := generateTestCert(t, "Valid Root")
	fingerprint := Fingerprint(root)
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))

	store.certificatesRead = func() {
		store.certificatesRead = nil
		_, err := other.SetPurpose(ctx, fingerprint, PurposeSynced)
		require.NoError(t, err)
	}
	certs, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err, "a valid certificate quarantined during the read was reported corrupt")
	assert.Contains(t, fingerprints(certs), fingerprint)
}
