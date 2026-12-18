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

package ca

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRevokeCert_UnassignedReasonWritesNothing pins that a reason RFC 5280
// §5.3.1 does not assign (7) is refused before the revocation is written,
// so a corrected retry can still revoke.
func TestRevokeCert_UnassignedReasonWritesNothing(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, _ := issueServerKeyedCert(t, ca, "unassigned-reason.example.com")

	for _, reason := range []int{7, -1, 11} {
		err := ca.RevokeCert(ctx, cert, RevokeOptions{Reason: reason, DeleteKeys: true})
		require.ErrorIs(t, err, ErrInvalidRequest, "reason %d", reason)
		revoked, err := ca.IsRevoked(cert.SerialNumber)
		require.NoError(t, err)
		require.False(t, revoked, "no revocation is recorded for reason %d", reason)
		record, err := ca.lookupRevocation(ctx, cert.SerialNumber)
		require.NoError(t, err)
		require.Nil(t, record, "no revocation record is stored for reason %d", reason)
		_, err = ca.certStore.GetCertificate(cert.Subject.CommonName)
		require.NoError(t, err, "the refused revocation deletes nothing")
	}

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise}))
	revoked, err := ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked, "a corrected retry revokes")
}

// TestRevokeCert_KeepsReplacementCertificate: certificate B, issued under
// the same CN after A was deleted from the store, must survive revoking A
// with DeleteKeys: the certificate and key are deleted only while the
// stored serial is A's.
// TestRevokeCert_KeepsReplacementKey: when the revoked certificate's key
// was deleted and a new key generated since under the same attributes, the
// cleanup keeps the new key: it deletes a key only while it is still the
// revoked certificate's.
