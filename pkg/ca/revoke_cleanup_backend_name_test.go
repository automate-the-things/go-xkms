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

// TestRevokeCert_KeepsKeyNamedWithAndWithoutBackend: a software key is
// addressed by its key identifier, which leaves out the backend name, so
// attributes with an empty backend and with the default backend named
// explicitly open one key. A certificate issued under either is a user of
// that key, and revoking the other with DeleteKeys keeps it.
func TestRevokeCert_KeepsKeyNamedWithAndWithoutBackend(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "backend-name.example.com"
	certA := issueWithKeyAttrs(t, ca, "backend-default.example.com", sharedKeyAttrs(keyCN))
	named := sharedKeyAttrs(keyCN)
	named.Backend = "software"
	certB := issueWithKeyAttrs(t, ca, "backend-named.example.com", named)
	require.True(t, samePublicKey(certA.PublicKey, certB.PublicKey), "both attributes open the one key")

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	requireReplacementIntact(t, ca, certB, named)
}
