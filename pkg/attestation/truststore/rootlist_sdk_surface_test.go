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

package truststore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// purposePositioner is the per-purpose list position read sdk/go callers
// reach through its DAOStore alias (sdk/go/truststore.go).
type purposePositioner interface {
	RootListPosition(ctx context.Context, purpose CertPurpose) (RootListPosition, bool, error)
}

// The per-purpose list position read stays on DAOStore under the name
// sdk/go callers use, and answers the list a purpose holds.
func TestDAOStore_RootListPositionStaysOnTheSDKSurface(t *testing.T) {
	store := newTestDAOTrustStore(t)
	var reader any = store
	positioner, ok := reader.(purposePositioner)
	require.True(t, ok, "DAOStore no longer answers RootListPosition(ctx, purpose)")
	_, held, err := positioner.RootListPosition(context.Background(), PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.False(t, held, "an empty store reported a held list")
}
