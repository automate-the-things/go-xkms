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

package xkms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestDecryptBatch_FailedBatchWipesOpenedPlaintexts proves a batch that
// fails after its earlier items were opened returns no plaintext and leaves
// none of the opened plaintexts in memory. The test encrypter returns each
// plaintext as a view of the item's ciphertext buffer, so the buffer shows
// whether the batch wiped it.
func TestDecryptBatch_FailedBatchWipesOpenedPlaintexts(t *testing.T) {
	symStore, symKP := setupBoostSymService(t)
	svc, err := Get()
	require.NoError(t, err)
	boostGenSymKey(t, symStore, symKP, &types.KeyAttributes{
		CN:                 "batch-wipe",
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		KeyType:            types.KeyTypeSecret,
	})
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})

	first := []byte("enc:first-plaintext")
	second := []byte("enc:second-plaintext")
	resp, err := svc.DecryptBatch(context.Background(), &transport.DecryptBatchRequest{
		Backend: "sym-backend",
		KeyID:   "batch-wipe",
		Items:   []transport.DecryptBatchItem{{Ciphertext: first}, {Ciphertext: second}},
	})
	require.Error(t, err)
	require.Nil(t, resp, "a failed batch returns no plaintext")
	assertWiped(t, first[4:], "the first item's plaintext of a failed batch")
	assertWiped(t, second[4:], "the second item's plaintext of a failed batch")
}
