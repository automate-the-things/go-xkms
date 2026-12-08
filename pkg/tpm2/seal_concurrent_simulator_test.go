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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Concurrent seal operations that share one *types.KeyAttributes must not
// race on it: the copy taken before the seal mutex and the write-back after
// it are serialised (run with -race).
func TestSealer_SealUnseal_SharedKeyAttributes(t *testing.T) {
	h := newSimHarness(t, nil)
	ctx := context.Background()

	const workers = 2
	const rounds = 3
	shared := sealedKeyAttrs(t, h, "shared-seal-attrs", false, mustPassword(t, []byte("object-password")))

	// One secret for every worker: the sealed blob is stored under the
	// shared CN, so the last Seal wins and each Unseal must still return it.
	plaintext := []byte("shared-attrs-secret")
	errCh := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Go(func() {
			for r := 0; r < rounds; r++ {
				sealed, err := h.TPM.Seal(ctx, plaintext, &types.SealOptions{KeyAttributes: shared})
				if err != nil {
					errCh <- fmt.Errorf("worker %d round %d: Seal: %w", w, r, err)
					return
				}
				got, err := h.TPM.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: shared})
				if err != nil {
					errCh <- fmt.Errorf("worker %d round %d: Unseal: %w", w, r, err)
					return
				}
				if string(got) != string(plaintext) {
					errCh <- fmt.Errorf("worker %d round %d: Unseal returned another secret", w, r)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
}
