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
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Seal operations that share one *types.KeyAttributes must not race in
// lockSeal: the snapshot copied before the seal mutex and the write-back
// after it are serialised against each other (run with -race), and the
// write-back leaves the caller's own password and parent in place.
func TestSealer_LockSeal_SharedKeyAttributesCopyAndWriteBack(t *testing.T) {
	tpm := &TPM2{}

	password := mustPassword(t, []byte("object-password"))
	parentPassword := mustPassword(t, []byte("parent-password"))
	parent := &types.KeyAttributes{CN: "shared-parent", Password: parentPassword}
	shared := &types.KeyAttributes{CN: "shared-seal-attrs", Password: password, Parent: parent}

	const workers = 4
	const rounds = 50
	errCh := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Go(func() {
			for r := 0; r < rounds; r++ {
				local, release, err := tpm.lockSeal(shared)
				if err != nil {
					errCh <- err
					return
				}
				if local == shared || local.Parent == parent {
					errCh <- assert.AnError
				}
				release()
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err, "lockSeal must work on its own copy")
	}

	assert.Same(t, password, shared.Password, "the write-back keeps the caller's password")
	assert.Same(t, parent, shared.Parent, "the write-back keeps the caller's parent")
	assert.Same(t, parentPassword, parent.Password, "the caller's parent password is untouched")
}
