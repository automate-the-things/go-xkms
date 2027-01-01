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

//go:build tpm_simulator

package tpm2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// TestBackend_AuthAnswers_ClosedTPM: on a shared TPM that was closed, the
// backend reports no lockout status, and a PIN is neither right nor wrong.
func TestBackend_AuthAnswers_ClosedTPM(t *testing.T) {
	b := newSimBackend(t)
	_, err := b.LockoutStatus()
	require.NoError(t, err)
	require.NoError(t, b.tpm.Close())

	status, err := b.LockoutStatus()
	assert.ErrorIs(t, err, ErrLockoutQueryFailed)
	assert.ErrorIs(t, err, pkgtpm2.ErrTransportNotInitialized)
	assert.Nil(t, status, "a closed TPM was reported as not locked")

	err = b.VerifyAuth("123456")
	assert.ErrorIs(t, err, ErrAuthProbeFailed)
	assert.ErrorIs(t, err, pkgtpm2.ErrTransportNotInitialized)
	assert.NotErrorIs(t, err, ErrAuthVerifyFailed)
}
