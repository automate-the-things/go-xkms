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

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	SignEncodingCases = append(SignEncodingCases, SignEncodingCase{
		Backend: "tpm2",
		Provider: func(t *testing.T) types.KeyProvider {
			b, err := tpm2backend.NewBackend(&tpm2backend.Config{
				UseSimulator: true,
				Keys:         tpmblobtest.New(t),
				CN:           "sign-encoding-test",
			})
			require.NoError(t, err)
			// The simulator is one per process: the next test needs it free.
			t.Cleanup(func() { assert.NoError(t, b.Close()) })
			return b
		},
	})
}
