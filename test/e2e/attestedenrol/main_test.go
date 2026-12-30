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

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDeviceSerial verifies that two TPMs never share a serial number, that
// one TPM keeps its own, and that a serial the caller gives is used.
func TestDeviceSerial(t *testing.T) {
	serial := func(given string, ek crypto.PublicKey) string {
		got, err := deviceSerial(given, ek)
		require.NoError(t, err)
		return got
	}
	var eks [2]crypto.PublicKey
	for i := range eks {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		eks[i] = key.Public()
	}

	require.Equal(t, serial("", eks[0]), serial("", eks[0]), "the serial of one TPM is stable")
	require.NotEqual(t, serial("", eks[0]), serial("", eks[1]), "two TPMs have two serials")
	require.Equal(t, "BOARD-0042", serial("BOARD-0042", eks[0]))
	_, err := deviceSerial("", nil)
	require.Error(t, err, "a TPM without an endorsement key has no serial")
}
