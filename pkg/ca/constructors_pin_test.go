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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestNewCA_PinnedRootRefusesAnotherKey: a CA built from Params by the
// constructors carries Params.ExpectedRootSPKI, so a root key other than the
// pinned one is refused, and the pinned key builds the root and its
// intermediate.
func TestNewCA_PinnedRootRefusesAnotherKey(t *testing.T) {
	keys := newInMemoryBackend(t)
	params := func(pin string) *Params {
		return &Params{
			Identity: []Identity{
				rootIdentity("Pinned Constructor Root"),
				intermediateIdentity("Pinned Constructor Intermediate", "Pinned Constructor Root"),
			},
			KeyStore:         keys,
			BackendForStore:  singleBackendFactory(keys),
			RevocationStore:  storage.NewMemory(),
			UnloggedIssuance: true,
			CertStore:        newInMemoryCertStore(t),
			ExpectedRootSPKI: pin,
		}
	}

	first, _, err := NewCA(context.Background(), params(""))
	require.NoError(t, err)
	firstRoot, err := first.CACertificate()
	require.NoError(t, err)
	rightPin, err := RootSPKIPin(firstRoot.PublicKey)
	require.NoError(t, err)

	wrongPin := otherKeyPin(t)
	_, _, err = NewCA(context.Background(), params(wrongPin))
	mismatch := requireRootMismatch(t, err, wrongPin)
	assert.Equal(t, rightPin, mismatch.Actual)

	parent, err := NewParentCA(params(wrongPin))
	require.NoError(t, err)
	requireRootMismatch(t, parent.Init(context.Background()), wrongPin)
	assert.False(t, parent.IsInitialized())

	root, intermediate, err := NewCA(context.Background(), params(rightPin))
	require.NoError(t, err)
	require.NotNil(t, intermediate)
	again, err := root.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, firstRoot.RawSubjectPublicKeyInfo, again.RawSubjectPublicKeyInfo)
}
