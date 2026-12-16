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

package embeddednode

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"testing"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errKeyDeliveryTest is the resolver failure keyDeliveryOptions must return.
var errKeyDeliveryTest = errors.New("key delivery resolver failed")

// A resolver's decrypter becomes go-qrdb's WithKeyDeliveryDecrypter option,
// given the Raft mTLS material the RaftMTLSResolver returned (go-xkms#2083).
func TestKeyDeliveryOptions_DecrypterBecomesNodeOption(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	dec, err := hpke.NewDHKEMPrivateKey(priv)
	require.NoError(t, err)

	mtls := &qrdbnode.RaftMTLSConfig{CACert: []byte("anchor")}
	var seen *qrdbnode.RaftMTLSConfig
	opts, err := keyDeliveryOptions(t.Context(), func(_ context.Context, m *qrdbnode.RaftMTLSConfig) (hpke.PrivateKey, error) {
		seen = m
		return dec, nil
	}, mtls)
	require.NoError(t, err)
	assert.Len(t, opts, 1, "the decrypter is passed as one node option")
	assert.Same(t, mtls, seen, "the resolver sees the resolved Raft mTLS material")
}

// No resolver, or a resolver with no decrypter, passes no option: go-qrdb
// then derives the software decrypter from the WithRaftMTLS PEM key.
func TestKeyDeliveryOptions_NoDecrypterPassesNoOption(t *testing.T) {
	opts, err := keyDeliveryOptions(t.Context(), nil, &qrdbnode.RaftMTLSConfig{})
	require.NoError(t, err)
	assert.Empty(t, opts)

	opts, err = keyDeliveryOptions(t.Context(), func(context.Context, *qrdbnode.RaftMTLSConfig) (hpke.PrivateKey, error) {
		return nil, nil
	}, &qrdbnode.RaftMTLSConfig{})
	require.NoError(t, err)
	assert.Empty(t, opts)
}

// A resolver failure fails node construction rather than leaving the node
// without the decrypter it was configured for.
func TestKeyDeliveryOptions_ResolverFailureFailsClosed(t *testing.T) {
	opts, err := keyDeliveryOptions(t.Context(), func(context.Context, *qrdbnode.RaftMTLSConfig) (hpke.PrivateKey, error) {
		return nil, errKeyDeliveryTest
	}, &qrdbnode.RaftMTLSConfig{})
	require.ErrorIs(t, err, errKeyDeliveryTest)
	assert.Empty(t, opts)
}
