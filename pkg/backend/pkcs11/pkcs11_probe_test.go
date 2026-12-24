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

//go:build pkcs11

package pkcs11

import (
	"context"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// provisionMLDSATokens creates one SoftHSM token per label and returns them
// behind testdata/mldsa_module.c, which answers mechanism queries as each
// token's label says.
func provisionMLDSATokens(t *testing.T, labels ...string) []softhsmtest.Token {
	t.Helper()

	tokens := []softhsmtest.Token{softhsmtest.Provision(t, labels[0])}
	for _, label := range labels[1:] {
		tokens = append(tokens, softhsmtest.AddToken(t, tokens[0], label))
	}
	t.Setenv("XKMS_MLDSA_TARGET", tokens[0].Library)
	module := buildModuleFixture(t, "mldsa_module.c")
	for i := range tokens {
		tokens[i].Library = module
	}
	return tokens
}

// loginTo returns a backend configured with the token's label and logged in.
func loginTo(t *testing.T, token softhsmtest.Token) *Backend {
	t.Helper()

	config := testConfig(token.Library, token.Label)
	config.PIN = secrettest.Literal(t, []byte(token.UserPIN))
	config.SOPIN = secrettest.Literal(t, []byte(token.SOPIN))
	b, err := NewBackend(config)
	require.NoError(t, err)
	require.NoError(t, b.Login())
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	return b
}

// assertDeclaredSets checks the ML-DSA sets the backend declares, and that it
// claims signing exactly when there is one.
func assertDeclaredSets(t *testing.T, b *Backend, want ...types.QuantumAlgorithm) {
	t.Helper()

	caps := b.Capabilities()
	assert.ElementsMatch(t, want, caps.KeyAlgorithms.MLDSA)
	assert.Equal(t, len(want) > 0, caps.QuantumSigning)
}

// TestProbe_AsksTheLabelledToken proves the declared sets are those of the
// token the configured label names. Both tokens are tried because SoftHSM
// chooses the slot order: one of the two is not the first slot.
func TestProbe_AsksTheLabelledToken(t *testing.T) {
	tokens := provisionMLDSATokens(t, "mldsa-1312-1312", "mldsa-2592-2592")
	want := []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA87}

	for i, token := range tokens {
		t.Run(token.Label, func(t *testing.T) {
			assertDeclaredSets(t, loginTo(t, token), want[i])
		})
	}
}

// TestProbe_AsksThePoolToken proves an injected pool decides which token is
// probed, whether the configuration names another one by label or by slot.
func TestProbe_AsksThePoolToken(t *testing.T) {
	tokens := provisionMLDSATokens(t, "mldsa-1312-1312", "mldsa-2592-2592")
	owner := loginTo(t, tokens[0])

	configuredSlot := int(tokens[0].Slot(t, owner.p11ctx))
	for name, config := range map[string]*Config{
		"configured-by-label": {TokenLabel: tokens[0].Label},
		"configured-by-slot":  {Slot: &configuredSlot},
	} {
		t.Run(name, func(t *testing.T) {
			pool, err := NewSessionPool(owner.p11ctx, tokens[1].Slot(t, owner.p11ctx), tokens[1].UserPIN, 1)
			require.NoError(t, err)
			b := &Backend{config: config}
			b.SetSessionPool(pool)
			t.Cleanup(func() { require.NoError(t, b.Close()) })

			assertDeclaredSets(t, b, types.QuantumAlgorithmMLDSA87)
		})
	}
}

// TestProbe_UnresolvedSlotDeclaresNothing proves no other token answers for one
// that is not there.
func TestProbe_UnresolvedSlotDeclaresNothing(t *testing.T) {
	tokens := provisionMLDSATokens(t, "mldsa-1312-2592")
	owner := loginTo(t, tokens[0])

	b := &Backend{config: &Config{TokenLabel: "absent-token"}, p11ctx: owner.p11ctx}
	b.probeQuantumMechanisms()

	assertDeclaredSets(t, b)
	assert.False(t, b.supportsMLDSA)
	assert.False(t, b.supportsMLKEM)
}

// allMLDSASets lists every ML-DSA parameter set.
var allMLDSASets = []types.QuantumAlgorithm{
	types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
}

// generateMLDSA asks the backend for a key of the given parameter set.
func generateMLDSA(b *Backend, set types.QuantumAlgorithm) error {
	_, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
		CN:                "probe-" + string(set),
		QuantumAttributes: &types.QuantumAttributes{Algorithm: set},
	})
	return err
}

// TestGenerateKey_MLDSAFollowsDeclaredSets proves generation accepts exactly
// the sets the backend declares. The pool refuses every checkout, so its error
// marks a request that went on to take a session.
func TestGenerateKey_MLDSAFollowsDeclaredSets(t *testing.T) {
	for _, declared := range allMLDSASets {
		for _, requested := range allMLDSASets {
			t.Run(string(declared)+"-declared-"+string(requested)+"-requested", func(t *testing.T) {
				b := &Backend{
					config:        &Config{},
					pool:          &SessionPool{},
					supportsMLDSA: true,
					mldsaSets:     []types.QuantumAlgorithm{declared},
				}

				err := generateMLDSA(b, requested)
				if requested == declared {
					require.ErrorIs(t, err, ErrSessionPoolClosed)
					require.NotErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
					return
				}
				require.ErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
				require.NotErrorIs(t, err, ErrSessionPoolClosed, "a refused set must take no session")
				assert.Contains(t, err.Error(), string(requested))
			})
		}
	}
}

// TestGenerateKey_MLDSAAsksTheTokenForItsSetOnly proves the same against a
// probed token: the one set it reports reaches C_GenerateKeyPair, which SoftHSM
// answers with CKR_MECHANISM_INVALID, and the others never do.
func TestGenerateKey_MLDSAAsksTheTokenForItsSetOnly(t *testing.T) {
	b := loginTo(t, provisionMLDSATokens(t, "mldsa-1312-1312")[0])

	require.ErrorIs(t, generateMLDSA(b, types.QuantumAlgorithmMLDSA44), pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID))
	for _, set := range allMLDSASets[1:] {
		err := generateMLDSA(b, set)
		require.ErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
		assert.Contains(t, err.Error(), string(set))
	}
}
