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
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/asn1"
	"slices"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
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

// generateQuantumSet asks the backend for a key of the given parameter set.
func generateQuantumSet(b *Backend, set types.QuantumAlgorithm) error {
	_, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
		CN:                "probe-" + string(set),
		QuantumAttributes: &types.QuantumAttributes{Algorithm: set},
	})
	return err
}

// requireUndeclaredSet checks the refusal of a parameter set the backend does
// not declare: it names the set and matches the package's own sentinel as well
// as the one every backend uses for an operation it does not support.
func requireUndeclaredSet(t *testing.T, err error, set types.QuantumAlgorithm) {
	t.Helper()

	require.ErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
	require.ErrorIs(t, err, backend.ErrNotSupported)
	assert.Contains(t, err.Error(), string(set))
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

				err := generateQuantumSet(b, requested)
				if requested == declared {
					require.ErrorIs(t, err, ErrSessionPoolClosed)
					require.NotErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
					return
				}
				requireUndeclaredSet(t, err, requested)
				require.NotErrorIs(t, err, ErrSessionPoolClosed, "a refused set must take no session")
			})
		}
	}
}

// TestGenerateKey_MLDSAAsksTheTokenForItsSetOnly proves the same against a
// probed token: the one set it reports reaches C_GenerateKeyPair, which SoftHSM
// answers with CKR_MECHANISM_INVALID, and the others never do.
func TestGenerateKey_MLDSAAsksTheTokenForItsSetOnly(t *testing.T) {
	b := loginTo(t, provisionMLDSATokens(t, "mldsa-1312-1312")[0])

	require.ErrorIs(t, generateQuantumSet(b, types.QuantumAlgorithmMLDSA44), pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID))
	for _, set := range allMLDSASets[1:] {
		requireUndeclaredSet(t, generateQuantumSet(b, set), set)
	}
}

// poolOn opens a one-session pool on the token and closes it with the test.
// TestGenerateKey_AcceptsExactlyWhatCapabilitiesDeclares proves the two agree
// for every post-quantum set, on a token that reports all ML-DSA sets, some and
// none. Each token also lists ML-KEM key generation, which is never declared. An
// accepted set reaches C_GenerateKeyPair, which SoftHSM answers with
// CKR_MECHANISM_INVALID.
func TestGenerateKey_AcceptsExactlyWhatCapabilitiesDeclares(t *testing.T) {
	tests := []struct {
		name, label string
		want        []types.QuantumAlgorithm
	}{
		{"all", "mldsa-1312-2592", allMLDSASets},
		{"some", "mldsa-1312-1952", allMLDSASets[:2]},
		{"none", "mldsa-1-2", nil},
	}
	labels := make([]string, 0, len(tests))
	for _, tt := range tests {
		labels = append(labels, tt.label)
	}
	tokens := provisionMLDSATokens(t, labels...)

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := loginTo(t, tokens[i])
			require.True(t, b.supportsMLKEM, "the token lists ML-KEM key generation")

			assertDeclaredSets(t, b, tt.want...)
			algorithms := b.Capabilities().KeyAlgorithms
			declared := slices.Concat(algorithms.MLDSA, algorithms.MLKEM)
			for _, set := range quantumTestAlgorithms {
				t.Run(string(set), func(t *testing.T) {
					err := generateQuantumSet(b, set)
					if slices.Contains(declared, set) {
						require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID))
						require.NotErrorIs(t, err, backend.ErrNotSupported)
						return
					}
					require.ErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
					require.ErrorIs(t, err, backend.ErrNotSupported)
					require.NotErrorIs(t, err, pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID))
				})
			}
		})
	}
}

func poolOn(t *testing.T, ctx *pkcs11.Ctx, token softhsmtest.Token) *SessionPool {
	t.Helper()

	pool, err := NewSessionPool(ctx, token.Slot(t, ctx), token.UserPIN, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	return pool
}

// TestProbe_SecondPoolKeepsNoEarlierAnswer proves a probe starts from nothing:
// a token that fails the mechanism query has none of what the one before had.
func TestProbe_SecondPoolKeepsNoEarlierAnswer(t *testing.T) {
	tokens := provisionMLDSATokens(t, "mldsa-1312-2592", "mldsa-nolist")
	owner := loginTo(t, tokens[0])
	b := &Backend{config: &Config{TokenLabel: tokens[0].Label}}

	b.SetSessionPool(poolOn(t, owner.p11ctx, tokens[0]))
	assertDeclaredSets(t, b, allMLDSASets...)
	require.True(t, b.supportsMLDSA)
	require.True(t, b.supportsMLKEM)
	require.True(t, b.supportsAESCBC)
	require.True(t, b.supportsAESCBCPad)
	require.True(t, b.supportsAESECB)

	b.SetSessionPool(poolOn(t, owner.p11ctx, tokens[1]))
	assertDeclaredSets(t, b)
	assert.False(t, b.supportsMLDSA)
	assert.False(t, b.supportsMLKEM)
	assert.False(t, b.supportsAESCBC)
	assert.False(t, b.supportsAESCBCPad)
	assert.False(t, b.supportsAESECB)
}

// TestProbe_IncompleteAnswerDeclaresNothing covers each answer that stops the
// probe short of a parameter set.
func TestProbe_IncompleteAnswerDeclaresNothing(t *testing.T) {
	for _, label := range []string{
		"mldsa-nolist", // C_GetMechanismList fails
		"mldsa-noinfo", // C_GetMechanismInfo fails for both mechanisms
		"mldsa-nosign", // CKM_ML_DSA is not listed
		"mldsa-1-2",    // the ranges hold no parameter set
	} {
		t.Run(label, func(t *testing.T) {
			b := loginTo(t, provisionMLDSATokens(t, label)[0])

			assertDeclaredSets(t, b)
			assert.False(t, b.supportsMLDSA)
			for _, set := range allMLDSASets {
				requireUndeclaredSet(t, generateQuantumSet(b, set), set)
			}
		})
	}
}

// TestProbe_DeclaresOnlySetsTheTokenGeneratesAndSigns proves a set is declared
// only when both ML-DSA mechanisms serve it, each with the flag of its use. A
// declared set reaches C_GenerateKeyPair, which SoftHSM answers with
// CKR_MECHANISM_INVALID, and every other set is refused before it.
func TestProbe_DeclaresOnlySetsTheTokenGeneratesAndSigns(t *testing.T) {
	const (
		set44 = types.QuantumAlgorithmMLDSA44
		set65 = types.QuantumAlgorithmMLDSA65
		set87 = types.QuantumAlgorithmMLDSA87
	)
	tests := []struct {
		label string
		want  []types.QuantumAlgorithm
	}{
		{"mldsa-1312-2592-1312-1952", []types.QuantumAlgorithm{set44, set65}}, // signs with fewer sets
		{"mldsa-1312-2592-2592-2592", []types.QuantumAlgorithm{set87}},
		{"mldsa-1312-1952-1952-2592", []types.QuantumAlgorithm{set65}}, // the ranges overlap in one set
		{"mldsa-1312-1312-2592-2592", nil},                             // the ranges share no set
		{"mldsa-verifyonly", nil},                                      // CKM_ML_DSA without CKF_SIGN
		{"mldsa-nogenerate", nil},                                      // generation without CKF_GENERATE_KEY_PAIR
		{"mldsa-nosigninfo", nil},                                      // C_GetMechanismInfo fails for CKM_ML_DSA
	}
	labels := make([]string, 0, len(tests))
	for _, tt := range tests {
		labels = append(labels, tt.label)
	}
	tokens := provisionMLDSATokens(t, labels...)

	for i, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			b := loginTo(t, tokens[i])

			assertDeclaredSets(t, b, tt.want...)
			assert.Equal(t, len(tt.want) > 0, b.supportsMLDSA)
			for _, set := range allMLDSASets {
				err := generateQuantumSet(b, set)
				if slices.Contains(tt.want, set) {
					require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID))
					continue
				}
				requireUndeclaredSet(t, err, set)
			}
		})
	}
}

// mldsaToken stands for a token with ML-DSA keys. SoftHSM has none, so it makes
// P-256 pairs of the kind and life the templates ask for, and gives their public
// halves encoded ML-DSA keys as their value.
type mldsaToken struct {
	makes   types.QuantumAlgorithm           // the set of every key, whatever the template asks for
	refuses bool                             // C_GenerateKeyPair fails
	reads   map[types.QuantumAlgorithm]error // what reading a public key of the set fails with

	asked []types.QuantumAlgorithm // the sets of the templates, "" for one without a set
	held  map[pkcs11.ObjectHandle]types.QuantumAlgorithm
}

// install has every backend of the test use the token.
func (m *mldsaToken) install(t *testing.T) {
	t.Helper()
	m.held = map[pkcs11.ObjectHandle]types.QuantumAlgorithm{}
	prevGenerate, prevRead, prevType := ctxGenerateQuantumKeyPair, ctxReadPublicValue, quantumFamilyMLDSA.keyType
	t.Cleanup(func() {
		ctxGenerateQuantumKeyPair, ctxReadPublicValue, quantumFamilyMLDSA.keyType = prevGenerate, prevRead, prevType
	})
	quantumFamilyMLDSA.keyType = pkcs11.CKK_EC
	ctxGenerateQuantumKeyPair = m.generate
	ctxReadPublicValue = func(_ *pkcs11.Ctx, _ pkcs11.SessionHandle, public pkcs11.ObjectHandle) ([]*pkcs11.Attribute, error) {
		set, ok := m.held[public]
		if !ok {
			return nil, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID)
		}
		if err := m.reads[set]; err != nil {
			return nil, err
		}
		for _, known := range mldsaParameterSets {
			if known.algorithm == set {
				key, err := mldsa.GenerateKey(known.parameters())
				require.NoError(t, err)
				return []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, key.PublicKey().Bytes())}, nil
			}
		}
		return nil, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)
	}
}

func (m *mldsaToken) generate(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, _ []*pkcs11.Mechanism, public, private []*pkcs11.Attribute) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
	var asked types.QuantumAlgorithm
	curve, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	if err != nil {
		return 0, 0, err
	}
	template := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, curve)}
	for _, attribute := range public {
		if attribute.Type != ckaParameterSet {
			template = append(template, attribute)
			continue
		}
		for _, known := range mldsaParameterSets {
			if bytes.Equal(attribute.Value, pkcs11.NewAttribute(ckaParameterSet, known.ckp).Value) {
				asked = known.algorithm
			}
		}
	}
	m.asked = append(m.asked, asked)
	if m.refuses {
		return 0, 0, pkcs11.Error(pkcs11.CKR_SESSION_READ_ONLY)
	}
	publicKey, privateKey, err := ctx.GenerateKeyPair(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}, template, private)
	made := asked
	if m.makes != "" {
		made = m.makes
	}
	m.held[publicKey] = made
	return publicKey, privateKey, err
}

// hold puts a pair of the set on the token.
func (m *mldsaToken) hold(t *testing.T, b *Backend, set types.QuantumAlgorithm) {
	t.Helper()
	public, private := quantumKeyTemplates(quantumFamilyMLDSA.keyType, []byte("held."+string(set)))
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		handle, _, err := m.generate(b.p11ctx, session, nil, public, private)
		m.held[handle] = set
		return err
	}))
	m.asked = nil
}

// probe has the backend ask the token again.
func probe(b *Backend) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probeQuantumMechanisms()
}

// tokenObjects returns the key objects a session of the backend finds.
func tokenObjects(t *testing.T, b *Backend) (held []pkcs11.ObjectHandle) {
	t.Helper()
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) (err error) {
		held, err = b.findAllObjects(session, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, quantumFamilyMLDSA.keyType)})
		return err
	}))
	return held
}

// TestProbe_EachSetAnswersForItself proves one parameter set says nothing about
// another, whether a new key answers or one that is on the token.
func TestProbe_EachSetAnswersForItself(t *testing.T) {
	const (
		set44 = types.QuantumAlgorithmMLDSA44
		set65 = types.QuantumAlgorithmMLDSA65
		set87 = types.QuantumAlgorithmMLDSA87
	)
	omitted := error(pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID))
	hidden := error(pkcs11.Error(pkcs11.CKR_ATTRIBUTE_SENSITIVE))
	for name, tt := range map[string]struct {
		token       mldsaToken
		held        types.QuantumAlgorithm
		asked, want []types.QuantumAlgorithm
	}{
		"every set gives it": {asked: allMLDSASets, want: allMLDSASets},
		"87 omits it": {
			token: mldsaToken{reads: map[types.QuantumAlgorithm]error{set87: omitted}},
			asked: allMLDSASets, want: []types.QuantumAlgorithm{set44, set65},
		},
		"44 does not disclose it": {
			token: mldsaToken{reads: map[types.QuantumAlgorithm]error{set44: hidden}},
			asked: allMLDSASets, want: []types.QuantumAlgorithm{set65, set87},
		},
		"every key is 44": {
			token: mldsaToken{makes: set44},
			asked: allMLDSASets, want: []types.QuantumAlgorithm{set44},
		},
		"a held 44 answers for 44 only": {
			token: mldsaToken{reads: map[types.QuantumAlgorithm]error{set87: omitted}}, held: set44,
			asked: []types.QuantumAlgorithm{set65, set87}, want: []types.QuantumAlgorithm{set44, set65},
		},
		"a held 44, no new key": {
			token: mldsaToken{refuses: true}, held: set44,
			asked: []types.QuantumAlgorithm{set65, set87}, want: []types.QuantumAlgorithm{set44},
		},
		"no held key, no new key": {token: mldsaToken{refuses: true}, asked: allMLDSASets, want: allMLDSASets},
	} {
		t.Run(name, func(t *testing.T) {
			b := loginTo(t, provisionMLDSATokens(t, "mldsa-1312-2592")[0])
			token := &tt.token
			token.install(t)
			if tt.held != "" {
				refuses := token.refuses
				token.refuses = false
				token.hold(t, b, tt.held)
				token.refuses = refuses
			}
			before := tokenObjects(t, b)

			probe(b)

			assertDeclaredSets(t, b, tt.want...)
			assert.Equal(t, len(tt.want) > 0, b.supportsMLDSA)
			assert.Equal(t, tt.asked, token.asked)
			assert.ElementsMatch(t, before, tokenObjects(t, b))
		})
	}
}

// TestProbe_FailedSessionOrSearchDeclaresNothing proves a probe that could not
// ask the token does not declare a set, and that the refusal says why.
func TestProbe_FailedSessionOrSearchDeclaresNothing(t *testing.T) {
	for name, tt := range map[string]struct {
		breaks func(t *testing.T, b *Backend, pool *SessionPool)
		want   error
	}{
		"checkout": {func(t *testing.T, _ *Backend, pool *SessionPool) {
			require.NoError(t, pool.Close())
		}, ErrSessionPoolClosed},
		"search": {func(t *testing.T, b *Backend, pool *SessionPool) {
			require.NoError(t, pool.WithSession(func(session pkcs11.SessionHandle) error {
				return b.p11ctx.CloseSession(session)
			}))
		}, pkcs11.Error(pkcs11.CKR_SESSION_HANDLE_INVALID)},
	} {
		t.Run(name, func(t *testing.T) {
			b := loginTo(t, provisionMLDSATokens(t, "mldsa-1312-2592")[0])
			assertDeclaredSets(t, b, allMLDSASets...)
			token := &mldsaToken{}
			token.install(t)
			pool, working := newTestPool(t, b, 1), b.pool
			t.Cleanup(func() { b.pool = working })
			tt.breaks(t, b, pool)
			b.pool = pool

			probe(b)

			assertDeclaredSets(t, b)
			assert.False(t, b.supportsMLDSA)
			assert.Empty(t, token.asked)
			for _, set := range allMLDSASets {
				err := generateQuantumSet(b, set)
				requireUndeclaredSet(t, err, set)
				require.ErrorIs(t, err, tt.want)
			}

			b.pool = working
			probe(b)
			assertDeclaredSets(t, b, allMLDSASets...)
			require.NoError(t, b.mldsaProbeErr, "a probe keeps no failure of the one before")
		})
	}
}

// TestProbe_UndeletedPairLeavesWithItsSession proves a session with a probe key
// the token did not destroy is closed, and the key with it, that the refusal
// carries the failure, and that a pool of one session still serves the token.
func TestProbe_UndeletedPairLeavesWithItsSession(t *testing.T) {
	for name, half := range map[string]int{"public half": 1, "private half": 2} {
		t.Run(name, func(t *testing.T) {
			token := provisionMLDSATokens(t, "mldsa-1312-1312")[0]
			config := testConfig(token.Library, token.Label)
			config.PIN = secrettest.Literal(t, []byte(token.UserPIN))
			config.SOPIN = secrettest.Literal(t, []byte(token.SOPIN))
			config.SessionPoolSize = 1
			b, err := NewBackend(config)
			require.NoError(t, err)
			require.NoError(t, b.Login())
			t.Cleanup(func() { require.NoError(t, b.Close()) })
			(&mldsaToken{}).install(t)
			onDestroy(t, func(call int, ctx *pkcs11.Ctx, session pkcs11.SessionHandle, key pkcs11.ObjectHandle) error {
				if call == half {
					return errToken
				}
				return ctx.DestroyObject(session, key)
			})

			probe(b)

			assertDeclaredSets(t, b)
			assert.Empty(t, tokenObjects(t, b), "no half of the pair may be left in the pool")
			err = generateQuantumSet(b, types.QuantumAlgorithmMLDSA44)
			requireUndeclaredSet(t, err, types.QuantumAlgorithmMLDSA44)
			require.ErrorIs(t, err, errToken)

			_, err = b.GenerateKey(context.Background(), ecdsaKeyAttrs("after", elliptic.P256()))
			require.NoError(t, err, "the token must still be logged in")
		})
	}
}

// TestCapabilities_ReturnsItsOwnSets proves a caller cannot change what the
// backend declares through the slice it was given.
func TestCapabilities_ReturnsItsOwnSets(t *testing.T) {
	b := &Backend{config: &Config{}, mldsaSets: []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44}}

	b.Capabilities().KeyAlgorithms.MLDSA[0] = types.QuantumAlgorithmMLDSA87

	assertDeclaredSets(t, b, types.QuantumAlgorithmMLDSA44)
}

// TestProbe_ReadersDuringSetSessionPool proves a reader sees a whole probe
// answer, never the moment between its reset and its result. The race detector
// reports a read outside the lock.
func TestProbe_ReadersDuringSetSessionPool(t *testing.T) {
	token := provisionMLDSATokens(t, "mldsa-1312-2592")[0]
	owner := loginTo(t, token)
	pool := poolOn(t, owner.p11ctx, token)
	b := &Backend{config: &Config{TokenLabel: token.Label}}
	b.SetSessionPool(pool)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			b.SetSessionPool(pool)
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		require.Len(t, b.Capabilities().KeyAlgorithms.MLDSA, len(allMLDSASets))
		_, err := b.requireCipherMechanism(types.CipherModeCBC)
		require.NoError(t, err)
	}
}
