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

package phone

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// recordingSender answers every request with reply and keeps the requests.
type recordingSender struct {
	requests []*pairingproto.Request
	reply    func(req *pairingproto.Request) *pairingproto.Response
}

func (s *recordingSender) SendRequest(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
	s.requests = append(s.requests, req)
	return s.reply(req), nil
}

// TestBackend_GenerateKey_MLDSA_HardwareRefusalMakesNoKey: a phone that cannot
// make the set in hardware gives a typed error, and the backend asks for
// nothing else, so no software key is made in its place.
func TestBackend_GenerateKey_MLDSA_HardwareRefusalMakesNoKey(t *testing.T) {
	for _, set := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
	} {
		t.Run(string(set), func(t *testing.T) {
			sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
				return mockErrorResponse(pairingproto.ErrorCodeFeatureUnavailable, "FEATURE_UNAVAILABLE")
			}}
			key, err := newTestBackend(t, sender).GenerateKey(context.Background(), mldsaAttrs("pq", set))
			require.ErrorIs(t, err, ErrHardwareBackingUnavailable)
			require.ErrorIs(t, err, pairingproto.ErrFeatureNotConfigured)
			assert.Nil(t, key)

			require.Len(t, sender.requests, 1, "the refusal is final")
			assert.Equal(t, pairingproto.MethodLocalGenerateKey, sender.requests[0].Method)
			var p pairingproto.LocalGenerateKeyParams
			decodeParams(t, sender.requests[0], &p)
			assert.Equal(t, pairingproto.KeyBackingHardware, p.KeyBacking)
		})
	}
}

// TestBackend_GenerateKey_MLDSA_SoftwareRefusalIsNotAHardwareOne: the typed
// hardware error answers only a request for hardware.
func TestBackend_GenerateKey_MLDSA_SoftwareRefusalIsNotAHardwareOne(t *testing.T) {
	sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
		return mockErrorResponse(pairingproto.ErrorCodeFeatureUnavailable, "FEATURE_UNAVAILABLE")
	}}
	attrs := mldsaAttrs("pq", types.QuantumAlgorithmMLDSA65)
	attrs.AttestLevel = types.AttestLevelSoftware
	_, err := newTestBackend(t, sender).GenerateKey(context.Background(), attrs)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrHardwareBackingUnavailable)
	assert.Len(t, sender.requests, 1)
}

// TestBackend_GenerateKey_MLDSA_SoftwareAsked: a caller that asks for a
// software-held key gets one the phone reports as such, and no other.
func TestBackend_GenerateKey_MLDSA_SoftwareAsked(t *testing.T) {
	_, der := mldsaTestKey(t, mldsa.MLDSA65())
	for level, wantErr := range map[string]error{
		pairingproto.SecurityLevelSoftware:  nil,
		pairingproto.SecurityLevelTEE:       ErrInvalidResponse,
		pairingproto.SecurityLevelStrongBox: ErrInvalidResponse,
		"":                                  ErrInvalidResponse,
	} {
		t.Run("level="+level, func(t *testing.T) {
			sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
				return mockSuccessResponse(pairingproto.LocalGenerateKeyResult{
					KeyID: "pq", PublicKeyDER: der, Algorithm: pairingproto.AlgorithmMLDSA65, SecurityLevel: level,
				})
			}}
			attrs := mldsaAttrs("pq", types.QuantumAlgorithmMLDSA65)
			attrs.AttestLevel = types.AttestLevelSoftware
			key, err := newTestBackend(t, sender).GenerateKey(context.Background(), attrs)

			var p pairingproto.LocalGenerateKeyParams
			require.Len(t, sender.requests, 1)
			decodeParams(t, sender.requests[0], &p)
			assert.Equal(t, pairingproto.KeyBackingSoftware, p.KeyBacking)
			if wantErr != nil {
				require.ErrorIs(t, err, wantErr)
				assert.Nil(t, key)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, key)
		})
	}
}

// TestBackend_GenerateKey_MLDSA_NeverSendsExportable: the phone refuses
// exportable with ML-DSA, so the request does not carry it, even for
// attributes that ask for an exportable key.
func TestBackend_GenerateKey_MLDSA_NeverSendsExportable(t *testing.T) {
	_, der := mldsaTestKey(t, mldsa.MLDSA65())
	sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
		return mockSuccessResponse(pairingproto.LocalGenerateKeyResult{
			KeyID: "pq", PublicKeyDER: der, Algorithm: pairingproto.AlgorithmMLDSA65,
			SecurityLevel: pairingproto.SecurityLevelStrongBox,
		})
	}}
	attrs := mldsaAttrs("pq", types.QuantumAlgorithmMLDSA65)
	attrs.Exportable = true
	_, err := newTestBackend(t, sender).GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	require.Len(t, sender.requests, 1)
	var sent map[string]any
	decodeParams(t, sender.requests[0], &sent)
	assert.NotContains(t, sent, "exportable")
}

// TestBackend_ListKeys_MLDSA_ReportsWhereHeld: a listed key names its
// parameter set and where the phone holds it.
func TestBackend_ListKeys_MLDSA_ReportsWhereHeld(t *testing.T) {
	sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
		return mockSuccessResponse(pairingproto.LocalListKeysResult{Keys: []pairingproto.KeyInfo{
			{KeyID: "tee", Algorithm: pairingproto.AlgorithmMLDSA44, SecurityLevel: pairingproto.SecurityLevelTEE},
			{KeyID: "strongbox", Algorithm: pairingproto.AlgorithmMLDSA65, SecurityLevel: pairingproto.SecurityLevelStrongBox},
			{KeyID: "software", Algorithm: pairingproto.AlgorithmMLDSA87, SecurityLevel: pairingproto.SecurityLevelSoftware},
			{KeyID: "unsaid", Algorithm: pairingproto.AlgorithmMLDSA65},
		}})
	}}
	keys, err := newTestBackend(t, sender).ListKeys(context.Background())
	require.NoError(t, err)
	require.Len(t, keys, 4)
	for i, want := range []struct {
		cn    string
		set   types.QuantumAlgorithm
		level types.AttestLevel
	}{
		{"tee", types.QuantumAlgorithmMLDSA44, types.AttestLevelHardware},
		{"strongbox", types.QuantumAlgorithmMLDSA65, types.AttestLevelHardware},
		{"software", types.QuantumAlgorithmMLDSA87, types.AttestLevelSoftware},
		{"unsaid", types.QuantumAlgorithmMLDSA65, ""},
	} {
		assert.Equal(t, want.cn, keys[i].CN)
		require.NotNil(t, keys[i].QuantumAttributes, want.cn)
		assert.Equal(t, want.set, keys[i].QuantumAttributes.Algorithm, want.cn)
		assert.Equal(t, want.level, keys[i].AttestLevel, want.cn)
	}
}

// TestBackend_HardwareMLDSA: the sets the phone makes in hardware are read
// from its capabilities, by name or by COSE number.
func TestBackend_HardwareMLDSA(t *testing.T) {
	for name, tt := range map[string]struct {
		capabilities string
		want         []types.QuantumAlgorithm
	}{
		"names": {
			`{"algorithms":["ES256","ML-DSA-44","ML-DSA-65","ML-DSA-87"],"hardwareAlgorithms":["ES256","ML-DSA-65","ML-DSA-87"]}`,
			[]types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87},
		},
		"COSE numbers": {
			`{"algorithms":[-7,-48,-49,-50],"hardwareAlgorithms":[-7,-48,-49]}`,
			[]types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65},
		},
		"none in hardware":     {`{"algorithms":["ML-DSA-44"],"hardwareAlgorithms":["ES256"]}`, nil},
		"a phone that says no": {`{"algorithms":["ML-DSA-44"]}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
				return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: 1, Result: json.RawMessage(tt.capabilities)}
			}}
			got, err := newTestBackend(t, sender).HardwareMLDSA(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			require.Len(t, sender.requests, 1)
			assert.Equal(t, pairingproto.MethodLocalGetCapabilities, sender.requests[0].Method)
		})
	}

	t.Run("not capabilities", func(t *testing.T) {
		sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
			return mockInvalidResultResponse()
		}}
		_, err := newTestBackend(t, sender).HardwareMLDSA(context.Background())
		require.ErrorIs(t, err, ErrInvalidResponse)
	})
	t.Run("phone error", func(t *testing.T) {
		sender := &recordingSender{reply: func(*pairingproto.Request) *pairingproto.Response {
			return mockErrorResponse(pairingproto.ErrorCodeSessionExpired, "expired")
		}}
		_, err := newTestBackend(t, sender).HardwareMLDSA(context.Background())
		require.ErrorIs(t, err, pairingproto.ErrSessionExpired)
	})
	t.Run("closed", func(t *testing.T) {
		b := newTestBackend(t, &recordingSender{})
		require.NoError(t, b.Close())
		_, err := b.HardwareMLDSA(context.Background())
		require.ErrorIs(t, err, ErrBackendClosed)
	})
}

// TestPhoneSigner_MLDSA_ContextRefused: the protocol carries no context
// string, so a signature under one is refused before the phone is asked.
func TestPhoneSigner_MLDSA_ContextRefused(t *testing.T) {
	priv, der := mldsaTestKey(t, mldsa.MLDSA65())
	sender := &recordingSender{reply: func(req *pairingproto.Request) *pairingproto.Response {
		if req.Method == pairingproto.MethodLocalGenerateKey {
			return mockSuccessResponse(pairingproto.LocalGenerateKeyResult{
				KeyID: "pq", PublicKeyDER: der, Algorithm: pairingproto.AlgorithmMLDSA65,
				SecurityLevel: pairingproto.SecurityLevelTEE,
			})
		}
		var p pairingproto.LocalSignParams
		decodeParams(t, req, &p)
		sig, err := priv.Sign(nil, p.Data, crypto.Hash(0))
		if err != nil {
			return mockErrorResponse(pairingproto.ErrorCodeSigningFailed, err.Error())
		}
		return mockSuccessResponse(pairingproto.LocalSignResult{Signature: sig, Algorithm: pairingproto.AlgorithmMLDSA65})
	}}
	key, err := newTestBackend(t, sender).GenerateKey(context.Background(), mldsaAttrs("pq", types.QuantumAlgorithmMLDSA65))
	require.NoError(t, err)
	signer, ok := key.(crypto.Signer)
	require.True(t, ok)

	_, err = signer.Sign(nil, []byte("m"), &mldsa.Options{Context: "ctx"})
	require.ErrorIs(t, err, ErrUnsupportedAlgorithm)
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
	require.Len(t, sender.requests, 1, "the phone was not asked to sign")

	sig, err := signer.Sign(nil, []byte("m"), &mldsa.Options{})
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(priv.PublicKey(), []byte("m"), sig, nil))
}
