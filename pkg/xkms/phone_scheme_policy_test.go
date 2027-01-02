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

package xkms_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	storagemocks "github.com/jeremyhahn/go-xkms/pkg/storage/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// allowOneUse limits the phone key keyID to one use.
func allowOneUse(t *testing.T, svc *xkms.XKMSService, keyID string) {
	t.Helper()
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	_, err = svc.SetKeyPolicy(context.Background(), &transport.SetKeyPolicyRequest{Backend: "phone", KeyID: keyID, Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)
}

// requireOneUseLeft checks that fitting, a request the key signs, signs once
// and is then denied for the key's use limit.
func requireOneUseLeft(t *testing.T, svc *xkms.XKMSService, fitting transport.SignRequest) {
	t.Helper()
	_, err := svc.Sign(context.Background(), &fitting)
	require.NoError(t, err, "a refused request spent the key's one use")
	_, err = svc.Sign(context.Background(), &fitting)
	var denied *keypolicy.PolicyDeniedError
	require.ErrorAs(t, err, &denied, "the key's use limit does not apply")
}

// TestPhoneKey_PolicyJudgesTheFixedScheme checks that a policy that allows
// only a scheme the key cannot sign with refuses every request for the key,
// also one whose own options name the allowed scheme, and that no use is
// spent.
func TestPhoneKey_PolicyJudgesTheFixedScheme(t *testing.T) {
	for name, req := range map[string]transport.SignRequest{
		"no hash, no padding": {},
		"no padding":          {Hash: "SHA-384"},
		"no hash":             {Padding: "pss"},
		"the key's scheme":    {Hash: "SHA-384", Padding: "pss"},
	} {
		t.Run(name, func(t *testing.T) {
			svc, device := setupPhoneService(t)
			allowOneUse(t, svc, "PS384")
			allowSignatures(t, svc, types.SigSHA384WithRSA)
			req.Backend, req.KeyID, req.Data = "phone", "PS384", []byte("message")
			_, err := svc.Sign(context.Background(), &req)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			assert.Empty(t, device.signed, "a forbidden key signed")

			allowSignatures(t, svc, types.SigSHA384WithRSAPSS)
			requireOneUseLeft(t, svc, transport.SignRequest{Backend: "phone", KeyID: "PS384", Data: []byte("message"), Padding: "pss"})
		})
	}
}

// TestPhoneKey_UnfitOptionSpendsNoUse checks that options that do not fit the
// key's one scheme are the caller's error before a use is counted, with no
// policy and with one that allows every scheme, and that fitting options, a
// left-out hash included, sign.
func TestPhoneKey_UnfitOptionSpendsNoUse(t *testing.T) {
	fitting := map[string]transport.SignRequest{
		"PS384": {Padding: "pss"},
		"RS256": {Hash: "SHA-256"},
		"ES384": {Hash: "SHA-384"},
		"EdDSA": {},
	}
	for name, tc := range map[string]struct {
		keyID string
		req   transport.SignRequest
		want  error
	}{
		"left-out hash and padding, PS384": {"PS384", transport.SignRequest{}, backend.ErrInvalidAlgorithm},
		"left-out padding, PS384":          {"PS384", transport.SignRequest{Hash: "SHA-384"}, backend.ErrInvalidAlgorithm},
		"other hash, PS384":                {"PS384", transport.SignRequest{Hash: "SHA-256", Padding: "pss"}, backend.ErrInvalidAlgorithm},
		"salt length, PS384":               {"PS384", transport.SignRequest{Padding: "pss", SaltLength: 20}, backend.ErrInvalidAlgorithm},
		"PSS padding, RS256":               {"RS256", transport.SignRequest{Padding: "pss"}, backend.ErrInvalidAlgorithm},
		"unknown padding, RS256":           {"RS256", transport.SignRequest{Padding: "other"}, xkms.ErrInvalidSignatureScheme},
		"unknown hash, RS256":              {"RS256", transport.SignRequest{Hash: "no-such-hash"}, xkms.ErrInvalidHashFunction},
		"digest, RS256":                    {"RS256", transport.SignRequest{Data: make([]byte, 32), DataIsDigest: true}, backend.ErrInvalidAlgorithm},
		"digest with no hash, ES384":       {"ES384", transport.SignRequest{Data: make([]byte, 48), Hash: "NONE"}, backend.ErrInvalidAlgorithm},
		"other hash, ES384":                {"ES384", transport.SignRequest{Hash: "SHA-256"}, backend.ErrInvalidAlgorithm},
		"named hash, EdDSA":                {"EdDSA", transport.SignRequest{Hash: "SHA-512"}, backend.ErrInvalidAlgorithm},
		"digest, EdDSA":                    {"EdDSA", transport.SignRequest{DataIsDigest: true}, xkms.ErrEd25519DigestInput},
	} {
		for _, governed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/governed %t", name, governed), func(t *testing.T) {
				svc, device := setupPhoneService(t)
				allowOneUse(t, svc, tc.keyID)
				if governed {
					allowSignatures(t, svc, append(otherPhoneNames(""), types.SigSHA384WithRSA)...)
				}
				req := tc.req
				req.Backend, req.KeyID = "phone", tc.keyID
				if req.Data == nil {
					req.Data = []byte("message")
				}
				_, err := svc.Sign(context.Background(), &req)
				require.ErrorIs(t, err, tc.want)
				var validation *xkms.ErrValidation
				require.ErrorAs(t, err, &validation)
				assert.Empty(t, device.signed, "a refused option reached the phone")

				fit := fitting[tc.keyID]
				fit.Backend, fit.KeyID, fit.Data = "phone", tc.keyID, []byte("message")
				requireOneUseLeft(t, svc, fit)
			})
		}
	}
}

// TestPhoneKey_Ed25519VariantSpendsNoUse checks that Ed25519ph and Ed25519ctx,
// which the phone has not, are refused before a use is counted.
func TestPhoneKey_Ed25519VariantSpendsNoUse(t *testing.T) {
	svc, _ := setupPhoneService(t)
	allowOneUse(t, svc, "EdDSA")
	for _, req := range []transport.SignRequest{{PreHash: true}, {Context: []byte("context")}} {
		req.Backend, req.KeyID, req.Data = "phone", "EdDSA", []byte("message")
		_, err := svc.Sign(context.Background(), &req)
		require.ErrorIs(t, err, xkms.ErrInvalidSignatureScheme)
	}
	requireOneUseLeft(t, svc, transport.SignRequest{Backend: "phone", KeyID: "EdDSA", Data: []byte("message")})
}

// TestPhoneKey_VerifyJudgesTheFixedScheme checks that Verify tries a PS384
// key under no scheme but its own: a policy that allows only another refuses
// the request, whatever options it names, and spends no use.
func TestPhoneKey_VerifyJudgesTheFixedScheme(t *testing.T) {
	for name, tc := range map[string]struct {
		allowed types.SignatureAlgorithmName
		req     transport.VerifyRequest
	}{
		"no hash, PS256 allowed":              {types.SigSHA256WithRSAPSS, transport.VerifyRequest{Padding: "pss"}},
		"digest and no hash, PS256 allowed":   {types.SigSHA256WithRSAPSS, transport.VerifyRequest{Padding: "pss", Data: make([]byte, 32), DataIsDigest: true}},
		"SHA-256 named, PS256 allowed":        {types.SigSHA256WithRSAPSS, transport.VerifyRequest{Padding: "pss", Hash: "SHA-256"}},
		"no hash, no padding, RS384 allowed":  {types.SigSHA384WithRSA, transport.VerifyRequest{}},
		"no hash, no padding, RS256 allowed":  {types.SigSHA256WithRSA, transport.VerifyRequest{}},
		"SHA-256 named, only its own allowed": {types.SigSHA384WithRSAPSS, transport.VerifyRequest{Padding: "pss", Hash: "SHA-256"}},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := setupPhoneService(t)
			allowOneUse(t, svc, "PS384")
			allowSignatures(t, svc, tc.allowed)
			req := tc.req
			req.Backend, req.KeyID, req.Signature = "phone", "PS384", make([]byte, 256)
			if req.Data == nil {
				req.Data = []byte("message")
			}
			_, err := svc.Verify(context.Background(), &req)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

			allowSignatures(t, svc, types.SigSHA384WithRSAPSS)
			requireOneUseLeft(t, svc, transport.SignRequest{Backend: "phone", KeyID: "PS384", Data: []byte("message"), Padding: "pss"})
		})
	}
}

// TestPhoneKey_VerifyTriesNoOtherHash checks that a request that names no hash
// is not tried under SHA-256 for a PS384 key: a PS256 signature by the same
// RSA key does not verify, with no policy and with one that allows both names.
func TestPhoneKey_VerifyTriesNoOtherHash(t *testing.T) {
	for _, governed := range []bool{false, true} {
		t.Run(fmt.Sprintf("governed %t", governed), func(t *testing.T) {
			svc, device := setupPhoneService(t)
			if governed {
				allowSignatures(t, svc, types.SigSHA256WithRSAPSS, types.SigSHA384WithRSAPSS)
			}
			message := []byte("message")
			for algorithm, valid := range map[string]bool{"PS256": false, "PS384": true} {
				sig, err := device.keys["PS384"].Sign(rand.Reader, phoneDigest(algorithm, message), phoneSignerOpts(algorithm))
				require.NoError(t, err)
				resp, err := svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "phone", KeyID: "PS384", Data: message, Signature: sig, Padding: "pss"})
				require.NoError(t, err)
				assert.Equal(t, valid, resp.Valid, "a %s signature", algorithm)
			}
		})
	}
}

// TestPhoneKey_VerifyMismatchIsAVerdict checks that a signature that does not
// match is answered as invalid, not as an error, when the request names no
// hash, with no policy and with one that allows only the key's scheme.
func TestPhoneKey_VerifyMismatchIsAVerdict(t *testing.T) {
	for _, algorithm := range []string{"PS256", "PS384", "RS512", "ES384"} {
		for _, governed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/governed %t", algorithm, governed), func(t *testing.T) {
				svc, _ := setupPhoneService(t)
				if governed {
					allowSignatures(t, svc, phoneKeyNames[algorithm])
				}
				padding := ""
				if isPSS(algorithm) {
					padding = "pss"
				}
				ctx := context.Background()
				signed, err := svc.Sign(ctx, &transport.SignRequest{Backend: "phone", KeyID: algorithm, Data: []byte("message"), Padding: padding})
				require.NoError(t, err)
				resp, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: "phone", KeyID: algorithm, Data: []byte("another message"), Signature: signed.Signature, Padding: padding})
				require.NoError(t, err)
				require.NotNil(t, resp)
				assert.False(t, resp.Valid)
			})
		}
	}
}

// refusingBackend is a backend whose signers refuse the signature algorithm,
// as a PKCS#11 token that lacks the mechanism does.
type refusingBackend struct{ xkms.Backend }

func (b refusingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	signer, err := b.Backend.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return refusingSigner{signer}, nil
}

type refusingSigner struct{ crypto.Signer }

func (refusingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, fmt.Errorf("test: the token has no such mechanism: %w", backend.ErrInvalidAlgorithm)
}

// TestMLDSA_RefusedAlgorithmIsTheCallersError checks that an ML-DSA signer's
// refusal of the algorithm is a validation error on every transport, as it is
// for a classical key.
func TestMLDSA_RefusedAlgorithmIsTheCallersError(t *testing.T) {
	factory, ok := xkms.GetBackendFactory(xkms.BackendQuantum)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{})
	require.NoError(t, err)
	_, err = provider.GenerateKey(context.Background(), &types.KeyAttributes{
		CN: "pq", KeyType: types.KeyTypeSigning, StoreType: types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	})
	require.NoError(t, err)
	b, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"quantum": refusingBackend{b}},
		DefaultBackend: "quantum",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	requireCallersError(t, svc, &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: []byte("a message")})
}
