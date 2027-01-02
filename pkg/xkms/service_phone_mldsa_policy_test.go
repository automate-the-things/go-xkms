// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package xkms_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/phone"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// mldsaPhoneKey is one key the mock phone holds.
type mldsaPhoneKey struct {
	priv *mldsa.PrivateKey
	info pairingproto.KeyInfo
}

// mldsaPhone is a mock phone that makes, lists and uses ML-DSA keys: in
// hardware for the sets named in hardware, in software only when asked to.
type mldsaPhone struct {
	hardware map[string]bool
	keys     map[string]mldsaPhoneKey
	// signs counts the signatures the phone was asked for.
	signs int
}

func (p *mldsaPhone) SendRequest(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
	raw, err := json.Marshal(req.Params)
	if err != nil {
		return nil, err
	}
	var result any
	switch req.Method {
	case pairingproto.MethodLocalGenerateKey:
		var in pairingproto.LocalGenerateKeyParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		level := pairingproto.SecurityLevelSoftware
		if in.KeyBacking != pairingproto.KeyBackingSoftware {
			if !p.hardware[in.Algorithm] {
				return phoneRefusal(pairingproto.ErrorCodeFeatureUnavailable), nil
			}
			level = pairingproto.SecurityLevelTEE
		}
		params := map[string]mldsa.Parameters{
			pairingproto.AlgorithmMLDSA44: mldsa.MLDSA44(),
			pairingproto.AlgorithmMLDSA65: mldsa.MLDSA65(),
			pairingproto.AlgorithmMLDSA87: mldsa.MLDSA87(),
		}[in.Algorithm]
		priv, err := mldsa.GenerateKey(params)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
		if err != nil {
			return nil, err
		}
		p.keys[in.KeyID] = mldsaPhoneKey{priv: priv, info: pairingproto.KeyInfo{
			KeyID: in.KeyID, KeyType: "signing", Algorithm: in.Algorithm, SecurityLevel: level,
		}}
		result = pairingproto.LocalGenerateKeyResult{
			KeyID: in.KeyID, PublicKeyDER: der, Algorithm: in.Algorithm, SecurityLevel: level,
		}
	case pairingproto.MethodLocalListKeys:
		list := pairingproto.LocalListKeysResult{}
		for _, k := range p.keys {
			list.Keys = append(list.Keys, k.info)
		}
		result = list
	default:
		var in struct {
			KeyID string `json:"keyId"`
			Data  []byte `json:"data"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		key, ok := p.keys[in.KeyID]
		if !ok {
			return phoneRefusal(pairingproto.ErrorCodeKeyNotFound), nil
		}
		switch req.Method {
		case pairingproto.MethodLocalGetKeyInfo:
			result = pairingproto.LocalGetKeyInfoResult{KeyInfo: key.info}
		case pairingproto.MethodLocalGetPublicKey:
			der, err := x509.MarshalPKIXPublicKey(key.priv.PublicKey())
			if err != nil {
				return nil, err
			}
			result = pairingproto.LocalGetPublicKeyResult{PublicKey: der, Format: "der", Algorithm: key.info.Algorithm}
		case pairingproto.MethodLocalSign:
			p.signs++
			sig, err := key.priv.Sign(nil, in.Data, crypto.Hash(0))
			if err != nil {
				return nil, err
			}
			result = pairingproto.LocalSignResult{Signature: sig, Algorithm: key.info.Algorithm}
		default:
			return phoneRefusal(pairingproto.ErrorCodeMethodNotFound), nil
		}
	}
	data, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: req.ID, Result: data}, nil
}

func phoneRefusal(code int) *pairingproto.Response {
	return &pairingproto.Response{
		JSONRPC: pairingproto.JSONRPCVersion, ID: 1,
		Error: &pairingproto.RPCError{Code: code, Message: "refused"},
	}
}

// mldsaPhoneService returns a service whose only backend is the phone's, with
// the mock phone and the backend itself: the service's GenerateKey names no
// ML-DSA algorithm, so a test makes its keys on the backend.
func mldsaPhoneService(t *testing.T, hardware ...string) (*xkms.XKMSService, *mldsaPhone, *phone.Backend) {
	t.Helper()
	cfg, device, provider := mldsaPhoneConfig(t, hardware...)
	svc, err := xkms.NewService(cfg)
	require.NoError(t, err)
	return svc, device, provider
}

// mldsaPhoneConfig returns the config of such a service, with the mock phone
// and its backend.
func mldsaPhoneConfig(t *testing.T, hardware ...string) (*xkms.ServiceConfig, *mldsaPhone, *phone.Backend) {
	t.Helper()
	device := &mldsaPhone{hardware: map[string]bool{}, keys: map[string]mldsaPhoneKey{}}
	for _, name := range hardware {
		device.hardware[name] = true
	}
	provider, err := phone.NewBackend(&phone.Config{
		Transport:      phone.TransportBLE,
		DeviceAddress:  "AA:BB:CC:DD:EE:FF",
		NoiseStaticKey: types.SecretBytes("deadbeef01020304"),
		PhoneStaticKey: "cafebabe05060708",
	}, device)
	require.NoError(t, err)
	b, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	return &xkms.ServiceConfig{
		KeyUseAudit: audittest.Discard{}, Backends: map[string]xkms.Backend{"phone": b}, DefaultBackend: "phone",
	}, device, provider
}

// setKeySignaturePolicy gives svc an operator policy whose only rule is the
// one of the key-service-signature use.
func setKeySignaturePolicy(t *testing.T, svc *xkms.XKMSService, allowed []cryptoagility.Name, retired ...cryptoagility.Retirement) {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "so@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
	_, err = store.PutOperator(ctx, 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, Allowed: allowed, Retired: retired},
	}})
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
}

func phoneMLDSAAttrs(cn string, set types.QuantumAlgorithm) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN: cn, KeyType: types.KeyTypeSigning, StoreType: types.StorePhone, KeyAlgorithm: x509.MLDSA,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: set},
	}
}

func phoneSign(svc *xkms.XKMSService, keyID string) (*transport.SignResponse, error) {
	return svc.Sign(context.Background(), &transport.SignRequest{Backend: "phone", KeyID: keyID, Data: []byte("d")})
}

func phoneVerify(svc *xkms.XKMSService, keyID string, data, sig []byte) (*transport.VerifyResponse, error) {
	return svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "phone", KeyID: keyID, Data: data, Signature: sig})
}

// TestPhoneMLDSA_EachSetVerifiesThroughService: a key of each parameter set
// made on the phone signs, and the service verifies the signature.
func TestPhoneMLDSA_EachSetVerifiesThroughService(t *testing.T) {
	for _, set := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
	} {
		for _, level := range []types.AttestLevel{types.AttestLevelHardware, types.AttestLevelSoftware} {
			t.Run(string(set)+"/"+string(level), func(t *testing.T) {
				svc, device, provider := mldsaPhoneService(t, string(set))
				attrs := phoneMLDSAAttrs("pq", set)
				attrs.AttestLevel = level
				_, err := provider.GenerateKey(context.Background(), attrs)
				require.NoError(t, err)

				listed, err := provider.ListKeys(context.Background())
				require.NoError(t, err)
				require.Len(t, listed, 1)
				assert.Equal(t, level, listed[0].AttestLevel, "the listing says where the key is held")

				sig, err := phoneSign(svc, "pq")
				require.NoError(t, err)
				require.NoError(t, mldsa.Verify(device.keys["pq"].priv.PublicKey(), []byte("d"), sig.Signature, nil))
				resp, err := phoneVerify(svc, "pq", []byte("d"), sig.Signature)
				require.NoError(t, err)
				assert.True(t, resp.Valid)
				resp, err = phoneVerify(svc, "pq", []byte("other"), sig.Signature)
				require.NoError(t, err)
				assert.False(t, resp.Valid, "the signature is over its own message only")
			})
		}
	}
}

// TestPhoneMLDSA_ListedKeyIDRoundTrip: the key ID of a key the phone lists
// parses back to that key and signs and verifies with it.
func TestPhoneMLDSA_ListedKeyIDRoundTrip(t *testing.T) {
	ctx := context.Background()
	for _, set := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
	} {
		t.Run(string(set), func(t *testing.T) {
			cfg, device, provider := mldsaPhoneConfig(t, string(set))
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			require.NoError(t, xkms.Initialize(cfg))
			_, err := provider.GenerateKey(ctx, phoneMLDSAAttrs("pq", set))
			require.NoError(t, err)
			listed, err := provider.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)

			keyID := listed[0].KeyID()
			assert.Equal(t, "phone:signing:"+strings.ToLower(string(set))+":pq", keyID)
			parsed, err := xkms.ParseKeyIDToAttributes(keyID)
			require.NoError(t, err)
			assert.Equal(t, types.StorePhone, parsed.StoreType)
			assert.Equal(t, set, parsed.QuantumAttributes.Algorithm)

			sig, err := xkms.Sign(ctx, keyID, []byte("d"), nil)
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(device.keys["pq"].priv.PublicKey(), []byte("d"), sig, nil))
			require.NoError(t, xkms.Verify(ctx, keyID, []byte("d"), sig, nil))
		})
	}
}

// TestPhoneMLDSA_HardwareRefusalLeavesNoKey: a phone that makes ML-DSA-65 in
// hardware and ML-DSA-87 only in software refuses the latter, and holds no
// key afterwards.
func TestPhoneMLDSA_HardwareRefusalLeavesNoKey(t *testing.T) {
	_, device, provider := mldsaPhoneService(t, pairingproto.AlgorithmMLDSA65)
	_, err := provider.GenerateKey(context.Background(), phoneMLDSAAttrs("pq", types.QuantumAlgorithmMLDSA87))
	require.ErrorIs(t, err, phone.ErrHardwareBackingUnavailable)
	assert.Empty(t, device.keys)
}

// TestEnforce_PhoneMLDSA: the use of a phone's ML-DSA key follows the crypto
// policy, as every other ML-DSA key's does.
func TestEnforce_PhoneMLDSA(t *testing.T) {
	mldsa65 := cryptoagility.Name(types.QuantumAlgorithmMLDSA65)
	setup := func(t *testing.T) (*xkms.XKMSService, []byte) {
		t.Helper()
		svc, _, provider := mldsaPhoneService(t, pairingproto.AlgorithmMLDSA65)
		_, err := provider.GenerateKey(context.Background(), phoneMLDSAAttrs("pq", types.QuantumAlgorithmMLDSA65))
		require.NoError(t, err)
		sig, err := phoneSign(svc, "pq")
		require.NoError(t, err)
		return svc, sig.Signature
	}
	t.Run("allowed", func(t *testing.T) {
		svc, sig := setup(t)
		setKeySignaturePolicy(t, svc, []cryptoagility.Name{mldsa65})
		_, err := phoneSign(svc, "pq")
		require.NoError(t, err)
		resp, err := phoneVerify(svc, "pq", []byte("d"), sig)
		require.NoError(t, err)
		assert.True(t, resp.Valid)
	})
	t.Run("another set allowed", func(t *testing.T) {
		svc, sig := setup(t)
		setKeySignaturePolicy(t, svc, []cryptoagility.Name{cryptoagility.Name(types.QuantumAlgorithmMLDSA87)})
		_, err := phoneSign(svc, "pq")
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		_, err = phoneVerify(svc, "pq", []byte("d"), sig)
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	})
	t.Run("in grace", func(t *testing.T) {
		svc, sig := setup(t)
		setKeySignaturePolicy(t, svc, nil, cryptoagility.Retirement{Name: mldsa65, VerifyUntil: time.Now().Add(time.Hour)})
		_, err := phoneSign(svc, "pq")
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		resp, err := phoneVerify(svc, "pq", []byte("d"), sig)
		require.NoError(t, err)
		assert.True(t, resp.Valid)
	})
	t.Run("past grace", func(t *testing.T) {
		svc, sig := setup(t)
		setKeySignaturePolicy(t, svc, nil, cryptoagility.Retirement{Name: mldsa65, VerifyUntil: time.Now().Add(-time.Hour)})
		_, err := phoneVerify(svc, "pq", []byte("d"), sig)
		require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
	})
}

// TestEnforce_PhoneMLDSA_SignerHandles: a signer handle asks the crypto policy
// at each use, so one obtained before the policy changed follows it. A
// signature it refuses is not asked of the phone and is one denial event.
func TestEnforce_PhoneMLDSA_SignerHandles(t *testing.T) {
	ctx := context.Background()
	msg := []byte("d")
	for name, open := range map[string]func() (crypto.Signer, error){
		"SignerByID": func() (crypto.Signer, error) { return xkms.SignerByID(ctx, ":signing:ml-dsa-65:pq") },
		"Signer": func() (crypto.Signer, error) {
			return xkms.Signer(ctx, phoneMLDSAAttrs("pq", types.QuantumAlgorithmMLDSA65))
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, device, provider := mldsaPhoneConfig(t, pairingproto.AlgorithmMLDSA65)
			rec := &audittest.Recorder{}
			cfg.KeyUseAudit = rec
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			require.NoError(t, xkms.Initialize(cfg))
			svc, err := xkms.Get()
			require.NoError(t, err)
			_, err = provider.GenerateKey(ctx, phoneMLDSAAttrs("pq", types.QuantumAlgorithmMLDSA65))
			require.NoError(t, err)
			signer, err := open()
			require.NoError(t, err)

			setKeySignaturePolicy(t, svc, []cryptoagility.Name{cryptoagility.Name(types.QuantumAlgorithmMLDSA65)})
			sig, err := signer.Sign(nil, msg, crypto.Hash(0))
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(device.keys["pq"].priv.PublicKey(), msg, sig, nil))

			setKeySignaturePolicy(t, svc, []cryptoagility.Name{cryptoagility.Name(types.QuantumAlgorithmMLDSA87)})
			for use, sign := range map[string]func() ([]byte, error){
				"Sign":        func() ([]byte, error) { return signer.Sign(nil, msg, crypto.Hash(0)) },
				"SignMessage": func() ([]byte, error) { return crypto.SignMessage(signer, nil, msg, crypto.Hash(0)) },
			} {
				signs, events := device.signs, len(rec.Events())
				sig, err := sign()
				require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, use)
				assert.Nil(t, sig, use)
				assert.Equal(t, signs, device.signs, "%s: the phone is not asked to sign", use)
				recorded := rec.Events()
				require.Len(t, recorded, events+1, "%s: the refusal is one event", use)
				assert.Equal(t, audit.OutcomeDeny, recorded[events].Outcome, use)
				assert.Equal(t, xkms.KeyUseReasonPolicyDenied, recorded[events].Details["reason"], use)
			}
		})
	}
}

// TestEnforce_PhoneMLDSA_KeyIDHelpers: the package-level Sign and Verify ask
// the crypto policy about a phone's ML-DSA key too. A signature it refuses is
// not asked of the phone or saved, and is recorded as a denial, never as a use.
func TestEnforce_PhoneMLDSA_KeyIDHelpers(t *testing.T) {
	mldsa65 := cryptoagility.Name(types.QuantumAlgorithmMLDSA65)
	mldsa87 := cryptoagility.Name(types.QuantumAlgorithmMLDSA87)
	ctx := context.Background()
	const kid = ":signing:ml-dsa-65:pq"
	for _, tc := range []struct {
		name         string
		allowed      []cryptoagility.Name
		retired      []cryptoagility.Retirement
		sign, verify error
	}{
		{name: "allowed", allowed: []cryptoagility.Name{mldsa65}},
		{
			name: "another set allowed", allowed: []cryptoagility.Name{mldsa87},
			sign: cryptoagility.ErrNoAllowedAlgorithm, verify: cryptoagility.ErrNoAllowedAlgorithm,
		},
		{
			name: "in grace", retired: []cryptoagility.Retirement{{Name: mldsa65, VerifyUntil: time.Now().Add(time.Hour)}},
			sign: cryptoagility.ErrNoAllowedAlgorithm,
		},
		{
			name: "past grace", retired: []cryptoagility.Retirement{{Name: mldsa65, VerifyUntil: time.Now().Add(-time.Hour)}},
			sign: cryptoagility.ErrNoAllowedAlgorithm, verify: cryptoagility.ErrAlgorithmRetired,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, device, provider := mldsaPhoneConfig(t, pairingproto.AlgorithmMLDSA65)
			rec := &audittest.Recorder{}
			cfg.KeyUseAudit = rec
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			require.NoError(t, xkms.Initialize(cfg))
			svc, err := xkms.Get()
			require.NoError(t, err)
			attrs := phoneMLDSAAttrs("pq", types.QuantumAlgorithmMLDSA65)
			_, err = provider.GenerateKey(ctx, attrs)
			require.NoError(t, err)
			sig, err := xkms.Sign(ctx, kid, []byte("d"), nil)
			require.NoError(t, err)
			setKeySignaturePolicy(t, svc, tc.allowed, tc.retired...)
			signs, events := device.signs, len(rec.Events())

			signed, err := xkms.Sign(ctx, kid, []byte("d"), &xkms.SignOptions{BlobCN: "blob"})
			_, _, savedErr := cfg.Backends["phone"].SignerStore().GetSignature(&store.SignerOpts{KeyAttributes: attrs, BlobCN: "blob"})
			if tc.sign == nil {
				require.NoError(t, err)
				require.NoError(t, savedErr)
			} else {
				require.ErrorIs(t, err, tc.sign)
				assert.Nil(t, signed)
				assert.Equal(t, signs, device.signs, "the phone is not asked to sign")
				recorded := rec.Events()
				require.Len(t, recorded, events+1, "the refusal is one event")
				assert.Equal(t, audit.OutcomeDeny, recorded[events].Outcome, "no use is recorded")
				assert.Equal(t, xkms.KeyUseReasonPolicyDenied, recorded[events].Details["reason"])
				var notFound *store.ErrSignatureNotFound
				require.ErrorAs(t, savedErr, &notFound, "no signature is saved")
			}

			events = len(rec.Events())
			err = xkms.Verify(ctx, kid, []byte("d"), sig, nil)
			if tc.verify == nil {
				require.NoError(t, err)
				require.Error(t, xkms.Verify(ctx, kid, []byte("other"), sig, nil))
				return
			}
			require.ErrorIs(t, err, tc.verify)
			recorded := rec.Events()
			require.Len(t, recorded, events+1, "the refusal is one event")
			assert.Equal(t, audit.OutcomeDeny, recorded[events].Outcome, "no use is recorded")
			assert.Equal(t, xkms.KeyUseReasonPolicyDenied, recorded[events].Details["reason"])
		})
	}
}
