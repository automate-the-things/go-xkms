// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package xkms_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/phone"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func phoneResult(t *testing.T, result interface{}) *pairingproto.Response {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: 1, Result: json.RawMessage(data)}
}

// phoneServiceBackend exposes the phone backend's signing methods as an
// xkms.Backend; the methods Sign does not reach stay unimplemented.
type phoneServiceBackend struct {
	xkms.Backend
	phone *phone.Backend
}

func (p *phoneServiceBackend) Type() types.StoreType { return types.StorePhone }

func (p *phoneServiceBackend) KeyProvider() types.KeyProvider { return p.phone }

func (p *phoneServiceBackend) Close() error { return p.phone.Close() }

func (p *phoneServiceBackend) Capabilities() types.Capabilities { return p.phone.Capabilities() }

func (p *phoneServiceBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return p.phone.Signer(ctx, attrs)
}

func (p *phoneServiceBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return p.phone.GetKey(ctx, attrs)
}

func (p *phoneServiceBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return []*types.KeyAttributes{{
		CN:                "pq-key",
		KeyType:           types.KeyTypeSigning,
		StoreType:         types.StorePhone,
		KeyAlgorithm:      x509.MLDSA,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	}}, nil
}

// phoneMLDSAConfig returns the config of a service with a phone backend whose
// ML-DSA-65 key "pq-key" is held by the returned private key.
func phoneMLDSAConfig(t *testing.T) (*mldsa.PrivateKey, *xkms.ServiceConfig) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}

	sender := phone.SenderFunc(func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		switch req.Method {
		case pairingproto.MethodLocalGetKeyInfo:
			return phoneResult(t, pairingproto.LocalGetKeyInfoResult{KeyInfo: pairingproto.KeyInfo{
				Algorithm: pairingproto.AlgorithmMLDSA65, SecurityLevel: pairingproto.SecurityLevelStrongBox,
			}}), nil
		case pairingproto.MethodLocalGetPublicKey:
			return phoneResult(t, pairingproto.LocalGetPublicKeyResult{PublicKey: der}), nil
		case pairingproto.MethodLocalSign:
			var p pairingproto.LocalSignParams
			raw, err := json.Marshal(req.Params)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			sig, err := priv.Sign(nil, p.Data, crypto.Hash(0))
			if err != nil {
				return nil, err
			}
			return phoneResult(t, pairingproto.LocalSignResult{Signature: sig, Algorithm: pairingproto.AlgorithmMLDSA65}), nil
		default:
			return nil, errors.New("unexpected method " + req.Method)
		}
	})

	b, err := phone.NewBackend(&phone.Config{
		Transport:      phone.TransportBLE,
		DeviceAddress:  "AA:BB:CC:DD:EE:FF",
		NoiseStaticKey: types.SecretBytes("deadbeef01020304"),
		PhoneStaticKey: "cafebabe05060708",
	}, sender)
	if err != nil {
		t.Fatalf("phone.NewBackend: %v", err)
	}
	return priv, &xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"phone": &phoneServiceBackend{phone: b}},
		DefaultBackend: "phone",
	}
}

func initPhoneMLDSAService(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	priv, cfg := phoneMLDSAConfig(t)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	if err := xkms.Initialize(cfg); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	return priv
}

func TestTransportSignVerify_PhoneMLDSA_RoundTrip(t *testing.T) {
	_, cfg := phoneMLDSAConfig(t)
	svc, err := xkms.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	tr, err := embedded.NewWithService(svc)
	if err != nil {
		t.Fatalf("embedded.NewWithService: %v", err)
	}
	ctx := context.Background()
	msg := []byte("phone ML-DSA transport round trip")

	for _, hash := range []string{"", "NONE"} {
		signResp, err := tr.Sign(ctx, &transport.SignRequest{KeyID: "pq-key", Data: msg, Hash: hash})
		if err != nil {
			t.Fatalf("Sign(hash=%q): %v", hash, err)
		}
		ok, err := tr.Verify(ctx, &transport.VerifyRequest{KeyID: "pq-key", Data: msg, Signature: signResp.Signature, Hash: hash})
		if err != nil {
			t.Fatalf("Verify(hash=%q): %v", hash, err)
		}
		if !ok.Valid {
			t.Fatalf("Verify(hash=%q) = invalid, want valid: %s", hash, ok.Message)
		}
		bad, err := tr.Verify(ctx, &transport.VerifyRequest{KeyID: "pq-key", Data: []byte("another message"), Signature: signResp.Signature, Hash: hash})
		if err != nil {
			t.Fatalf("Verify other message (hash=%q): %v", hash, err)
		}
		if bad.Valid {
			t.Fatalf("Verify over another message (hash=%q) = valid, want invalid", hash)
		}
	}

	if _, err := tr.Sign(ctx, &transport.SignRequest{KeyID: "pq-key", Data: msg, DataIsDigest: true}); err == nil {
		t.Fatal("Sign with DataIsDigest = nil error, want refusal for pure ML-DSA")
	}
}

// TestTransportSignVerify_PhoneMLDSA_KeyIDNamesTheSet: over the embedded
// transport a full key ID finds the key it describes, whether the ID, the
// request or both name the backend. One that names another parameter set finds
// no key, and one that contradicts the request's backend is refused.
func TestTransportSignVerify_PhoneMLDSA_KeyIDNamesTheSet(t *testing.T) {
	_, cfg := phoneMLDSAConfig(t)
	cfg.Backends["paired"] = cfg.Backends["phone"]
	svc, err := xkms.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	tr, err := embedded.NewWithService(svc)
	if err != nil {
		t.Fatalf("embedded.NewWithService: %v", err)
	}
	ctx := context.Background()
	msg := []byte("the set a key ID names")
	byName, err := tr.Sign(ctx, &transport.SignRequest{KeyID: "pq-key", Data: msg})
	if err != nil {
		t.Fatalf("Sign by name alone: %v", err)
	}

	for _, tc := range []struct {
		backend, keyID string
		want           error
	}{
		{"", ":signing:ml-dsa-65:pq-key", nil},
		{"phone", ":signing:ml-dsa-65:pq-key", nil},
		{"", "phone:signing:ml-dsa-65:pq-key", nil},
		{"phone", "phone:signing:ml-dsa-65:pq-key", nil},
		{"paired", "phone:signing:ml-dsa-65:pq-key", nil},
		{"phone", ":::pq-key", nil},
		{"", ":signing:ml-dsa-44:pq-key", xkms.ErrKeyNotFound},
		{"phone", "phone:signing:ml-dsa-87:pq-key", xkms.ErrKeyNotFound},
		{"phone", ":signing:ecdsa-p256:pq-key", xkms.ErrKeyNotFound},
		{"phone", "software:signing:ml-dsa-65:pq-key", xkms.ErrBackendMismatch},
		{"", "software:signing:ml-dsa-65:pq-key", xkms.ErrBackendNotFound},
		{"phone", "phone:signing:pq-key", xkms.ErrKeyNotFound},
	} {
		t.Run(tc.backend+"/"+tc.keyID, func(t *testing.T) {
			signed, err := tr.Sign(ctx, &transport.SignRequest{Backend: tc.backend, KeyID: tc.keyID, Data: msg})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Sign err = %v, want %v", err, tc.want)
			}
			sig := byName.Signature
			if tc.want == nil {
				sig = signed.Signature
			}
			resp, err := tr.Verify(ctx, &transport.VerifyRequest{Backend: tc.backend, KeyID: tc.keyID, Data: msg, Signature: sig})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && !resp.Valid {
				t.Fatalf("Verify = invalid, want valid: %s", resp.Message)
			}
		})
	}
}

// TestSign_PhoneMLDSA_PureMessage checks that the service Sign helper hands a
// phone ML-DSA key the original message with crypto.Hash(0).
func TestSign_PhoneMLDSA_PureMessage(t *testing.T) {
	priv := initPhoneMLDSAService(t)

	msg := []byte("phone ML-DSA service message")
	sig, err := xkms.Sign(context.Background(), "pq-key", msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := mldsa.Verify(priv.PublicKey(), msg, sig, nil); err != nil {
		t.Fatalf("mldsa.Verify over the message: %v", err)
	}
}

// TestSignVerify_PhoneMLDSA_RoundTrip checks that Verify accepts a pure
// ML-DSA signature from Sign and refuses it over another message.
func TestSignVerify_PhoneMLDSA_RoundTrip(t *testing.T) {
	initPhoneMLDSAService(t)

	msg := []byte("phone ML-DSA round trip")
	sig, err := xkms.Sign(context.Background(), "pq-key", msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := xkms.Verify(context.Background(), "pq-key", msg, sig, nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := xkms.Verify(context.Background(), "pq-key", []byte("another message"), sig, nil); err == nil {
		t.Fatal("Verify over another message = nil, want error")
	}
}

func TestSignVerify_PhoneMLDSA_ExplicitKeyID(t *testing.T) {
	initPhoneMLDSAService(t)

	for _, keyID := range []string{
		":signing:ml-dsa-65:pq-key",
		":signing:ML-DSA-65:pq-key",
		":signing:mldsa65:pq-key",
	} {
		msg := []byte("explicit ML-DSA key ID")
		sig, err := xkms.Sign(context.Background(), keyID, msg, nil)
		if err != nil {
			t.Fatalf("Sign(%q): %v", keyID, err)
		}
		if err := xkms.Verify(context.Background(), keyID, msg, sig, nil); err != nil {
			t.Fatalf("Verify(%q): %v", keyID, err)
		}
		if err := xkms.Verify(context.Background(), keyID, []byte("another message"), sig, nil); err == nil {
			t.Fatalf("Verify(%q) over another message = nil, want error", keyID)
		}
	}
}

// TestSignVerify_PhoneMLDSA_KeyIDNamesTheSet: a key ID finds a phone's ML-DSA
// key by the key's own parameter set or by its name alone. One that names
// another set or another algorithm finds no key.
func TestSignVerify_PhoneMLDSA_KeyIDNamesTheSet(t *testing.T) {
	initPhoneMLDSAService(t)
	ctx := context.Background()
	msg := []byte("the set a key ID names")
	sig, err := xkms.Sign(ctx, "pq-key", msg, nil)
	if err != nil {
		t.Fatalf("Sign by name alone: %v", err)
	}

	for _, keyID := range []string{"pq-key", ":::pq-key", ":signing::pq-key", ":signing:ml-dsa-65:pq-key"} {
		if _, err := xkms.Sign(ctx, keyID, msg, nil); err != nil {
			t.Errorf("Sign(%q): %v", keyID, err)
		}
		if err := xkms.Verify(ctx, keyID, msg, sig, nil); err != nil {
			t.Errorf("Verify(%q): %v", keyID, err)
		}
	}
	for _, keyID := range []string{
		":signing:ml-dsa-44:pq-key", ":signing:ml-dsa-87:pq-key", ":signing:ecdsa-p256:pq-key",
	} {
		if _, err := xkms.Sign(ctx, keyID, msg, nil); !errors.Is(err, backend.ErrKeyNotFound) {
			t.Errorf("Sign(%q) err = %v, want ErrKeyNotFound", keyID, err)
		}
		if err := xkms.Verify(ctx, keyID, msg, sig, nil); !errors.Is(err, backend.ErrKeyNotFound) {
			t.Errorf("Verify(%q) err = %v, want ErrKeyNotFound", keyID, err)
		}
	}
}
