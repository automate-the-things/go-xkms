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

func (p *phoneServiceBackend) Close() error { return p.phone.Close() }

func (p *phoneServiceBackend) Capabilities() types.Capabilities { return p.phone.Capabilities() }

func (p *phoneServiceBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return p.phone.Signer(ctx, attrs)
}

func (p *phoneServiceBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return p.phone.GetKey(ctx, attrs)
}

// TestSign_PhoneMLDSA_PureMessage checks that the service Sign helper hands a
// phone ML-DSA key the original message with crypto.Hash(0).
// initPhoneMLDSAService initialises the service with a phone backend whose
// ML-DSA-65 key "pq-key" is held by the returned private key.
func initPhoneMLDSAService(t *testing.T) *mldsa.PrivateKey {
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

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	if err := xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"phone": &phoneServiceBackend{phone: b}},
		DefaultBackend: "phone",
	}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	return priv
}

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
		"phone:signing:ML-DSA-65:pq-key",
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
