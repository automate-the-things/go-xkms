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

package xkms_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/phone"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	xkms.SignEncodingCases = append(xkms.SignEncodingCases, xkms.SignEncodingCase{
		Backend:  "phone",
		HoldsKey: true,
		Provider: newSignEncodingPhone,
	})
}

// newSignEncodingPhone is the phone backend over a phone that holds one P-256
// key and signs with it in DER, as Android's SHA256withECDSA does.
func newSignEncodingPhone(t *testing.T) types.KeyProvider {
	t.Helper()
	key, der := xkms.NewSignEncodingKey(t)
	info := pairingproto.KeyInfo{KeyID: xkms.SignEncodingKeyID, KeyType: "signing", Algorithm: "ES256"}

	answer := func(req *pairingproto.Request) (interface{}, error) {
		switch req.Method {
		case pairingproto.MethodLocalListKeys:
			return pairingproto.LocalListKeysResult{Keys: []pairingproto.KeyInfo{info}}, nil
		case pairingproto.MethodLocalGetKeyInfo:
			return pairingproto.LocalGetKeyInfoResult{KeyInfo: info}, nil
		case pairingproto.MethodLocalGetPublicKey:
			return pairingproto.LocalGetPublicKeyResult{PublicKey: der, Format: "der", Algorithm: "ES256"}, nil
		case pairingproto.MethodLocalSign:
			raw, err := json.Marshal(req.Params)
			if err != nil {
				return nil, err
			}
			var params pairingproto.LocalSignParams
			if err := json.Unmarshal(raw, &params); err != nil {
				return nil, err
			}
			digest := sha256.Sum256(params.Data)
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
			return pairingproto.LocalSignResult{Signature: sig, Algorithm: "ES256"}, err
		default:
			return nil, phone.ErrProtocolError
		}
	}
	b, err := phone.NewBackend(&phone.Config{
		Transport:      phone.TransportBLE,
		DeviceAddress:  "AA:BB:CC:DD:EE:FF",
		NoiseStaticKey: types.SecretBytes("deadbeef01020304"),
		PhoneStaticKey: "cafebabe05060708",
	}, phone.SenderFunc(func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		result, err := answer(req)
		if err != nil {
			return nil, err
		}
		data, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: req.ID, Result: data}, nil
	}))
	require.NoError(t, err)
	return b
}
