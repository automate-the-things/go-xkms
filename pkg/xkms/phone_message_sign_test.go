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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/phone"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	storagemocks "github.com/jeremyhahn/go-xkms/pkg/storage/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// phoneKeyAlgorithms are the keys the mock phone holds, named by their
// algorithm, and the hash each algorithm applies to what it signs.
var phoneKeyAlgorithms = map[string]crypto.Hash{
	"ES256": crypto.SHA256, "ES384": crypto.SHA384, "RS256": crypto.SHA256, "PS256": crypto.SHA256,
}

// hashingPhone is a mock phone that signs as Android does: it hashes the
// bytes it receives and signs that digest.
type hashingPhone struct {
	keys map[string]crypto.Signer

	// signed holds the data of every local.sign request that arrived.
	signed [][]byte
}

func (p *hashingPhone) SendRequest(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
	raw, err := json.Marshal(req.Params)
	if err != nil {
		return nil, err
	}
	var params struct {
		KeyID     string `json:"keyId"`
		Data      []byte `json:"data"`
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, err
	}

	var result any
	switch req.Method {
	case pairingproto.MethodLocalListKeys:
		var list pairingproto.LocalListKeysResult
		for name := range p.keys {
			list.Keys = append(list.Keys, pairingproto.KeyInfo{KeyID: name, KeyType: "signing", Algorithm: name})
		}
		result = list
	case pairingproto.MethodLocalGetKeyInfo:
		result = pairingproto.LocalGetKeyInfoResult{KeyInfo: pairingproto.KeyInfo{KeyID: params.KeyID, KeyType: "signing", Algorithm: params.KeyID}}
	case pairingproto.MethodLocalGetPublicKey:
		der, err := x509.MarshalPKIXPublicKey(p.keys[params.KeyID].Public())
		if err != nil {
			return nil, err
		}
		result = pairingproto.LocalGetPublicKeyResult{PublicKey: der, Format: "der", Algorithm: params.KeyID}
	case pairingproto.MethodLocalSign:
		p.signed = append(p.signed, params.Data)
		sig, err := p.keys[params.KeyID].Sign(rand.Reader, phoneDigest(params.Algorithm, params.Data), phoneSignerOpts(params.Algorithm))
		if err != nil {
			return nil, err
		}
		result = pairingproto.LocalSignResult{Signature: sig, Algorithm: params.Algorithm}
	default:
		return nil, errors.New("unexpected method " + req.Method)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: req.ID, Result: json.RawMessage(data)}, nil
}

func phoneDigest(algorithm string, data []byte) []byte {
	h := phoneKeyAlgorithms[algorithm].New()
	h.Write(data)
	return h.Sum(nil)
}

func phoneSignerOpts(algorithm string) crypto.SignerOpts {
	h := phoneKeyAlgorithms[algorithm]
	if algorithm == "PS256" {
		return &rsa.PSSOptions{Hash: h, SaltLength: rsa.PSSSaltLengthEqualsHash}
	}
	return h
}

// pssListingPhone is the phone backend with the RSA attributes of its PS256
// key filled in: the backend's own listing reports no key algorithm for a PSS
// key, and the service refuses PSS padding for a key it does not know as RSA.
type pssListingPhone struct{ *phone.Backend }

func (p pssListingPhone) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := p.Backend.ListKeys(ctx)
	for _, attrs := range keys {
		if attrs.CN == "PS256" {
			attrs.KeyAlgorithm = x509.RSA
			attrs.RSAAttributes = &types.RSAAttributes{KeySize: 2048}
		}
	}
	return keys, err
}

// setupPhoneService registers a phone backend over a hashing mock phone as
// the service's only backend.
func setupPhoneService(t *testing.T) (*xkms.XKMSService, *hashingPhone) {
	t.Helper()
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	device := &hashingPhone{keys: map[string]crypto.Signer{"ES256": p256, "ES384": p384, "RS256": rsaKey, "PS256": rsaKey}}

	provider, err := phone.NewBackend(&phone.Config{
		Transport:      phone.TransportBLE,
		DeviceAddress:  "AA:BB:CC:DD:EE:FF",
		NoiseStaticKey: types.SecretBytes("deadbeef01020304"),
		PhoneStaticKey: "cafebabe05060708",
	}, device)
	require.NoError(t, err)
	b, err := xkms.New(&xkms.BackendConfig{Backend: pssListingPhone{provider}, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"phone": b},
		DefaultBackend: "phone",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	return svc, device
}

// verifyPhoneSignature verifies sig over message with the standard library.
func verifyPhoneSignature(t *testing.T, device *hashingPhone, algorithm string, message, sig []byte) {
	t.Helper()
	digest := phoneDigest(algorithm, message)
	switch pub := device.keys[algorithm].Public().(type) {
	case *ecdsa.PublicKey:
		assert.True(t, ecdsa.VerifyASN1(pub, digest, sig), "the ECDSA signature does not verify")
	case *rsa.PublicKey:
		if algorithm == "PS256" {
			assert.NoError(t, rsa.VerifyPSS(pub, phoneKeyAlgorithms[algorithm], digest, sig, nil))
			return
		}
		assert.NoError(t, rsa.VerifyPKCS1v15(pub, phoneKeyAlgorithms[algorithm], digest, sig))
	}
}

// TestPhoneKey_SignsTheMessage checks that a signature a phone key makes
// through the service, through the package Sign helper and through a signer
// handle verifies with the standard library, for a phone that hashes the
// bytes it receives, and that the phone received the message itself.
func TestPhoneKey_SignsTheMessage(t *testing.T) {
	message := []byte("a message the phone hashes")
	for algorithm, h := range phoneKeyAlgorithms {
		t.Run(algorithm, func(t *testing.T) {
			svc, device := setupPhoneService(t)
			ctx := context.Background()

			req := &transport.SignRequest{Backend: "phone", KeyID: algorithm, Data: message, Hash: h.String()}
			opts := &xkms.SignOptions{Hash: h}
			if algorithm == "PS256" {
				req.Padding = "pss"
				opts.PSSOptions = &rsa.PSSOptions{Hash: h, SaltLength: rsa.PSSSaltLengthEqualsHash}
			}
			resp, err := svc.Sign(ctx, req)
			require.NoError(t, err)
			verifyPhoneSignature(t, device, algorithm, message, resp.Signature)

			sig, err := xkms.Sign(ctx, algorithm, message, opts)
			require.NoError(t, err)
			verifyPhoneSignature(t, device, algorithm, message, sig)

			signer, err := xkms.SignerByID(ctx, algorithm)
			require.NoError(t, err)
			sig, err = crypto.SignMessage(signer, rand.Reader, message, phoneSignerOpts(algorithm))
			require.NoError(t, err)
			verifyPhoneSignature(t, device, algorithm, message, sig)

			assert.Equal(t, [][]byte{message, message, message}, device.signed)
		})
	}
}

// TestAlgorithms_PhoneOffersItsCreationSchemes: a phone creates RSA keys as
// RS256, RS384 or RS512 and an ECDSA key for its curve's hash, so an
// inventory of only a phone offers no RSA-PSS signature.
func TestAlgorithms_PhoneOffersItsCreationSchemes(t *testing.T) {
	svc, _ := setupPhoneService(t)
	resp, err := svc.Algorithms(context.Background())
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		string(types.SigSHA256WithRSA), string(types.SigSHA384WithRSA), string(types.SigSHA512WithRSA),
		string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384), string(types.SigECDSAWithSHA512),
		string(types.SigEd25519),
	}, resp.Signatures)
}

// TestPhoneKey_RefusesADigest checks that a request that carries only a
// digest is refused with backend.ErrInvalidAlgorithm and that nothing
// reaches the phone to be signed.
func TestPhoneKey_RefusesADigest(t *testing.T) {
	for algorithm, h := range phoneKeyAlgorithms {
		t.Run(algorithm, func(t *testing.T) {
			svc, device := setupPhoneService(t)
			ctx := context.Background()
			digest := phoneDigest(algorithm, []byte("a message the caller hashed"))

			req := &transport.SignRequest{Backend: "phone", KeyID: algorithm, Data: digest, Hash: h.String(), DataIsDigest: true}
			if algorithm == "PS256" {
				req.Padding = "pss"
			}
			_, err := svc.Sign(ctx, req)
			require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)

			if algorithm != "PS256" { // the service itself refuses PSS without a hash
				_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "phone", KeyID: algorithm, Data: digest, Hash: "NONE"})
				require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
			}

			signer, err := xkms.SignerByID(ctx, algorithm)
			require.NoError(t, err)
			_, err = signer.Sign(rand.Reader, digest, phoneSignerOpts(algorithm))
			require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)

			if algorithm == "PS256" { // two hashes named: neither says how to hash the message
				_, err = xkms.Sign(ctx, algorithm, []byte("message"), &xkms.SignOptions{Hash: h, PSSOptions: &rsa.PSSOptions{Hash: crypto.SHA384}})
				require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
			}

			assert.Empty(t, device.signed, "a refused digest reached the phone")
		})
	}
}

// TestPhoneKey_SignsCertificateRequest checks that crypto/x509 makes a
// certificate request and a self-signed certificate that verify with a signer
// handle of a phone key.
func TestPhoneKey_SignsCertificateRequest(t *testing.T) {
	algorithms := map[string]x509.SignatureAlgorithm{
		"ES256": x509.ECDSAWithSHA256, "ES384": x509.ECDSAWithSHA384, "RS256": x509.SHA256WithRSA, "PS256": x509.SHA256WithRSAPSS,
	}
	for name, algorithm := range algorithms {
		t.Run(name, func(t *testing.T) {
			setupPhoneService(t)
			signer, err := xkms.SignerByID(context.Background(), name)
			require.NoError(t, err)

			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "phone"}, SignatureAlgorithm: algorithm,
			}, signer)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())

			template := &x509.Certificate{Subject: pkix.Name{CommonName: "phone"}, SignatureAlgorithm: algorithm}
			der, err = x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			require.NoError(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature))
		})
	}
}
