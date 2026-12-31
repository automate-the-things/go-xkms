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

package phone

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestBackend_GenerateKey_MLDSA_ContradictingAttributes: a request that names
// an ML-DSA parameter set and another kind of key is refused before anything
// is sent to the phone; one that names only the set is an ML-DSA request.
func TestBackend_GenerateKey_MLDSA_ContradictingAttributes(t *testing.T) {
	_, der := mldsaTestKey(t, mldsa.MLDSA65())
	var sent []string
	b := newTestBackend(t, SenderFunc(func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		var params pairingproto.LocalGenerateKeyParams
		decodeParams(t, req, &params)
		sent = append(sent, params.Algorithm)
		return mockSuccessResponse(pairingproto.LocalGenerateKeyResult{
			KeyID: params.KeyID, PublicKeyDER: der, Algorithm: pairingproto.AlgorithmMLDSA65,
			SecurityLevel: pairingproto.SecurityLevelTEE,
		}), nil
	}))

	for name, change := range map[string]func(*types.KeyAttributes){
		"RSA":        func(a *types.KeyAttributes) { a.KeyAlgorithm = x509.RSA },
		"ECDSA":      func(a *types.KeyAttributes) { a.KeyAlgorithm = x509.ECDSA },
		"Ed25519":    func(a *types.KeyAttributes) { a.KeyAlgorithm = x509.Ed25519 },
		"a curve":    func(a *types.KeyAttributes) { a.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()} },
		"an RSA key": func(a *types.KeyAttributes) { a.RSAAttributes = &types.RSAAttributes{KeySize: 2048} },
		"a cipher":   func(a *types.KeyAttributes) { a.SymmetricAlgorithm = types.SymmetricAES256GCM },
	} {
		attrs := mldsaAttrs("k", types.QuantumAlgorithmMLDSA65)
		change(attrs)
		if _, err := b.GenerateKey(context.Background(), attrs); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("ML-DSA-65 and %s: err = %v, want ErrUnsupportedAlgorithm", name, err)
		}
	}
	if len(sent) != 0 {
		t.Errorf("refused requests were sent to the phone as %v", sent)
	}

	attrs := mldsaAttrs("k", types.QuantumAlgorithmMLDSA65)
	attrs.KeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	if _, err := b.GenerateKey(context.Background(), attrs); err != nil {
		t.Errorf("parameter set alone: %v", err)
	}
	if len(sent) != 1 || sent[0] != pairingproto.AlgorithmMLDSA65 {
		t.Errorf("sent %v, want one %s request", sent, pairingproto.AlgorithmMLDSA65)
	}
}

// exportBackend returns a backend whose phone describes its key as info and
// answers a public key request with der, or its PEM or an opaque encoding of
// it, naming no algorithm there.
func exportBackend(t *testing.T, info pairingproto.KeyInfo, der []byte) *Backend {
	t.Helper()
	return newTestBackend(t, SenderFunc(func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		if req.Method == pairingproto.MethodLocalGetKeyInfo {
			return mockSuccessResponse(pairingproto.LocalGetKeyInfoResult{KeyInfo: info}), nil
		}
		var params pairingproto.LocalGetPublicKeyParams
		decodeParams(t, req, &params)
		return mockSuccessResponse(pairingproto.LocalGetPublicKeyResult{
			PublicKey: exportedAs(der, params.Format), Format: params.Format,
		}), nil
	}))
}

func exportedAs(der []byte, format string) []byte {
	switch format {
	case "der":
		return der
	case "pem":
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	default:
		return append([]byte(format+":"), der...)
	}
}

// TestBackend_ExportPublicKey_ChecksKey: in every format the exported key is
// the one the request names, also when the phone names no algorithm with it or
// calls the key by another name than the one it sends.
func TestBackend_ExportPublicKey_ChecksKey(t *testing.T) {
	_, der65 := mldsaTestKey(t, mldsa.MLDSA65())
	_, der44 := mldsaTestKey(t, mldsa.MLDSA44())
	rsaDER := generateTestRSAPublicKeyDER(t)
	ecDER := generateTestECDSAPublicKeyDER(t)
	named65 := mldsaAttrs("k", types.QuantumAlgorithmMLDSA65)
	setOnly := mldsaAttrs("k", types.QuantumAlgorithmMLDSA65)
	setOnly.KeyAlgorithm = x509.UnknownPublicKeyAlgorithm

	for _, tt := range []struct {
		name      string
		algorithm string
		der       []byte
		attrs     *types.KeyAttributes
		want      error
	}{
		{"the named set", "ML-DSA-65", der65, named65, nil},
		{"the set alone", "ML-DSA-65", der65, setOnly, nil},
		{"another set", "ML-DSA-65", der44, named65, ErrInvalidPublicKey},
		{"another set, set alone", "ML-DSA-65", der44, setOnly, ErrInvalidPublicKey},
		{"another family for the set", "ML-DSA-65", rsaDER, named65, ErrInvalidPublicKey},
		{"the named family", "ES256", ecDER, ecdsaP256Attrs("k"), nil},
		{"another family", "ES256", rsaDER, ecdsaP256Attrs("k"), ErrInvalidResponse},
		{"another family, unnamed by the phone", "", rsaDER, ecdsaP256Attrs("k"), ErrInvalidResponse},
	} {
		info := pairingproto.KeyInfo{KeyID: "k", Algorithm: tt.algorithm, SecurityLevel: pairingproto.SecurityLevelTEE}
		b := exportBackend(t, info, tt.der)
		for _, format := range []string{"der", "pem", "ssh", "cose"} {
			t.Run(tt.name+"/"+format, func(t *testing.T) {
				got, err := b.ExportPublicKey(context.Background(), tt.attrs, format)
				if !errors.Is(err, tt.want) {
					t.Fatalf("err = %v, want %v", err, tt.want)
				}
				if tt.want == nil && !bytes.Equal(got, exportedAs(tt.der, format)) {
					t.Error("the exported bytes are not the phone's")
				}
				if tt.want != nil && got != nil {
					t.Error("a refused export returned bytes")
				}
			})
		}
	}
}

// TestBackend_ExportPublicKey_MLDSA_Backing: an ML-DSA key held in software is
// exported only for a request that asks for a software key, as GetKey reads it.
func TestBackend_ExportPublicKey_MLDSA_Backing(t *testing.T) {
	_, der := mldsaTestKey(t, mldsa.MLDSA65())
	b := exportBackend(t, pairingproto.KeyInfo{
		KeyID: "k", Algorithm: pairingproto.AlgorithmMLDSA65, SecurityLevel: pairingproto.SecurityLevelSoftware,
	}, der)

	software := mldsaAttrs("k", types.QuantumAlgorithmMLDSA65)
	software.AttestLevel = types.AttestLevelSoftware
	for name, attrs := range map[string]*types.KeyAttributes{
		"hardware by default": mldsaAttrs("k", types.QuantumAlgorithmMLDSA65),
		"by name alone":       {CN: "k"},
		"software":            software,
	} {
		_, exportErr := b.ExportPublicKey(context.Background(), attrs, "der")
		_, getErr := b.GetKey(context.Background(), attrs)
		if (exportErr == nil) != (name == "software") {
			t.Errorf("%s: ExportPublicKey err = %v", name, exportErr)
		}
		if !errors.Is(exportErr, getErr) {
			t.Errorf("%s: ExportPublicKey err = %v, GetKey err = %v", name, exportErr, getErr)
		}
	}
}

// TestBackend_ExportPublicKey_BadInput: a request without attributes and a PEM
// answer that is not one public key are refused.
func TestBackend_ExportPublicKey_BadInput(t *testing.T) {
	ecDER := generateTestECDSAPublicKeyDER(t)
	one := exportedAs(ecDER, "pem")
	for name, answer := range map[string][]byte{
		"no PEM":     ecDER,
		"two blocks": append(bytes.Clone(one), one...),
		"other type": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER}),
	} {
		b := newTestBackend(t, SenderFunc(func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			if req.Method == pairingproto.MethodLocalGetKeyInfo {
				return mockSuccessResponse(pairingproto.KeyInfo{KeyID: "k", Algorithm: "ES256"}), nil
			}
			return mockSuccessResponse(pairingproto.LocalGetPublicKeyResult{PublicKey: answer}), nil
		}))
		if _, err := b.ExportPublicKey(context.Background(), ecdsaP256Attrs("k"), "pem"); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: err = %v, want ErrInvalidPublicKey", name, err)
		}
		if _, err := b.ExportPublicKey(context.Background(), nil, "der"); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("no attributes: err = %v, want ErrInvalidConfig", err)
		}
	}
}
