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

package tpm2

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/ecpoint"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestECDHZGen_NilKeyAttributes tests error handling for nil key attributes
func TestECDHZGen_NilKeyAttributes(t *testing.T) {
	tpm := &TPM2{}

	peerPoint := &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
	}

	_, err := tpm.ECDHZGen(nil, peerPoint, nil)
	if err != store.ErrInvalidKeyAttributes {
		t.Errorf("expected ErrInvalidKeyAttributes, got %v", err)
	}
}

// TestECDH_PadsX: a TPM may drop the leading zero bytes of the shared X, and
// the secret still comes back at the curve's field size.
func TestECDH_PadsX(t *testing.T) {
	key := func(curve tpm2.TPMECCCurve) *tpm2.TPMTPublic {
		return &tpm2.TPMTPublic{
			Type:       tpm2.TPMAlgECC,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{CurveID: curve}),
		}
	}
	point := func(size int) *tpm2.TPMSECCPoint {
		return &tpm2.TPMSECCPoint{X: tpm2.TPM2BECCParameter{Buffer: bytes.Repeat([]byte{0xa5}, size)}}
	}

	tests := map[string]struct {
		curve      tpm2.TPMECCCurve
		size, zero int
	}{
		"P-256 short by one":   {tpm2.TPMECCNistP256, 31, 1},
		"P-256 full width":     {tpm2.TPMECCNistP256, 32, 0},
		"P-384 short by two":   {tpm2.TPMECCNistP384, 46, 2},
		"P-521 short by three": {tpm2.TPMECCNistP521, 63, 3},
		// Go has no elliptic.Curve for these.
		"P-192 short by one":         {tpm2.TPMECCNistP192, 23, 1},
		"BN P-638 full width":        {tpm2.TPMECCBNP638, 80, 0},
		"SM2 P-256 short by one":     {tpm2.TPMECCSM2P256, 31, 1},
		"Brainpool P-512 full width": {tpm2.TPMECCBrainpoolP512R1, 64, 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := sharedSecretX(key(tt.curve), point(tt.size))
			if err != nil {
				t.Fatal(err)
			}
			want := append(make([]byte, tt.zero), point(tt.size).X.Buffer...)
			if !bytes.Equal(got, want) {
				t.Errorf("shared secret = %x, want %x", got, want)
			}
		})
	}

	if _, err := sharedSecretX(key(tpm2.TPMECCNistP256), point(33)); !errors.Is(err, ecpoint.ErrCoordinateTooLong) {
		t.Errorf("33-byte X on P-256: got %v, want ErrCoordinateTooLong", err)
	}
	if got, err := sharedSecretX(key(tpm2.TPMECCNistP256), point(0)); !errors.Is(err, ecpoint.ErrInvalidPoint) || got != nil {
		t.Errorf("empty X on P-256: got %x, %v, want ErrInvalidPoint", got, err)
	}
	if _, err := sharedSecretX(key(tpm2.TPMECCNone), point(32)); !errors.Is(err, ErrECCPublicArea) {
		t.Errorf("unknown curve: got %v, want ErrECCPublicArea", err)
	}
	if _, err := sharedSecretX(&tpm2.TPMTPublic{Type: tpm2.TPMAlgRSA}, point(32)); !errors.Is(err, ErrECCPublicArea) {
		t.Errorf("key without ECC parameters: got %v, want ErrECCPublicArea", err)
	}
}

// TestECCFieldSize_AgreesWithGo: every curve Go implements has the width Go
// gives it.
func TestECCFieldSize_AgreesWithGo(t *testing.T) {
	compared := 0
	for id := tpm2.TPMECCNone; id <= tpm2.TPMECCCurve448; id++ {
		curve, err := id.Curve()
		if err != nil {
			continue
		}
		compared++
		if got, ok := eccFieldSize(id); !ok || got != ecpoint.CoordinateSize(curve) {
			t.Errorf("%s: eccFieldSize = %d, %t, want %d", curve.Params().Name, got, ok, ecpoint.CoordinateSize(curve))
		}
	}
	if compared != 4 {
		t.Errorf("compared %d curves, want P-224, P-256, P-384 and P-521", compared)
	}
}

// TestECDHZGen_NilPeerPublicKey tests error handling for nil peer public key
func TestECDHZGen_NilPeerPublicKey(t *testing.T) {
	tpm := &TPM2{}

	keyAttrs := &types.KeyAttributes{
		CN: "test-key",
	}

	_, err := tpm.ECDHZGen(keyAttrs, nil, nil)
	if err != store.ErrInvalidPublicKey {
		t.Errorf("expected ErrInvalidPublicKey, got %v", err)
	}
}

// TestECDHZGen_InterfaceCompliance verifies the method exists on TPM2 type
func TestECDHZGen_InterfaceCompliance(t *testing.T) {
	// This test verifies at compile time that TPM2 implements the ECDHZGen method
	// that's required by the TrustedPlatformModule interface
	var _ TrustedPlatformModule = (*TPM2)(nil)
}

// TestRSADecrypt_NilKeyAttributes tests error handling for nil key
// attributes before any TPM command.
func TestRSADecrypt_NilKeyAttributes(t *testing.T) {
	tpm := &TPM2{}
	_, err := tpm.RSADecrypt(nil, nil, []byte{1})
	if err != store.ErrInvalidKeyAttributes {
		t.Errorf("expected ErrInvalidKeyAttributes, got %v", err)
	}
}
