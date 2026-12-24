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

package cryptoagility

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A unit certificate's subject key is one the certificate profile
// certifies and that signs its CSR: an ML-KEM key is never allowed or
// chosen for the unit-certificate-key use, keyed or keyless, so the SDK's
// negotiation agrees with discovery (finding 8 of the round-16 review).
func TestUnitCertificateKeyAdmitsOnlyCertifiableKeys(t *testing.T) {
	mlkem := Name(types.QuantumAlgorithmMLKEM768)
	ecdsa := Name(types.AlgorithmECDSA)
	mlkemKey := &Key{Algorithm: mlkem}

	for _, key := range []*Key{nil, mlkemKey} {
		allowed, err := Allowed(UseUnitCertificateKey, NewSet(mlkem), nil, nil, key)
		if err != nil {
			t.Fatalf("Allowed(key=%v): %v", key, err)
		}
		if allowed.Contains(mlkem) {
			t.Fatalf("Allowed(key=%v) kept %s for %s", key, mlkem, UseUnitCertificateKey)
		}
		if _, err := Choose(UseUnitCertificateKey, NewSet(mlkem), nil, nil, key); !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Fatalf("Choose(key=%v) over the sole ML-KEM candidate = %v, want ErrNoAllowedAlgorithm", key, err)
		}
	}
	allowed, err := Allowed(UseUnitCertificateKey, NewSet(mlkem, ecdsa), nil, nil, nil)
	if err != nil || !allowed.Contains(ecdsa) || len(allowed) != 1 {
		t.Fatalf("Allowed = %v, %v; want only %s", allowed, err, ecdsa)
	}

	x25519 := Name(types.CurveX25519)
	p384 := Name(types.CurveP384)
	curves, err := Allowed(UseUnitCertificateCurve, NewSet(x25519, p384), nil, nil, nil)
	if err != nil || curves.Contains(x25519) || !curves.Contains(p384) {
		t.Fatalf("curve Allowed = %v, %v; want %s without %s", curves, err, p384, x25519)
	}
}
