// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package xkms_test

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestSignVerify_QuantumMLDSA_RoundTrip signs and verifies through the
// service with a key held by the quantum backend.
func TestSignVerify_QuantumMLDSA_RoundTrip(t *testing.T) {
	qb, err := quantum.New(storage.New())
	if err != nil {
		t.Fatalf("quantum.New: %v", err)
	}
	b, err := xkms.New(&xkms.BackendConfig{Backend: qb, CertStorage: storage.New()})
	if err != nil {
		t.Fatalf("xkms.New: %v", err)
	}

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	if err := xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"quantum": b},
		DefaultBackend: "quantum",
	}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	for _, algo := range []struct {
		name string
		qa   types.QuantumAlgorithm
	}{
		{"ml-dsa-44", types.QuantumAlgorithmMLDSA44},
		{"ml-dsa-65", types.QuantumAlgorithmMLDSA65},
		{"ml-dsa-87", types.QuantumAlgorithmMLDSA87},
	} {
		t.Run(algo.name, func(t *testing.T) {
			cn := "qk-" + algo.name
			if _, err := qb.GenerateKey(context.Background(), &types.KeyAttributes{
				CN:                cn,
				KeyType:           types.KeyTypeSigning,
				StoreType:         types.StoreQuantum,
				KeyAlgorithm:      x509.MLDSA,
				QuantumAttributes: &types.QuantumAttributes{Algorithm: algo.qa},
			}); err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			keyID := "quantum:signing:" + algo.name + ":" + cn
			msg := []byte("quantum ML-DSA round trip")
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
		})
	}
}
