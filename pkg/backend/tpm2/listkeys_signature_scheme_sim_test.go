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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ListKeys reports an RSA key's signature algorithm from the scheme its
// public area fixes: an RSASSA key lists as PKCS#1 v1.5, a fixed-PSS key as
// RSASSA-PSS, and a key with no fixed scheme lists none (it signs the
// padding its caller asks for).
func TestListKeys_RSASignatureAlgorithmFollowsTheScheme(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	tests := []struct {
		name  string
		attrs *types.KeyAttributes
		want  x509.SignatureAlgorithm
	}{
		{"rsassa", &types.KeyAttributes{
			CN: "rsassa", KeyAlgorithm: x509.RSA, KeyType: types.KeyTypeLAK, StoreType: types.StoreTPM2,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		}, x509.SHA256WithRSA},
		{"rsapss", &types.KeyAttributes{
			CN: "rsapss", KeyAlgorithm: x509.RSA, KeyType: types.KeyTypeSigning, StoreType: types.StoreTPM2,
			SignatureAlgorithm: x509.SHA256WithRSAPSS, RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		}, x509.SHA256WithRSAPSS},
		{"rsa-null", &types.KeyAttributes{
			CN: "rsa-null", KeyAlgorithm: x509.RSA, KeyType: types.KeyTypeSigning, StoreType: types.StoreTPM2,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		}, x509.UnknownSignatureAlgorithm},
	}
	for _, tt := range tests {
		if _, err := backend.GenerateKey(ctx, tt.attrs); err != nil {
			t.Fatalf("GenerateKey(%s): %v", tt.name, err)
		}
	}
	listed, err := backend.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var found *types.KeyAttributes
			for _, ka := range listed {
				if ka.CN == tt.attrs.CN {
					found = ka
				}
			}
			if found == nil {
				t.Fatalf("ListKeys did not report %q", tt.attrs.CN)
			}
			if found.SignatureAlgorithm != tt.want {
				t.Errorf("SignatureAlgorithm = %v, want %v", found.SignatureAlgorithm, tt.want)
			}
		})
	}
}
