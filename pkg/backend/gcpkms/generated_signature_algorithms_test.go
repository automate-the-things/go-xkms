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

//go:build gcpkms

package gcpkms

import (
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// GeneratedSignatureAlgorithms names the one scheme of the template
// GenerateKey creates a key from, so a crypto policy judges a new key on the
// scheme it can sign with (#3211).
func TestGeneratedSignatureAlgorithms(t *testing.T) {
	b := &Backend{}
	for name, tc := range map[string]struct {
		attrs   *types.KeyAttributes
		want    []x509.SignatureAlgorithm
		limited bool
	}{
		"RSA default size": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA}, want: []x509.SignatureAlgorithm{x509.SHA256WithRSA}, limited: true},
		"RSA 4096": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 4096}},
			want: []x509.SignatureAlgorithm{x509.SHA256WithRSA}, limited: true},
		"RSA unsupported size": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 1024}},
			want: []x509.SignatureAlgorithm{}, limited: true},
		"P-256": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA}, want: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256}, limited: true},
		"P-384": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}},
			want: []x509.SignatureAlgorithm{x509.ECDSAWithSHA384}, limited: true},
		"P-521": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P521()}},
			want: []x509.SignatureAlgorithm{}, limited: true},
		"Ed25519": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.Ed25519}},
		"nil":     {},
	} {
		t.Run(name, func(t *testing.T) {
			got, limited := b.GeneratedSignatureAlgorithms(tc.attrs)
			if limited != tc.limited {
				t.Fatalf("limited = %v, want %v", limited, tc.limited)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}
