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

package evidence

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestParseVirtualTPMSubject_Refusals(t *testing.T) {
	digest := sha256.Sum256([]byte("host EK"))
	hexDigest := hex.EncodeToString(digest[:])

	// The last "@host:" separates, so an identifier may contain one.
	for _, id := range []string{"vm-17", "a@host:b"} {
		gotID, gotDigest, err := ParseVirtualTPMSubject(VirtualTPMSubject(id, digest))
		if err != nil || gotID != id || gotDigest != digest {
			t.Errorf("ParseVirtualTPMSubject of %q = %q, %x, %v", id, gotID, gotDigest, err)
		}
	}

	for name, subject := range map[string]string{
		"empty":                "",
		"no vm prefix":         "vm-17@host:" + hexDigest,
		"AK subject":           "ak-vm:vm-17@host:" + hexDigest,
		"no host":              "vm:vm-17",
		"no identifier":        "vm:@host:" + hexDigest,
		"no digest":            "vm:vm-17@host:",
		"short digest":         "vm:vm-17@host:" + hexDigest[2:],
		"long digest":          "vm:vm-17@host:" + hexDigest + "00",
		"digest in upper case": "vm:vm-17@host:" + strings.Repeat("AB", sha256.Size),
		"digest not hex":       "vm:vm-17@host:" + strings.Repeat("zz", sha256.Size),
	} {
		t.Run(name, func(t *testing.T) {
			id, got, err := ParseVirtualTPMSubject(subject)
			if !errors.Is(err, ErrVirtualTPMSubject) {
				t.Fatalf("err = %v, want ErrVirtualTPMSubject", err)
			}
			if id != "" || got != [sha256.Size]byte{} {
				t.Errorf("a refused subject returned %q, %x", id, got)
			}
		})
	}
}

func TestHasVirtualTPMPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
		want bool
	}{
		{"no certificate", nil, false},
		{"no policy", &x509.Certificate{}, false},
		{"another policy", &x509.Certificate{Policies: []x509.OID{OIDTCGVerifiedTPMRestrictedPolicy}}, false},
		{"virtual policy", &x509.Certificate{Policies: []x509.OID{OIDVirtualTPMPolicy}}, true},
		{"virtual policy after another", &x509.Certificate{Policies: []x509.OID{OIDTCGVerifiedTPMRestrictedPolicy, OIDVirtualTPMPolicy}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasVirtualTPMPolicy(tc.cert); got != tc.want {
				t.Errorf("HasVirtualTPMPolicy = %v, want %v", got, tc.want)
			}
		})
	}
}
