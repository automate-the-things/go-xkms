package snpchain_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/snpchain"
)

// The chains AMD issued (see the README beside the files) carry the names the
// rule expects: the leaf needs no list of its issuer, the ASK or ASVK does.
func TestNeedsIssuerList_GenuineMilanChains(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "collateral", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	parse := func(der []byte) *x509.Certificate {
		t.Helper()
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, tc := range []struct {
		name, leaf, issuers string
		at                  time.Time // within the validity of the whole chain
	}{
		{"VCEK", "amd-milan-vcek.der", "amd-milan-ask-ark.pem", time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)},
		{"VLEK", "amd-milan-vlek.der", "amd-milan-asvk-ark.pem", time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, rest := pem.Decode(read(tc.issuers))
			root, _ := pem.Decode(rest)
			leaf, ark := parse(read(tc.leaf)), parse(root.Bytes)
			roots, inter := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(ark)
			inter.AddCert(parse(issuer.Bytes))
			paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: tc.at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			if err != nil {
				t.Fatalf("verify the chain: %v", err)
			}
			if len(paths) != 1 || len(paths[0]) != 3 {
				t.Fatalf("paths = %v, want one of leaf, issuer and ARK", paths)
			}
			if snpchain.NeedsIssuerList(paths[0], 0) {
				t.Errorf("the leaf %q under %q needs its issuer's list", leaf.Subject.CommonName, paths[0][1].Subject.CommonName)
			}
			if !snpchain.NeedsIssuerList(paths[0], 1) {
				t.Errorf("%q needs no list of the ARK", paths[0][1].Subject.CommonName)
			}
		})
	}
}
