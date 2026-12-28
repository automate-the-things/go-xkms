package collateral_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
)

// The Milan certificates and the list AMD publishes (testdata/README.md) pass
// with that list alone, at a time within the validity of all of them. No list
// from within the VLEK's validity is held, so of its chain only the ASVK,
// which the same ARK list covers, is checked here.
func TestGenuineMilanCertificatesNeedOnlyTheARKsList(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("testdata", name))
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
	issuers := func(name string) []*x509.Certificate {
		t.Helper()
		first, rest := pem.Decode(read(name))
		second, _ := pem.Decode(rest)
		return []*x509.Certificate{parse(first.Bytes), parse(second.Bytes)}
	}
	at := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	cache := collateral.NewCache(nil)
	if err := cache.Put(tenantA, collateral.Bundle{RevocationLists: [][]byte{read("amd-milan-ark.crl")}}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	for _, tc := range []struct {
		name  string
		chain []*x509.Certificate
	}{
		{"VCEK, ASK, ARK", append([]*x509.Certificate{parse(read("amd-milan-vcek.der"))}, issuers("amd-milan-ask-ark.pem")...)},
		{"ASVK, ARK", issuers("amd-milan-asvk-ark.pem")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, c := range tc.chain {
				if at.Before(c.NotBefore) || at.After(c.NotAfter) {
					t.Fatalf("%q is not valid at %s", c.Subject.CommonName, at)
				}
				if i+1 < len(tc.chain) {
					if err := c.CheckSignatureFrom(tc.chain[i+1]); err != nil {
						t.Fatalf("%q: %v", c.Subject.CommonName, err)
					}
				}
			}
			if err := cache.Tenant(tenantA).CheckRevocation(collateral.VendorAMD, tc.chain, at); err != nil {
				t.Errorf("CheckRevocation with the ARK's list: %v", err)
			}
			if err := cache.Tenant(tenantB).CheckRevocation(collateral.VendorAMD, tc.chain, at); !errors.Is(err, collateral.ErrCollateralUnavailable) {
				t.Errorf("CheckRevocation without a list = %v, want ErrCollateralUnavailable", err)
			}
		})
	}
}
