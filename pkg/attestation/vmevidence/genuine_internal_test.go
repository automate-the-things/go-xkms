package vmevidence

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

type genuineRoots []*x509.Certificate

func (r genuineRoots) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	return r, nil
}

// genuineLists is a tenant's cache that holds AMD's lists alone.
type genuineLists struct {
	SNPCollateral
	crls [][]byte
}

func (l genuineLists) AMDCRLs(context.Context, string) ([][]byte, error) { return l.crls, nil }

// A report a Milan machine signed, AMD's certificates for it and the list
// AMD publishes (see the README beside them) pass Verify and the appraisal's
// revocation check: AMD's own names meet the rule that lets a VCEK go without
// a list of its ASK.
func TestGenuineMilanVCEKEvidenceNeedsOnlyTheARKsList(t *testing.T) {
	dir := filepath.Join("..", "collateral", "testdata")
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	report, vcek, list := read("amd-milan-vcek-report.bin"), read("amd-milan-vcek.der"), read("amd-milan-ark.crl")
	ask, rest := pem.Decode(read("amd-milan-ask-ark.pem"))
	arkBlock, _ := pem.Decode(rest)
	ark, err := x509.ParseCertificate(arkBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// Within the validity of the list and of every certificate.
	at := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	verify := func(t *testing.T, lists ...[]byte) (*Result, error) {
		t.Helper()
		cache := collateral.NewCache(nil)
		if err := cache.Put("tenant-a", collateral.Bundle{RevocationLists: lists}); err != nil {
			t.Fatal(err)
		}
		v, err := NewVerifier(genuineRoots{ark}, WithCollateral(cache.Tenant("tenant-a")))
		if err != nil {
			t.Fatal(err)
		}
		v.now = func() time.Time { return at }
		return v.Verify(context.Background(), enclave.Evidence{Format: confidentialvm.FormatSEVSNPReport, Data: report},
			[][]byte{vcek, ask.Bytes}, []byte{1, 2, 3, 4, 5})
	}

	res, err := verify(t, list)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.CollateralChecked {
		t.Error("CollateralChecked is false")
	}
	if err := checkSNPRevocation(context.Background(), genuineLists{crls: [][]byte{list}}, "Milan", res.chain, res.paths, at); err != nil {
		t.Errorf("checkSNPRevocation: %v", err)
	}
	if _, err := verify(t); !errors.Is(err, collateral.ErrCollateralUnavailable) {
		t.Errorf("Verify without the ARK's list = %v, want ErrCollateralUnavailable", err)
	}
}
