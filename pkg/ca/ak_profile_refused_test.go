package ca

import (
	"context"
	"crypto/elliptic"
	"errors"
	"testing"
)

// Owner ruling 2026 (#3013): AK and IAK certificates are issued only through
// device enrollment. Generic issuance refuses the tcg-ak and tcg-iak profiles
// with ErrAKProfileRefused, whatever the case or surrounding space.

var akProfileNames = []string{
	ProfileNameTCGAttestationKey,
	ProfileNameTCGInitialAK,
	"TCG-AK",
	" tcg-iak ",
}

func TestIssueCertificateWithProfile_RefusesAKProfiles(t *testing.T) {
	c := setupTestCA(t)
	for _, profile := range akProfileNames {
		t.Run(profile, func(t *testing.T) {
			issued, err := c.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
				TenantID: testTenant,
				Subject:  Subject{CommonName: "ak-refused"},
				Signer:   newECKey(t, elliptic.P256()),
			}, profile)
			if !errors.Is(err, ErrAKProfileRefused) {
				t.Fatalf("err = %v, want ErrAKProfileRefused", err)
			}
			if issued != nil {
				t.Fatalf("issued = %v, want nil", issued)
			}
			if _, getErr := c.certStore.GetCertificate("ak-refused"); getErr == nil {
				t.Fatal("a refused AK request stored a certificate")
			}
		})
	}
}

func TestSignCSR_RefusesAKProfiles(t *testing.T) {
	c := setupTestCA(t)
	for _, profile := range akProfileNames {
		t.Run(profile, func(t *testing.T) {
			csrPEM := generateTestCSRPEM(t, "ak-csr-refused")
			cert, err := c.SignCSR(context.Background(), csrPEM, &SignOptions{Profile: profile, TenantID: testTenant})
			if !errors.Is(err, ErrAKProfileRefused) {
				t.Fatalf("SignCSR err = %v, want ErrAKProfileRefused", err)
			}
			if cert != nil {
				t.Fatalf("SignCSR cert = %v, want nil", cert)
			}

			cert, err = c.SignCSRRaw(context.Background(), csrPEM, profile, 0, testTenant)
			if !errors.Is(err, ErrAKProfileRefused) {
				t.Fatalf("SignCSRRaw err = %v, want ErrAKProfileRefused", err)
			}
			if cert != nil {
				t.Fatalf("SignCSRRaw cert = %v, want nil", cert)
			}
		})
	}
}

// The refusal names only the AK profiles: a CSR under another profile still
// signs.
func TestSignCSR_NonAKProfileStillSigns(t *testing.T) {
	c := setupTestCA(t)
	cert, err := c.SignCSRRaw(context.Background(), generateTestCSRPEM(t, "not-ak"), "", 0, testTenant)
	if err != nil {
		t.Fatalf("SignCSRRaw: %v", err)
	}
	if cert == nil {
		t.Fatal("SignCSRRaw returned no certificate")
	}
}
