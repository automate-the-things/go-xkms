package truststore

import (
	"crypto/x509"
	"testing"
)

// TestClassifyCertificate_VMVendorRoots pins the vm-vendor rule: AMD's ARKs
// and Intel's SGX Root CA are VM evidence roots. The Intel root used to fall
// into the TPM manufacturer keyword match ("intel"), where it would have
// anchored TPM EK chains; the rule runs before that match. A TPM EK root of
// the same vendors stays tpm-manufacturer.
func TestClassifyCertificate_VMVendorRoots(t *testing.T) {
	cases := []struct {
		name string
		cn   string
		org  string
		isCA bool
		want CertPurpose
	}{
		{"AMD ARK-Milan", "ARK-Milan", "Advanced Micro Devices", true, PurposeVMVendor},
		{"AMD ARK-Genoa", "ARK-Genoa", "Advanced Micro Devices", true, PurposeVMVendor},
		{"Intel SGX Root CA", "Intel SGX Root CA", "Intel Corporation", true, PurposeVMVendor},
		{"AMD ARK not a CA", "ARK-Milan", "Advanced Micro Devices", false, PurposeGeneral},
		{"ARK name from another org", "ARK-Milan", "Example Corp", true, PurposeUserCA},
		{"Intel TPM EK root", "Intel TPM EK CA", "Intel Corporation", true, PurposeTPMManufacturer},
		{"AMD TPM EK root", "AMD TPM EK CA", "Advanced Micro Devices (AMD)", true, PurposeTPMManufacturer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := generateSelfSignedCert(t, tc.cn, []string{tc.org}, tc.isCA, nil, nil)
			if got := ClassifyCertificate(cert); got != tc.want {
				t.Errorf("ClassifyCertificate(CN=%q, O=%q, CA=%v) = %q, want %q",
					tc.cn, tc.org, tc.isCA, got, tc.want)
			}
		})
	}
}

// TestPurposeVMVendor_IsAValidAnchorPurpose pins that the store accepts the
// purpose on import and that it may anchor a trust decision.
func TestPurposeVMVendor_IsAValidAnchorPurpose(t *testing.T) {
	if PurposeVMVendor != "vm-vendor" {
		t.Fatalf("PurposeVMVendor = %q, want %q", PurposeVMVendor, "vm-vendor")
	}
	if !IsValidPurpose(PurposeVMVendor) {
		t.Errorf("IsValidPurpose(%q) = false, want true", PurposeVMVendor)
	}
	if !IsAnchorPurpose(PurposeVMVendor) {
		t.Errorf("IsAnchorPurpose(%q) = false, want true", PurposeVMVendor)
	}
}

// A vm-vendor root anchors VM evidence chains only: an AMD ARK or Intel's
// SGX root must never authenticate a TLS server, on either persistence layer.
func TestTLSRoots_ExcludeVMVendorRoots(t *testing.T) {
	file, err := NewFileStore(&FileStoreConfig{BaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	stores := map[string]interface {
		AddCertificateWithOptions(*x509.Certificate, *AddCertificateOptions) error
		TLSRoots() ([]*x509.Certificate, error)
		Close() error
	}{
		"file":    file,
		"backend": newTestBackendStore(t),
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if err := store.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
			}()
			userCA := generateTestCert(t, "user ca")
			vmRoot := generateTestCert(t, "ARK-Genoa")
			if err := store.AddCertificateWithOptions(userCA, &AddCertificateOptions{Purpose: PurposeUserCA}); err != nil {
				t.Fatalf("add user CA: %v", err)
			}
			if err := store.AddCertificateWithOptions(vmRoot, &AddCertificateOptions{Purpose: PurposeVMVendor}); err != nil {
				t.Fatalf("add vm-vendor root: %v", err)
			}
			roots, err := store.TLSRoots()
			if err != nil {
				t.Fatalf("TLSRoots: %v", err)
			}
			if len(roots) != 1 || roots[0].Subject.CommonName != "user ca" {
				names := make([]string, len(roots))
				for i, r := range roots {
					names[i] = r.Subject.CommonName
				}
				t.Fatalf("TLSRoots = %v, want only the user CA", names)
			}
		})
	}
}
