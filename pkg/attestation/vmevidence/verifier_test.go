package vmevidence_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

func TestNewVerifier_RefusesANilLister(t *testing.T) {
	if _, err := vmevidence.NewVerifier(nil); err == nil {
		t.Fatal("NewVerifier(nil) returned no error")
	}
}

func TestVerify_RefusesAnUnknownFormat(t *testing.T) {
	roots := newRoots(truststore.PurposeVMVendor)
	v := newVerifier(t, roots)
	for _, format := range []string{"", "sgx-quote", "SEV-SNP-REPORT"} {
		_, err := v.Verify(context.Background(), enclave.Evidence{Format: format, Data: []byte{1}}, nil, testNonce)
		if !errors.Is(err, vmevidence.ErrUnknownFormat) {
			t.Errorf("Verify of format %q: err = %v, want ErrUnknownFormat", format, err)
		}
	}
	if roots.reads != 0 {
		t.Errorf("store reads = %d, want 0 for an unknown format", roots.reads)
	}
}

func TestVerify_HonoursACanceledContext(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	roots := newRoots(truststore.PurposeVMVendor, f.ark)
	v := newVerifier(t, roots)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := v.Verify(ctx, snpEvidence(f.report(t, testNonce)), f.chain(), testNonce)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if roots.reads != 0 {
		t.Errorf("store reads = %d, want 0 after a canceled context", roots.reads)
	}
}
