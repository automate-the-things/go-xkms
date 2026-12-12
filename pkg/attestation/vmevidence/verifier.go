package vmevidence

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// reportDataSize is the size of the SNP REPORT_DATA and of the TD
// REPORTDATA; the Attester zero-pads the nonce to it.
const reportDataSize = 64

// Verifier verifies confidential-VM evidence against the trust-root store's
// vm-vendor roots. It keeps no roots between calls.
type Verifier struct {
	roots truststore.PurposeLister
	now   func() time.Time
}

// NewVerifier returns a Verifier that reads its roots from roots, under
// truststore.PurposeVMVendor, on every call.
func NewVerifier(roots truststore.PurposeLister) (*Verifier, error) {
	if roots == nil {
		return nil, errors.New("vmevidence: nil trust-root lister")
	}
	return &Verifier{roots: roots, now: time.Now}, nil
}

// Result holds the fields of evidence that Verify verified. It is not an
// appraisal: see the package documentation.
type Result struct {
	// Format is the evidence format, one of confidentialvm's Format
	// constants.
	Format string
	// ReportData is the evidence's 64-byte report data: the nonce,
	// zero-padded.
	ReportData [reportDataSize]byte
	// Measurement is the SNP launch MEASUREMENT or the TD's MRTD (48
	// bytes).
	Measurement []byte
	// ReportedTCB is the SNP REPORTED_TCB, little-endian as the report
	// carries it; zero for a TDX quote.
	ReportedTCB uint64
	// ChipID is the SNP CHIP_ID (64 bytes); nil for a TDX quote.
	ChipID []byte
	// Leaf is the certificate whose key signed the evidence: a VCEK or a
	// VLEK, or for a TDX quote the PCK certificate, whose key signed the
	// Quoting Enclave's report.
	Leaf *x509.Certificate
}

// Verify verifies ev against chain and nonce. chain is the DER certificate
// chain of the evidence's signing key, leaf first; a root in it is ignored,
// since anchors come only from the store. An SNP report needs the chain (the
// VCEK or VLEK, then the ASK or ASVK). A TDX quote carries its PCK chain, so
// chain must be empty or equal it. nonce is the caller's challenge,
// 1 to 64 bytes, as passed to the Attester. Every refusal wraps one of the
// package's sentinels; a store error wraps ErrChain.
func (v *Verifier) Verify(ctx context.Context, ev enclave.Evidence, chain [][]byte, nonce []byte) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch ev.Format {
	case confidentialvm.FormatSEVSNPReport:
		return v.verifySNP(ev.Data, chain, nonce)
	case confidentialvm.FormatTDXQuote:
		return v.verifyTDX(ev.Data, chain, nonce)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownFormat, ev.Format)
	}
}

// verifyChain parses chain and verifies its leaf through the intermediates
// to a vm-vendor root read from the store now.
func (v *Verifier) verifyChain(chain [][]byte) (*x509.Certificate, error) {
	if len(chain) < 2 {
		return nil, fmt.Errorf("%w: want the leaf and its intermediates, got %d certificates", ErrChain, len(chain))
	}
	certs := make([]*x509.Certificate, 0, len(chain))
	for i, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate %d: %w", ErrChain, i, err)
		}
		certs = append(certs, cert)
	}
	roots, err := v.roots.CertificatesByPurpose(truststore.PurposeVMVendor)
	if err != nil {
		return nil, fmt.Errorf("%w: read vm-vendor roots: %w", ErrChain, err)
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: the store holds no vm-vendor root", ErrChain)
	}
	rootPool := x509.NewCertPool()
	for _, r := range roots {
		rootPool.AddCert(r)
	}
	// A root among the supplied certificates is only an intermediate here:
	// x509 never anchors a chain on one, so only the store's roots anchor.
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: inter,
		CurrentTime:   v.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	return certs[0], nil
}

// checkNonce compares the evidence's report data with the nonce,
// zero-padded, in constant time.
func checkNonce(reportData []byte, nonce []byte) error {
	if len(nonce) == 0 || len(nonce) > reportDataSize {
		return fmt.Errorf("%w: nonce of %d bytes", ErrNonceMismatch, len(nonce))
	}
	var want [reportDataSize]byte
	copy(want[:], nonce)
	if subtle.ConstantTimeCompare(reportData, want[:]) != 1 {
		return ErrNonceMismatch
	}
	return nil
}
