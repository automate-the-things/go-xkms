package vmevidence

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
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
	coll  *collateral.View
	now   func() time.Time
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithCollateral makes the Verifier check evidence against a tenant's
// collateral cache view: revocation lists for both vendors, and for a TDX
// quote the TCB info and the TD QE identity. The view never fetches, so
// verifying never uses the network. Without it, a Result says the
// collateral was not checked, and no appraisal affirms it.
func WithCollateral(view *collateral.View) Option {
	return func(v *Verifier) { v.coll = view }
}

// NewVerifier returns a Verifier that reads its roots from roots, under
// truststore.PurposeVMVendor, on every call.
func NewVerifier(roots truststore.PurposeLister, opts ...Option) (*Verifier, error) {
	if roots == nil {
		return nil, errors.New("vmevidence: nil trust-root lister")
	}
	v := &Verifier{roots: roots, now: time.Now}
	for _, opt := range opts {
		opt(v)
	}
	return v, nil
}

// Result holds the fields of evidence that Verify verified. It is not an
// appraisal: see the package documentation. A Verifier built without
// WithCollateral reads no AMD or Intel revocation list and no TCB info, so
// a revoked VCEK, VLEK or PCK still yields a Result whose
// CollateralChecked is false: no caller may trust one before it is
// appraised (AppraiseSNP for an SEV-SNP report, AppraiseTDX for a TDX
// quote; both refuse it).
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
	// chain is the verified certificate chain, leaf first, ending at the
	// trust-root store's vm-vendor root it anchors on: for an SEV-SNP
	// report the VCEK or VLEK, the ASK or ASVK, then the product's ARK.
	// When the collateral was checked it is the path that passed.
	// It stays private to the appraisal: its root is the trust store's own
	// certificate, which a caller must never be able to reach and modify.
	chain []*x509.Certificate
	// CollateralChecked is true when the tenant's collateral was read and
	// found current, and revokes no certificate of the chain.
	CollateralChecked bool
	// TCBStatus is the status Intel's TCB info gives the platform's TCB
	// level or its TDX module's, whichever is worse, for a TDX quote whose
	// collateral was checked; empty otherwise.
	TCBStatus string
	// qeStatus is the status Intel's TD QE identity gives the Quoting
	// Enclave's level, set when TCBStatus is (TDXAppraisal.QEStatus).
	qeStatus string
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

// verifyChain parses chain and returns every verified path, each leaf first
// and the store's root last. It verifies the leaf through the intermediates
// to a vm-vendor root read from the store now that is named as format's
// vendor root (rootFitsFormat): one purpose holds both vendors' roots, so an
// SNP chain never anchors on Intel's root nor a TDX chain on an AMD ARK.
func (v *Verifier) verifyChain(chain [][]byte, format string) ([][]*x509.Certificate, error) {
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
	rootPool := x509.NewCertPool()
	fitting := 0
	for _, r := range roots {
		if rootFitsFormat(r, format) {
			rootPool.AddCert(r)
			fitting++
		}
	}
	if fitting == 0 {
		return nil, fmt.Errorf("%w: the store holds no vm-vendor root for %s (of %d vm-vendor roots)", ErrChain, format, len(roots))
	}
	// A root among the supplied certificates is only an intermediate here:
	// x509 never anchors a chain on one, so only the store's roots anchor.
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	paths, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: inter,
		CurrentTime:   v.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	return paths, nil
}

// unrevokedPath returns the path of paths, the verified paths of one leaf,
// that the tenant's revocation lists accept: the shortest when several pass,
// so the order in which the certificates arrived decides nothing. A path
// passes only when it holds every list vendor's rule requires of it.
//
// A revocation found on any path refuses every path that has the revoked
// certificate's key below its root. A revoked leaf therefore refuses them
// all, and so does a revoked issuer of the leaf, whichever certificate of
// that key a path goes through, since a revoked key may be a compromised
// one. A revoked intermediate whose key a path does not have leaves that
// path alone.
//
// When no path passes, the error wraps collateral.ErrRevoked if any path met
// a revocation, and collateral.ErrCollateralUnavailable otherwise.
func (v *Verifier) unrevokedPath(vendor collateral.Vendor, paths [][]*x509.Certificate) ([]*x509.Certificate, error) {
	now := v.now()
	var revoked, unavailable error
	revokedKeys := make(map[string]bool)
	for _, path := range paths {
		// Each certificate is asked about with its issuer alone, so a list
		// missing elsewhere on the path hides no revocation.
		for i, cert := range path[:len(path)-1] {
			if err := v.coll.CheckRevocation(vendor, path[i:i+2], now); errors.Is(err, collateral.ErrRevoked) {
				revokedKeys[string(cert.RawSubjectPublicKeyInfo)] = true
				if revoked == nil {
					revoked = err
				}
			}
		}
	}
	hasRevokedKey := func(cert *x509.Certificate) bool {
		return revokedKeys[string(cert.RawSubjectPublicKeyInfo)]
	}
	shortestFirst := slices.Clone(paths)
	slices.SortStableFunc(shortestFirst, func(a, b []*x509.Certificate) int { return len(a) - len(b) })
	for _, path := range shortestFirst {
		if slices.ContainsFunc(path[:len(path)-1], hasRevokedKey) {
			continue
		}
		err := v.coll.CheckRevocation(vendor, path, now)
		if err == nil {
			return path, nil
		}
		if unavailable == nil {
			unavailable = err
		}
	}
	if revoked != nil {
		return nil, revoked
	}
	return nil, unavailable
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

// rootFitsFormat reports whether root is named as the vendor root of the
// evidence format: AMD's ARK (O "Advanced Micro Devices", CN "ARK-<product>")
// for an SEV-SNP report, Intel's SGX Root CA (O "Intel Corporation", CN
// "Intel SGX Root CA") for a TDX quote. These are the names the trust-root
// store files under the vm-vendor purpose.
func rootFitsFormat(root *x509.Certificate, format string) bool {
	org := strings.Join(root.Subject.Organization, " ")
	cn := root.Subject.CommonName
	switch format {
	case confidentialvm.FormatSEVSNPReport:
		return org == "Advanced Micro Devices" && strings.HasPrefix(cn, "ARK-")
	case confidentialvm.FormatTDXQuote:
		return org == "Intel Corporation" && cn == "Intel SGX Root CA"
	}
	return false
}
