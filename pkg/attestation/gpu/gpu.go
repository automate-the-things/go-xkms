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

package gpu

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// FormatSPDMMeasurements is the evidence format of a confidential GPU
// attestation report: an SPDM 1.1 GET_MEASUREMENTS request and its signed
// response (DMTF DSP0274), with the GPU's certificate chain.
const FormatSPDMMeasurements = "gpu-spdm-measurements"

// ClaimsProfile names the claims a verified GPU report bound to a verified
// confidential VM report yields. [Verify] emits it only when
// [Options.VerifyVMReport] is set and verifies the VM report.
const ClaimsProfile = "gpu-confidential"

// ProfileGPUMeasured names the claims of a verified GPU report whose VM
// report is not verified: the GPU measurements are signed by the GPU, but
// nothing shows a confidential VM requested them.
const ProfileGPUMeasured = "gpu-measured"

// ClassMeasured is the class of a claim the GPU measured and signed.
const ClassMeasured = "measured"

// The confidential VM report formats a GPU report binds to. They are the
// formats pkg/enclaveprovider/confidentialvm's Attester returns.
const (
	VMFormatSEVSNPReport = "sev-snp-report"
	VMFormatTDXQuote     = "tdx-quote"
)

// NonceSize is the size of the SPDM requester nonce.
const NonceSize = 32

// Evidence is one GPU attestation report in [FormatSPDMMeasurements].
type Evidence struct {
	// Request is the SPDM GET_MEASUREMENTS request, signature requested.
	Request []byte
	// Response is the SPDM MEASUREMENTS response, signature included.
	Response []byte
	// CertChain is the GPU's certificate chain, DER, leaf first; the leaf
	// key signed Response.
	CertChain [][]byte
}

// VMReport is the confidential VM's report the GPU report binds to, as the
// platform returned it.
type VMReport struct {
	// Format is [VMFormatSEVSNPReport] or [VMFormatTDXQuote].
	Format string
	// Data is the SNP ATTESTATION_REPORT or the version-4 TD quote.
	Data []byte
}

// Options are the inputs of [Verify] that are not evidence.
type Options struct {
	// Roots holds the GPU vendor roots. A nil pool refuses every report.
	Roots *x509.CertPool
	// CurrentTime is the time certificates are checked at; zero is now.
	CurrentTime time.Time
	// Nonce is the verifier's own fresh challenge, the nonce the GPU request
	// must carry. A zero (empty) nonce refuses every report.
	Nonce [NonceSize]byte
	// VerifyVMReport verifies the VM report's signature and platform: an
	// SNP report to the AMD root, a TD quote to the Intel root, under the
	// caller's policy. It returns nil only for a report it verified. When it
	// is set and returns nil, a bound GPU report yields [ClaimsProfile]; when
	// it returns an error, [Verify] refuses with [ErrVMReport]. When it is
	// nil, the VM report stays unverified bytes and a bound GPU report yields
	// [ProfileGPUMeasured].
	VerifyVMReport func(VMReport) error
}

// Measurement is one signed SPDM measurement block.
type Measurement struct {
	// Index is the block's measurement index.
	Index uint8
	// Class is [ClassMeasured].
	Class string
	// ValueType is the DMTF measurement value type.
	ValueType uint8
	// Value is the measurement value.
	Value []byte
}

// Claims are the claims of a verified GPU report bound to a VM report.
type Claims struct {
	// Profile is [ClaimsProfile] when VMReportVerified, else
	// [ProfileGPUMeasured].
	Profile string
	// VMReportVerified reports whether [Options.VerifyVMReport] verified
	// the VM report's signature and platform. It is false when no VM report
	// verifier was given: the VM report is then unverified bytes.
	VMReportVerified bool
	// Nonce is the requester nonce, the value bound to the VM report.
	Nonce [NonceSize]byte
	// Measurements are the signed measurement blocks in report order.
	Measurements []Measurement
	// OpaqueData is the response's vendor opaque data, signed, uninterpreted.
	OpaqueData []byte
	// Device is the GPU's leaf certificate.
	Device *x509.Certificate
}

// Errors [Verify] refuses with; each refusal matches one of them.
var (
	ErrMalformed = errors.New("gpu: malformed report")
	ErrChain     = errors.New("gpu: certificate chain does not reach a vendor root")
	ErrSignature = errors.New("gpu: report signature does not verify")
	ErrVMReport  = errors.New("gpu: unusable VM report")
	ErrUnbound   = errors.New("gpu: report not bound to the VM report")
	ErrNonce     = errors.New("gpu: report not for the verifier's challenge nonce")
)

// Verify verifies ev and its binding to vm, and returns its claims. It
// refuses, in this order: a report that does not parse as an SPDM 1.1
// GET_MEASUREMENTS exchange with a signature requested ([ErrMalformed]); a
// certificate chain whose leaf is a CA or lacks the digitalSignature key
// usage, or that does not reach a root in opts.Roots at opts.CurrentTime
// ([ErrChain]); a response whose ECDSA signature by the
// leaf key, over the request and the unsigned response hashed by the leaf's
// curve, does not verify ([ErrSignature]); a request nonce that is not
// opts.Nonce, or an empty opts.Nonce ([ErrNonce]); a VM report that is not an SNP
// report or a version-4 TD quote ([ErrVMReport]); and a VM report whose
// report data is not the requester nonce followed by the evidence digest of
// ev the package documentation defines ([ErrUnbound]), so a VM report binds
// only the one GPU report it was asked for, never another GPU report under
// the same challenge; and, when opts.VerifyVMReport is set, a VM report it does
// not verify ([ErrVMReport], wrapping its error).
//
// Verify checks no VM report signature or platform itself. Without
// opts.VerifyVMReport anyone can build VM report bytes that carry the
// nonce, so Verify returns [ProfileGPUMeasured] with VMReportVerified
// false; only a VM report opts.VerifyVMReport verified yields
// [ClaimsProfile] with VMReportVerified true.
func Verify(ev Evidence, vm VMReport, opts Options) (*Claims, error) {
	ex, err := parseExchange(ev.Request, ev.Response)
	if err != nil {
		return nil, err
	}
	leaf, err := verifyChain(ev.CertChain, opts)
	if err != nil {
		return nil, err
	}
	if err := verifySignature(leaf, ex); err != nil {
		return nil, err
	}
	var empty [NonceSize]byte
	if opts.Nonce == empty {
		return nil, ErrNonce
	}
	if subtle.ConstantTimeCompare(ex.nonce[:], opts.Nonce[:]) != 1 {
		return nil, ErrNonce
	}
	reportData, err := vmReportData(vm)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(reportData[:NonceSize], ex.nonce[:]) != 1 {
		return nil, ErrUnbound
	}
	digest := evidenceDigest(ev)
	if subtle.ConstantTimeCompare(reportData[NonceSize:], digest[:]) != 1 {
		return nil, ErrUnbound
	}
	profile, verified := ProfileGPUMeasured, false
	if opts.VerifyVMReport != nil {
		if err := opts.VerifyVMReport(vm); err != nil {
			return nil, fmt.Errorf("%w: %s report not verified: %w", ErrVMReport, vm.Format, err)
		}
		profile, verified = ClaimsProfile, true
	}
	return &Claims{
		Profile:          profile,
		VMReportVerified: verified,
		Nonce:            ex.nonce,
		Measurements:     ex.measurements,
		OpaqueData:       ex.opaque,
		Device:           leaf,
	}, nil
}

// evidenceDigestLabel separates [evidenceDigest] from every other use of
// SHA-256 over the same bytes.
const evidenceDigestLabel = "go-xkms gpu-evidence report-data v1\x00"

// evidenceDigest is the SHA-256 commitment to ev a VM report carries: over a
// domain label, then the request, the signed response and each certificate
// of the chain, leaf first, each preceded by its length as a big-endian
// uint64, the certificates preceded by their count. It commits to the
// measurements, the nonce, the signature and the device key, so two GPU
// reports that differ in any of them have different digests.
func evidenceDigest(ev Evidence) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(evidenceDigestLabel))
	var n [8]byte
	put := func(b []byte) {
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	put(ev.Request)
	put(ev.Response)
	binary.BigEndian.PutUint64(n[:], uint64(len(ev.CertChain)))
	h.Write(n[:])
	for _, der := range ev.CertChain {
		put(der)
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// boundReportData is the 64-byte report data a confidential VM asks its platform
// to attest over to bind ev, the GPU report it requested with nonce: the
// nonce followed by [evidenceDigest] of ev. A guest gets ev from its GPU
// first, then requests its SNP report or TD quote over boundReportData; a VM
// report verifier checks the VM report over the same bytes.
func boundReportData(nonce [NonceSize]byte, ev Evidence) [2 * NonceSize]byte {
	var out [2 * NonceSize]byte
	copy(out[:NonceSize], nonce[:])
	d := evidenceDigest(ev)
	copy(out[NonceSize:], d[:])
	return out
}
