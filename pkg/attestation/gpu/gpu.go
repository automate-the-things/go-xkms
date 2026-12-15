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
	"crypto/x509"
	"errors"
	"time"
)

// FormatSPDMMeasurements is the evidence format of a confidential GPU
// attestation report: an SPDM 1.1 GET_MEASUREMENTS request and its signed
// response (DMTF DSP0274), with the GPU's certificate chain.
const FormatSPDMMeasurements = "gpu-spdm-measurements"

// ClaimsProfile names the claims a verified GPU report yields.
const ClaimsProfile = "gpu-confidential"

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

// Claims are the [ClaimsProfile] claims of a verified, bound GPU report.
type Claims struct {
	// Profile is [ClaimsProfile].
	Profile string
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
)

// Verify verifies ev against the vendor roots in opts and its binding to vm.
func Verify(ev Evidence, vm VMReport, opts Options) (*Claims, error) {
	return nil, errors.New("gpu: not implemented")
}
