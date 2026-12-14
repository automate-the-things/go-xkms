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
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
)

// SPDM 1.1 (DMTF DSP0274) values of the GET_MEASUREMENTS exchange.
const (
	spdmVersion11          = 0x11
	codeGetMeasurements    = 0xE0
	codeMeasurements       = 0x60
	attrSignatureRequested = 0x01
	dmtfMeasurementSpec    = 0x01

	// requestSize is SPDMVersion, RequestResponseCode, Param1, Param2,
	// Nonce and SlotIDParam.
	requestSize = 4 + NonceSize + 1
	// allMeasurements is GET_MEASUREMENTS Param2 asking for every block.
	allMeasurements = 0xFF
	// slotIDMask selects the slot ID in the MEASUREMENTS response Param2.
	slotIDMask = 0x0F
	// responseHeaderSize is SPDMVersion, RequestResponseCode, Param1,
	// Param2, NumberOfBlocks and the 3-byte MeasurementRecordLength.
	responseHeaderSize = 8
	// blockHeaderSize is Index, MeasurementSpecification, MeasurementSize.
	blockHeaderSize = 4
	// dmtfHeaderSize is DMTFSpecMeasurementValueType and its 2-byte size.
	dmtfHeaderSize = 3
)

// Where the VM reports carry their 64-byte report data.
const (
	reportDataSize = 64

	// AMD SEV-SNP ABI ATTESTATION_REPORT: 0x4A0 bytes, VERSION at 0x00,
	// REPORT_DATA at 0x50.
	snpReportSize       = 0x4A0
	snpMinVersion       = 2
	snpReportDataOffset = 0x50

	// Intel TDX DCAP quote version 4: a 48-byte header (version at 0, TEE
	// type at 4) and a 584-byte TD report body whose REPORTDATA is at 520.
	tdxHeaderSize       = 48
	tdxBodySize         = 584
	tdxQuoteVersion     = 4
	tdxTEEType          = 0x81
	tdxReportDataOffset = tdxHeaderSize + 520
)

// exchange is a parsed GET_MEASUREMENTS request and response.
type exchange struct {
	request      []byte
	signed       []byte // the response without its signature
	signature    []byte
	nonce        [NonceSize]byte
	measurements []Measurement
	opaque       []byte
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, args...)...)
}

// parseExchange parses an SPDM 1.1 GET_MEASUREMENTS request that asks for a
// signature and the MEASUREMENTS response to it.
func parseExchange(req, resp []byte) (*exchange, error) {
	if len(req) != requestSize {
		return nil, malformed("request of %d bytes, want %d", len(req), requestSize)
	}
	if req[0] != spdmVersion11 {
		return nil, malformed("request SPDM version %#x, want %#x", req[0], spdmVersion11)
	}
	if req[1] != codeGetMeasurements {
		return nil, malformed("request code %#x, want GET_MEASUREMENTS %#x", req[1], codeGetMeasurements)
	}
	if req[2]&attrSignatureRequested == 0 {
		return nil, malformed("request asks for no signature")
	}
	if req[3] != allMeasurements {
		return nil, malformed("request Param2 %#x, want all measurements %#x", req[3], allMeasurements)
	}
	slot := req[requestSize-1]
	if len(resp) < responseHeaderSize {
		return nil, malformed("response of %d bytes", len(resp))
	}
	if resp[0] != req[0] {
		return nil, malformed("response SPDM version %#x, request %#x", resp[0], req[0])
	}
	if resp[1] != codeMeasurements {
		return nil, malformed("response code %#x, want MEASUREMENTS %#x", resp[1], codeMeasurements)
	}
	if got := resp[3] & slotIDMask; got != slot {
		return nil, malformed("response slot %d, request SlotIDParam %d", got, slot)
	}
	count := int(resp[4])
	recordLen := int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16
	rest := resp[responseHeaderSize:]
	if len(rest) < recordLen+NonceSize+2 {
		return nil, malformed("response truncated in its measurement record")
	}
	measurements, err := parseRecord(rest[:recordLen], count)
	if err != nil {
		return nil, err
	}
	rest = rest[recordLen+NonceSize:]
	opaqueLen := int(binary.LittleEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < opaqueLen {
		return nil, malformed("response truncated in its opaque data")
	}
	ex := &exchange{
		request:      req,
		signed:       resp[:len(resp)-len(rest)+opaqueLen],
		signature:    rest[opaqueLen:],
		measurements: measurements,
		opaque:       bytes.Clone(rest[:opaqueLen]),
	}
	copy(ex.nonce[:], req[4:4+NonceSize])
	return ex, nil
}

// parseRecord parses a measurement record of exactly count DMTF blocks.
func parseRecord(record []byte, count int) ([]Measurement, error) {
	var out []Measurement
	var seen [256]bool
	for len(record) > 0 {
		if len(record) < blockHeaderSize {
			return nil, malformed("measurement block header truncated")
		}
		index, spec := record[0], record[1]
		if seen[index] {
			return nil, malformed("measurement block index %d repeated", index)
		}
		seen[index] = true
		size := int(binary.LittleEndian.Uint16(record[2:4]))
		if len(record) < blockHeaderSize+size {
			return nil, malformed("measurement block %d truncated", index)
		}
		if spec != dmtfMeasurementSpec {
			return nil, malformed("measurement block %d specification %#x, want DMTF", index, spec)
		}
		m := record[blockHeaderSize : blockHeaderSize+size]
		if len(m) < dmtfHeaderSize || dmtfHeaderSize+int(binary.LittleEndian.Uint16(m[1:3])) != size {
			return nil, malformed("measurement block %d value size does not match its block", index)
		}
		out = append(out, Measurement{
			Index:     index,
			Class:     ClassMeasured,
			ValueType: m[0],
			Value:     bytes.Clone(m[dmtfHeaderSize:]),
		})
		record = record[blockHeaderSize+size:]
	}
	if len(out) == 0 {
		return nil, malformed("no measurement blocks")
	}
	if len(out) != count {
		return nil, malformed("%d measurement blocks, NumberOfBlocks %d", len(out), count)
	}
	return out, nil
}

// verifyChain parses chain, leaf first, and verifies the leaf to a root in
// opts.Roots through the rest.
func verifyChain(chain [][]byte, opts Options) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: no certificate chain", ErrChain)
	}
	if opts.Roots == nil {
		return nil, fmt.Errorf("%w: no vendor roots", ErrChain)
	}
	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, malformed("certificate %d: %v", i, err)
		}
		certs[i] = c
	}
	leaf := certs[0]
	if leaf.IsCA {
		return nil, fmt.Errorf("%w: device leaf is a CA certificate", ErrChain)
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: device leaf lacks the digitalSignature key usage", ErrChain)
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         opts.Roots,
		Intermediates: intermediates,
		CurrentTime:   opts.CurrentTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	return leaf, nil
}

// verifySignature verifies the response signature, r || s, by the leaf's
// ECDSA key over the hash of the request and the unsigned response.
func verifySignature(leaf *x509.Certificate, ex *exchange) error {
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: leaf key is %T, want ECDSA", ErrSignature, leaf.PublicKey)
	}
	transcript := append(bytes.Clone(ex.request), ex.signed...)
	var digest []byte
	switch bits := pub.Curve.Params().BitSize; bits {
	case 256:
		d := sha256.Sum256(transcript)
		digest = d[:]
	case 384:
		d := sha512.Sum384(transcript)
		digest = d[:]
	case 521:
		d := sha512.Sum512(transcript)
		digest = d[:]
	default:
		return fmt.Errorf("%w: leaf curve of %d bits", ErrSignature, bits)
	}
	size := (pub.Curve.Params().BitSize + 7) / 8
	if len(ex.signature) != 2*size {
		return malformed("signature of %d bytes, want %d", len(ex.signature), 2*size)
	}
	r := new(big.Int).SetBytes(ex.signature[:size])
	s := new(big.Int).SetBytes(ex.signature[size:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return ErrSignature
	}
	return nil
}

// vmReportData returns the 64-byte report data of an SNP report or a
// version-4 TD quote.
func vmReportData(vm VMReport) ([]byte, error) {
	switch vm.Format {
	case VMFormatSEVSNPReport:
		if len(vm.Data) < snpReportSize {
			return nil, fmt.Errorf("%w: SNP report of %d bytes, want %d", ErrVMReport, len(vm.Data), snpReportSize)
		}
		if v := binary.LittleEndian.Uint32(vm.Data); v < snpMinVersion {
			return nil, fmt.Errorf("%w: SNP report version %d", ErrVMReport, v)
		}
		return vm.Data[snpReportDataOffset : snpReportDataOffset+reportDataSize], nil
	case VMFormatTDXQuote:
		if len(vm.Data) < tdxHeaderSize+tdxBodySize {
			return nil, fmt.Errorf("%w: TD quote of %d bytes, want at least %d", ErrVMReport, len(vm.Data), tdxHeaderSize+tdxBodySize)
		}
		if v := binary.LittleEndian.Uint16(vm.Data); v != tdxQuoteVersion {
			return nil, fmt.Errorf("%w: TD quote version %d, want %d", ErrVMReport, v, tdxQuoteVersion)
		}
		if tee := binary.LittleEndian.Uint32(vm.Data[4:]); tee != tdxTEEType {
			return nil, fmt.Errorf("%w: quote TEE type %#x, want TDX %#x", ErrVMReport, tee, tdxTEEType)
		}
		return vm.Data[tdxReportDataOffset : tdxReportDataOffset+reportDataSize], nil
	}
	return nil, fmt.Errorf("%w: format %q, want %q or %q", ErrVMReport, vm.Format, VMFormatSEVSNPReport, VMFormatTDXQuote)
}
