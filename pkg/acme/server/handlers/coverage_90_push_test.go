//go:build codec_json

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package handlers

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEncodeJSONWithLoggerNilLogger(t *testing.T) {
	// Test with nil logger - should use slog.Default()
	rr := httptest.NewRecorder()
	data := map[string]string{"test": "value"}

	// Should not panic with nil logger
	encodeJSONWithLogger(rr, data, nil)

	// Verify JSON was written
	assert.Equal(t, http.StatusOK, rr.Code)
	var result map[string]string
	err := json.NewDecoder(rr.Body).Decode(&result)
	assert.NoError(t, err)
	assert.Equal(t, "value", result["test"])
}

// TestEncodeJSONWithLoggerEncodingError tests encodeJSONWithLogger with unencodable value
func TestEncodeJSONWithLoggerEncodingError(t *testing.T) {
	rr := httptest.NewRecorder()

	// Create a channel which cannot be JSON encoded
	unencodable := make(chan int)

	// Should log error but not panic
	encodeJSONWithLogger(rr, unencodable, nil)
}

// TestParseSpecIDEventTooShort tests parseSpecIDEvent with data too short
func TestParseSpecIDEventTooShort(t *testing.T) {
	// Data less than 28 bytes
	shortData := make([]byte, 20)
	_, err := parseSpecIDEvent(shortData)
	assert.Error(t, err)
	assert.Equal(t, ErrEventLogParsingFailed, err)
}

// TestParseSpecIDEventInvalidSignature tests parseSpecIDEvent with invalid signature
func TestParseSpecIDEventInvalidSignature(t *testing.T) {
	// Create data with wrong signature
	data := make([]byte, 32)
	copy(data[0:16], []byte("Wrong Signature!"))

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
	assert.Equal(t, ErrEventLogParsingFailed, err)
}

// TestParseSpecIDEventTooManyAlgorithms tests parseSpecIDEvent with too many algorithms
func TestParseSpecIDEventTooManyAlgorithms(t *testing.T) {
	// Create valid-looking data with too many algorithms
	var buf bytes.Buffer

	// Signature: "Spec ID Event03"
	sig := []byte("Spec ID Event03")
	buf.Write(sig)
	buf.WriteByte(0) // null terminator

	// platformClass (4 bytes)
	buf.Write([]byte{0, 0, 0, 0})

	// specVersionMinor (1), specVersionMajor (1), specErrata (1)
	buf.Write([]byte{0, 2, 0})

	// uintnSize (1 byte)
	buf.WriteByte(4)

	// numberOfAlgorithms (4 bytes) - set to >16
	binary.Write(&buf, binary.LittleEndian, uint32(20))

	_, err := parseSpecIDEvent(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrEventLogParsingFailed, err)
}

// TestParseTPMSignatureInvalidECDSA tests parseTPMSignature with truncated ECDSA signature
func TestParseTPMSignatureInvalidECDSA(t *testing.T) {
	// Create truncated ECDSA signature
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // sig algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x0004)) // hash
	// Missing R and S data
	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestParseTPMSignatureInvalidRSA tests parseTPMSignature with truncated RSA signature
func TestParseTPMSignatureInvalidRSA(t *testing.T) {
	// Create truncated RSA signature
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSASSA)   // sig algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // hash
	// Missing signature data
	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
}

// TestParseTPMSignatureUnknownAlgorithm tests parseTPMSignature with unknown algorithm
func TestParseTPMSignatureUnknownAlgorithm(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint16(0xFFFF)) // Unknown algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x0004)) // Some hash

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestNewQuoteValidationHookNonTCGCSR tests that the hook skips non-TCG enrollments
func TestNewQuoteValidationHookNonTCGCSR(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err)
}

// TestNewQuoteValidationHookEmptyProdCaData tests hook with empty ProdCaData
func TestNewQuoteValidationHookEmptyProdCaData(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil, // Empty
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip validation
}

// TestQuoteValidationErrorIs tests QuoteValidationError.Is method
func TestQuoteValidationErrorIs(t *testing.T) {
	err := &QuoteValidationError{Reason: "test error"}

	assert.True(t, err.Is(ErrQuoteInvalid))
	assert.False(t, err.Is(ErrEventLogParsingFailed))
}

// TestParseTPMSignatureValidRSA tests parseTPMSignature with valid RSA signature
func TestParseTPMSignatureValidRSA(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSASSA)   // RSASSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash
	binary.Write(&buf, binary.BigEndian, uint16(4))      // sig size
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04})            // signature data

	alg, sigData, err := parseTPMSignature(buf.Bytes())
	assert.NoError(t, err)
	assert.Equal(t, TPMAlgRSASSA, alg)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sigData)
}

// TestParseTPMSignatureValidECDSA tests parseTPMSignature with valid ECDSA signature
func TestParseTPMSignatureValidECDSA(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // ECDSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash

	// R parameter
	binary.Write(&buf, binary.BigEndian, uint16(2)) // R size
	buf.Write([]byte{0x01, 0x02})                   // R data

	// S parameter
	binary.Write(&buf, binary.BigEndian, uint16(2)) // S size
	buf.Write([]byte{0x03, 0x04})                   // S data

	alg, sigData, err := parseTPMSignature(buf.Bytes())
	assert.NoError(t, err)
	assert.Equal(t, TPMAlgECDSA, alg)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sigData)
}

// TestParseTPMSignatureTruncatedRSASigSize tests RSA with truncated signature size
func TestParseTPMSignatureTruncatedRSASigSize(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSASSA)   // RSASSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash
	binary.Write(&buf, binary.BigEndian, uint16(100))    // sig size claims 100 bytes
	buf.Write([]byte{0x01, 0x02})                        // but only 2 bytes provided

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestParseTPMSignatureECDSATruncatedS tests ECDSA with truncated S parameter
func TestParseTPMSignatureECDSATruncatedS(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // ECDSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash

	// R parameter
	binary.Write(&buf, binary.BigEndian, uint16(2)) // R size
	buf.Write([]byte{0x01, 0x02})                   // R data

	// S parameter truncated
	binary.Write(&buf, binary.BigEndian, uint16(100)) // S size claims 100 bytes
	buf.Write([]byte{0x03})                           // but only 1 byte provided

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}
