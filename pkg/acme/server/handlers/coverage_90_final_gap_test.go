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
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestParseCryptoAgileEventTruncated tests parseCryptoAgileEvent with truncated data
func TestParseCryptoAgileEventTruncated(t *testing.T) {
	// Create truncated event data
	data := make([]byte, 4) // Only 4 bytes, needs at least 8 for PCR index + event type

	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20}, // SHA-1
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)

	assert.Error(t, err)
}

// TestParseLegacyEventBasic tests parseLegacyEvent with minimal event
func TestParseLegacyEventBasic(t *testing.T) {
	var buf bytes.Buffer

	// PCR index (4 bytes)
	binary.Write(&buf, binary.LittleEndian, uint32(0))

	// Event type (4 bytes)
	binary.Write(&buf, binary.LittleEndian, uint32(0x00000001))

	// Digest (20 bytes for SHA-1)
	digest := make([]byte, 20)
	buf.Write(digest)

	// Event size (4 bytes)
	binary.Write(&buf, binary.LittleEndian, uint32(4))

	// Event data
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04})

	reader := bytes.NewReader(buf.Bytes())
	entry, err := parseLegacyEvent(reader)

	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
}

// TestParseLegacyEventTruncated tests parseLegacyEvent with truncated data
func TestParseLegacyEventTruncated(t *testing.T) {
	data := make([]byte, 4) // Only 4 bytes, needs much more

	reader := bytes.NewReader(data)
	_, err := parseLegacyEvent(reader)

	assert.Error(t, err)
}

// TestNewEventLogValidationHookNoEventLog tests event log validation with no event log
func TestNewEventLogValidationHookNoEventLog(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: nil, // No required events
	}
	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: nil, // No event log
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip validation when no event log and no required events
}

// TestNewEventLogValidationHookNonTCG tests event log validation for non-TCG enrollment
func TestNewEventLogValidationHookNonTCG(t *testing.T) {
	policy := &EventLogPolicy{}
	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip for non-TCG
}

// TestParseTPMSignatureRSAPSSGap tests parseTPMSignature with RSA-PSS algorithm
func TestParseTPMSignatureRSAPSSGap(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSAPSS)   // RSAPSS algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash
	binary.Write(&buf, binary.BigEndian, uint16(4))      // sig size
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04})            // signature data

	alg, sigData, err := parseTPMSignature(buf.Bytes())
	assert.NoError(t, err)
	assert.Equal(t, TPMAlgRSAPSS, alg)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sigData)
}

// TestParseTPMSignatureECDSATruncatedR tests ECDSA with truncated R parameter
func TestParseTPMSignatureECDSATruncatedRGap(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // ECDSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash

	// R parameter truncated - claims 100 bytes but not enough data
	binary.Write(&buf, binary.BigEndian, uint16(100)) // R size

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestNewEventLogValidationHookRequiredEventsMissing tests event log with required events missing
func TestNewEventLogValidationHookRequiredEventsMissing(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{"EV_SEPARATOR"}, // Required event
	}
	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: nil, // No event log provided but required events specified
		},
	}

	err := hook(ctx)
	assert.Error(t, err) // Should fail when event log is required but not provided
}
