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
	"github.com/stretchr/testify/require"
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

// TestParseSpecIDEventValidMinimalPush tests parseSpecIDEvent with valid minimal data
func TestParseSpecIDEventValidMinimalPush(t *testing.T) {
	// This test provides complete, valid Spec ID Event data
	// "Spec ID Event03" signature + required fields
	data := []byte{
		// Signature: "Spec ID Event03" + null
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		// platformClass (4 bytes, little endian)
		0x00, 0x00, 0x00, 0x00,
		// specVersionMinor (1 byte)
		0x00,
		// specVersionMajor (1 byte)
		0x02,
		// specErrata (1 byte)
		0x00,
		// uintnSize (1 byte)
		0x04,
		// numberOfAlgorithms (4 bytes, little endian)
		0x02, 0x00, 0x00, 0x00,
		// Algorithm 1: SHA-1 (0x0004), digest size 20
		0x04, 0x00, 0x14, 0x00,
		// Algorithm 2: SHA-256 (0x000B), digest size 32
		0x0B, 0x00, 0x20, 0x00,
		// vendorInfoSize (1 byte)
		0x00,
	}

	algorithms, err := parseSpecIDEvent(data)
	assert.NoError(t, err)
	assert.Len(t, algorithms, 2)
	assert.Equal(t, uint16(0x0004), algorithms[0].AlgorithmID)
	assert.Equal(t, uint16(20), algorithms[0].DigestSize)
	assert.Equal(t, uint16(0x000B), algorithms[1].AlgorithmID)
	assert.Equal(t, uint16(32), algorithms[1].DigestSize)
}

// TestParseCryptoAgileEventValidPush tests parseCryptoAgileEvent with valid data
func TestParseCryptoAgileEventValidPush(t *testing.T) {
	// Build a valid crypto-agile event
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20}, // SHA-1
	}

	// Event structure:
	// - PCR index (4 bytes)
	// - Event type (4 bytes)
	// - Digest count (4 bytes)
	// - For each digest: alg ID (2 bytes) + digest
	// - Event data size (4 bytes)
	// - Event data
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID (SHA-1)
		0x04, 0x00,
	}
	// Add 20-byte digest
	digest := make([]byte, 20)
	data = append(data, digest...)
	// Event data size
	data = append(data, 0x04, 0x00, 0x00, 0x00)
	// Event data
	data = append(data, 0x01, 0x02, 0x03, 0x04)

	reader := bytes.NewReader(data)
	entry, err := parseCryptoAgileEvent(reader, algorithms)
	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
}

// TestParseSpecIDEventVendorInfo tests parseSpecIDEvent with vendor info
func TestParseSpecIDEventVendorInfo(t *testing.T) {
	// Create data with vendor info
	data := []byte{
		// Signature: "Spec ID Event03" + null
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		// platformClass (4 bytes, little endian)
		0x00, 0x00, 0x00, 0x00,
		// specVersionMinor (1 byte)
		0x00,
		// specVersionMajor (1 byte)
		0x02,
		// specErrata (1 byte)
		0x00,
		// uintnSize (1 byte)
		0x04,
		// numberOfAlgorithms (4 bytes, little endian)
		0x01, 0x00, 0x00, 0x00,
		// Algorithm 1: SHA-1 (0x0004), digest size 20
		0x04, 0x00, 0x14, 0x00,
		// vendorInfoSize (1 byte) - 4 bytes of vendor info
		0x04,
		// vendor info
		0x01, 0x02, 0x03, 0x04,
	}

	algorithms, err := parseSpecIDEvent(data)
	assert.NoError(t, err)
	assert.Len(t, algorithms, 1)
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

// TestParseSpecIDEventTooShortForSignature tests parseSpecIDEvent with data too short
func TestParseSpecIDEventTooShortForSignature(t *testing.T) {
	// Data too short for even the signature
	data := []byte{'S', 'p', 'e', 'c'}

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
}

// TestParseSpecIDEventInvalidSignaturePush tests parseSpecIDEvent with wrong signature
func TestParseSpecIDEventInvalidSignaturePush(t *testing.T) {
	// Invalid signature - not starting with "Spec ID Event03"
	data := []byte{
		'W', 'r', 'o', 'n', 'g', ' ', 'S', 'i',
		'g', 'n', 'a', 't', 'u', 'r', 'e', 0,
		// padding to make it long enough
		0x00, 0x00, 0x00, 0x00,
		0x00,
		0x02,
		0x00,
		0x04,
		0x01, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x14, 0x00,
		0x00,
	}

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
}

// TestParseSpecIDEventTruncatedAlgorithmsPush tests parseSpecIDEvent with truncated algorithm data
func TestParseSpecIDEventTruncatedAlgorithmsPush(t *testing.T) {
	// Valid signature but truncated before algorithm data
	data := []byte{
		// Signature: "Spec ID Event03" + null
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		// platformClass (4 bytes)
		0x00, 0x00, 0x00, 0x00,
		// specVersionMinor (1 byte)
		0x00,
		// specVersionMajor (1 byte)
		0x02,
		// specErrata (1 byte)
		0x00,
		// uintnSize (1 byte)
		0x04,
		// numberOfAlgorithms (4 bytes) - indicates 2 algorithms
		0x02, 0x00, 0x00, 0x00,
		// Only one algorithm provided (truncated)
		0x04, 0x00, 0x14, 0x00,
		// Missing second algorithm - truncated
	}

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
}

// TestParseCryptoAgileEventTruncatedDigestPush tests parseCryptoAgileEvent with truncated digest
func TestParseCryptoAgileEventTruncatedDigestPush(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20}, // SHA-1
	}

	// Event with truncated digest
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID (SHA-1)
		0x04, 0x00,
		// Only 5 bytes of digest instead of 20
		0x01, 0x02, 0x03, 0x04, 0x05,
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err)
}

// TestParseCryptoAgileEventUnknownAlgorithmPush tests parseCryptoAgileEvent with unknown algorithm
func TestParseCryptoAgileEventUnknownAlgorithmPush(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20}, // SHA-1
	}

	// Event with unknown algorithm ID in digest
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID (unknown - 0xFFFF)
		0xFF, 0xFF,
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err)
}

// TestParseLegacyEventTruncatedPush tests parseLegacyEvent with truncated data
func TestParseLegacyEventTruncatedPush(t *testing.T) {
	// Data too short for a legacy event (needs at least 28 bytes for header + minimal digest)
	data := []byte{
		// PCR index (4 bytes)
		0x00, 0x00, 0x00, 0x00,
		// Event type (4 bytes)
		0x01, 0x00, 0x00, 0x00,
		// Only partial data - missing digest and event data
	}

	reader := bytes.NewReader(data)
	_, err := parseLegacyEvent(reader)
	assert.Error(t, err)
}

func TestParseCryptoAgileEventTruncatedHeaderPush(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20},
	}

	// Only partial header - missing digest count
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Truncated - no digest count
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err)
}

// TestParseCryptoAgileEventZeroDigestCountPush tests parseCryptoAgileEvent with zero digest count
func TestParseCryptoAgileEventZeroDigestCountPush(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20},
	}

	// Event with zero digest count
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count - zero
		0x00, 0x00, 0x00, 0x00,
		// Event data size
		0x04, 0x00, 0x00, 0x00,
		// Event data
		0x01, 0x02, 0x03, 0x04,
	}

	reader := bytes.NewReader(data)
	entry, err := parseCryptoAgileEvent(reader, algorithms)
	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
}

// TestParseLegacyEventValidPush tests parseLegacyEvent with valid data
func TestParseLegacyEventValidPush(t *testing.T) {
	// Build a valid legacy event
	data := []byte{
		// PCR index (4 bytes)
		0x00, 0x00, 0x00, 0x00,
		// Event type (4 bytes) - EV_POST_CODE
		0x01, 0x00, 0x00, 0x00,
	}
	// SHA-1 digest (20 bytes)
	digest := make([]byte, 20)
	data = append(data, digest...)
	// Event data size (4 bytes) - 4 bytes of event data
	data = append(data, 0x04, 0x00, 0x00, 0x00)
	// Event data (4 bytes)
	data = append(data, 0x01, 0x02, 0x03, 0x04)

	reader := bytes.NewReader(data)
	entry, err := parseLegacyEvent(reader)
	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
	assert.Contains(t, entry.EventType, "EV_POST_CODE")
}

// TestSpecIDAlgorithmStruct tests SpecIDAlgorithm struct creation
func TestSpecIDAlgorithmStruct(t *testing.T) {
	alg := SpecIDAlgorithm{
		AlgorithmID: 0x000B,
		DigestSize:  32,
	}

	assert.Equal(t, uint16(0x000B), alg.AlgorithmID)
	assert.Equal(t, uint16(32), alg.DigestSize)
}

// TestParseSpecIDEventWithZeroAlgorithms tests parseSpecIDEvent with zero algorithms
func TestParseSpecIDEventWithZeroAlgorithms(t *testing.T) {
	// Valid signature with zero algorithms
	data := []byte{
		// Signature: "Spec ID Event03" + null
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		// platformClass (4 bytes)
		0x00, 0x00, 0x00, 0x00,
		// specVersionMinor (1 byte)
		0x00,
		// specVersionMajor (1 byte)
		0x02,
		// specErrata (1 byte)
		0x00,
		// uintnSize (1 byte)
		0x04,
		// numberOfAlgorithms (4 bytes) - zero
		0x00, 0x00, 0x00, 0x00,
		// vendorInfoSize (1 byte)
		0x00,
	}

	algorithms, err := parseSpecIDEvent(data)
	assert.NoError(t, err)
	assert.Len(t, algorithms, 0)
}

// TestParseCryptoAgileEventMultipleDigests tests parsing with multiple digests
func TestParseCryptoAgileEventMultipleDigests(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x0004, DigestSize: 20}, // SHA-1
		{AlgorithmID: 0x000B, DigestSize: 32}, // SHA-256
	}

	// Event with 2 digests
	data := []byte{
		// PCR index
		0x01, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count - 2
		0x02, 0x00, 0x00, 0x00,
		// First digest: SHA-1
		0x04, 0x00,
	}
	// Add 20-byte SHA-1 digest
	sha1Digest := make([]byte, 20)
	data = append(data, sha1Digest...)
	// Second digest: SHA-256
	data = append(data, 0x0B, 0x00)
	sha256Digest := make([]byte, 32)
	data = append(data, sha256Digest...)
	// Event data size
	data = append(data, 0x04, 0x00, 0x00, 0x00)
	// Event data
	data = append(data, 0x01, 0x02, 0x03, 0x04)

	reader := bytes.NewReader(data)
	entry, err := parseCryptoAgileEvent(reader, algorithms)
	assert.NoError(t, err)
	assert.Equal(t, 1, entry.PCRIndex)
}

func TestParseEventLog_EmptyLogCoverage(t *testing.T) {
	events, err := parseEventLog([]byte{})
	assert.NoError(t, err)
	assert.Empty(t, events)
}

func TestParseLegacyEvent_Handlers90(t *testing.T) {
	t.Run("valid legacy event", func(t *testing.T) {
		// Build a valid TCG_PCR_EVENT structure
		buf := make([]byte, 0, 100)

		// PCR index (4 bytes)
		pcrIndex := make([]byte, 4)
		binary.LittleEndian.PutUint32(pcrIndex, 0)
		buf = append(buf, pcrIndex...)

		// Event type (4 bytes)
		eventType := make([]byte, 4)
		binary.LittleEndian.PutUint32(eventType, EVSeparator)
		buf = append(buf, eventType...)

		// SHA-1 digest (20 bytes)
		digest := make([]byte, 20)
		buf = append(buf, digest...)

		// Event data size (4 bytes)
		dataSize := make([]byte, 4)
		binary.LittleEndian.PutUint32(dataSize, 4)
		buf = append(buf, dataSize...)

		// Event data
		buf = append(buf, []byte("test")...)

		events, err := parseEventLog(buf)
		assert.NoError(t, err)
		assert.NotEmpty(t, events)
		assert.Equal(t, 0, events[0].PCRIndex)
		assert.Equal(t, "EV_SEPARATOR", events[0].EventType)
	})

	t.Run("truncated PCR index", func(t *testing.T) {
		buf := make([]byte, 2) // Too short
		events, err := parseEventLog(buf)
		// Should not fail but should return empty
		assert.NoError(t, err)
		assert.Empty(t, events)
	})

	t.Run("truncated event type", func(t *testing.T) {
		buf := make([]byte, 6) // PCR index ok, event type truncated
		events, err := parseEventLog(buf)
		assert.NoError(t, err)
		assert.Empty(t, events)
	})

	t.Run("truncated digest", func(t *testing.T) {
		buf := make([]byte, 10) // PCR + event type ok, digest truncated
		events, err := parseEventLog(buf)
		assert.NoError(t, err)
		assert.Empty(t, events)
	})

	t.Run("event data too large", func(t *testing.T) {
		buf := make([]byte, 0, 32)
		pcrIndex := make([]byte, 4)
		eventType := make([]byte, 4)
		digest := make([]byte, 20)
		dataSize := make([]byte, 4)
		binary.LittleEndian.PutUint32(dataSize, 2<<20) // 2MB - too large

		buf = append(buf, pcrIndex...)
		buf = append(buf, eventType...)
		buf = append(buf, digest...)
		buf = append(buf, dataSize...)

		events, err := parseEventLog(buf)
		assert.NoError(t, err)
		assert.Empty(t, events)
	})
}

func TestParseCryptoAgileEvent_Handlers90(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		{AlgorithmID: TCGAlgSHA1, DigestSize: 20},
	}

	t.Run("valid event with SHA256", func(t *testing.T) {
		buf := new(bytes.Buffer)
		// PCR index
		binary.Write(buf, binary.LittleEndian, uint32(0))
		// Event type
		binary.Write(buf, binary.LittleEndian, uint32(EVSeparator))
		// Digest count
		binary.Write(buf, binary.LittleEndian, uint32(1))
		// Algorithm ID
		binary.Write(buf, binary.LittleEndian, uint16(TCGAlgSHA256))
		// Digest (32 bytes for SHA256)
		buf.Write(make([]byte, 32))
		// Event data size
		binary.Write(buf, binary.LittleEndian, uint32(0))

		reader := bytes.NewReader(buf.Bytes())
		entry, err := parseCryptoAgileEvent(reader, algorithms)
		assert.NoError(t, err)
		assert.Equal(t, 0, entry.PCRIndex)
		assert.Equal(t, "EV_SEPARATOR", entry.EventType)
	})

	t.Run("truncated PCR index", func(t *testing.T) {
		buf := make([]byte, 2) // Too short
		reader := bytes.NewReader(buf)
		_, err := parseCryptoAgileEvent(reader, algorithms)
		assert.Error(t, err)
	})

	t.Run("truncated event type", func(t *testing.T) {
		buf := new(bytes.Buffer)
		binary.Write(buf, binary.LittleEndian, uint32(0)) // PCR index only
		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, algorithms)
		assert.Error(t, err)
	})

	t.Run("truncated digest count", func(t *testing.T) {
		buf := new(bytes.Buffer)
		binary.Write(buf, binary.LittleEndian, uint32(0)) // PCR index
		binary.Write(buf, binary.LittleEndian, uint32(EVSeparator))
		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, algorithms)
		assert.Error(t, err)
	})

	t.Run("unknown algorithm uses default sizes", func(t *testing.T) {
		buf := new(bytes.Buffer)
		binary.Write(buf, binary.LittleEndian, uint32(0))
		binary.Write(buf, binary.LittleEndian, uint32(EVSeparator))
		binary.Write(buf, binary.LittleEndian, uint32(1))
		binary.Write(buf, binary.LittleEndian, uint16(TCGAlgSHA384)) // Not in algorithms list
		buf.Write(make([]byte, 48))                                  // SHA384 is 48 bytes
		binary.Write(buf, binary.LittleEndian, uint32(0))

		reader := bytes.NewReader(buf.Bytes())
		entry, err := parseCryptoAgileEvent(reader, []SpecIDAlgorithm{})
		assert.NoError(t, err)
		assert.Equal(t, "EV_SEPARATOR", entry.EventType)
	})

	t.Run("truly unknown algorithm fails", func(t *testing.T) {
		buf := new(bytes.Buffer)
		binary.Write(buf, binary.LittleEndian, uint32(0))
		binary.Write(buf, binary.LittleEndian, uint32(EVSeparator))
		binary.Write(buf, binary.LittleEndian, uint32(1))
		binary.Write(buf, binary.LittleEndian, uint16(0x9999)) // Unknown algorithm
		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, []SpecIDAlgorithm{})
		assert.Error(t, err)
	})
}

func TestParseCryptoAgileEventLog_Handlers90(t *testing.T) {
	t.Run("too short", func(t *testing.T) {
		buf := make([]byte, 10) // Less than 32 bytes
		_, err := parseCryptoAgileEventLog(buf)
		assert.Error(t, err)
	})

	t.Run("not crypto-agile format - wrong event type", func(t *testing.T) {
		buf := buildLegacyEventLogWithTypes(t, []uint32{EVSeparator})
		_, err := parseCryptoAgileEventLog(buf)
		assert.Error(t, err)
	})
}

func TestParseSpecIDEvent_Handlers90(t *testing.T) {
	t.Run("too short", func(t *testing.T) {
		buf := make([]byte, 10)
		_, err := parseSpecIDEvent(buf)
		assert.Error(t, err)
	})

	t.Run("invalid signature", func(t *testing.T) {
		buf := make([]byte, 32)
		copy(buf, []byte("Invalid Signature"))
		_, err := parseSpecIDEvent(buf)
		assert.Error(t, err)
	})

	t.Run("valid spec ID event", func(t *testing.T) {
		buf := new(bytes.Buffer)
		// Signature "Spec ID Event03"
		sig := make([]byte, 16)
		copy(sig, []byte("Spec ID Event03"))
		buf.Write(sig)
		// platformClass (4), minor (1), major (1), errata (1)
		buf.Write(make([]byte, 7))
		// uintnSize (1)
		buf.WriteByte(4)
		// numberOfAlgorithms (4)
		binary.Write(buf, binary.LittleEndian, uint32(2))
		// Algorithm 1: SHA1
		binary.Write(buf, binary.LittleEndian, uint16(TCGAlgSHA1))
		binary.Write(buf, binary.LittleEndian, uint16(20))
		// Algorithm 2: SHA256
		binary.Write(buf, binary.LittleEndian, uint16(TCGAlgSHA256))
		binary.Write(buf, binary.LittleEndian, uint16(32))

		algorithms, err := parseSpecIDEvent(buf.Bytes())
		assert.NoError(t, err)
		assert.Len(t, algorithms, 2)
	})

	t.Run("too many algorithms", func(t *testing.T) {
		buf := new(bytes.Buffer)
		sig := make([]byte, 16)
		copy(sig, []byte("Spec ID Event03"))
		buf.Write(sig)
		buf.Write(make([]byte, 7))
		buf.WriteByte(4)
		// numberOfAlgorithms > 16
		binary.Write(buf, binary.LittleEndian, uint32(20))

		_, err := parseSpecIDEvent(buf.Bytes())
		assert.Error(t, err)
	})
}

func TestParseSpecIDEvent_SignatureReadError(t *testing.T) {
	// Data that's exactly 28 bytes but signature read would fail
	// 28 bytes minimum, but we need data that fails at different stages

	// Test with valid length but truncated during first read
	data := []byte{
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		0x00, 0x00, 0x00, 0x00, // platformClass
		0x00,             // specVersionMinor
		0x02,             // specVersionMajor
		0x00,             // specErrata
		0x04,             // uintnSize
		0x00, 0x00, 0x00, // partial numberOfAlgorithms (truncated)
	}

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
}

// TestParseSpecIDEvent_AlgorithmReadError tests algorithm entry read error
func TestParseSpecIDEvent_AlgorithmReadError(t *testing.T) {
	// Valid header but algorithm read fails
	data := []byte{
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		0x00, 0x00, 0x00, 0x00, // platformClass
		0x00, 0x02, 0x00, // specVersionMinor, specVersionMajor, specErrata
		0x04,                   // uintnSize
		0x01, 0x00, 0x00, 0x00, // numberOfAlgorithms = 1
		0x04, // Only 1 byte of algorithm (need 4 total: 2 for AlgorithmID + 2 for DigestSize)
	}

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
}

// TestParseSpecIDEvent_DigestSizeReadError tests digest size read error
func TestParseSpecIDEvent_DigestSizeReadError(t *testing.T) {
	// Valid header and algorithm ID but digest size read fails
	data := []byte{
		'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
		'E', 'v', 'e', 'n', 't', '0', '3', 0,
		0x00, 0x00, 0x00, 0x00, // platformClass
		0x00, 0x02, 0x00, // specVersionMinor, specVersionMajor, specErrata
		0x04,                   // uintnSize
		0x01, 0x00, 0x00, 0x00, // numberOfAlgorithms = 1
		0x04, 0x00, // AlgorithmID = SHA-1
		0x14, // Only 1 byte of DigestSize (need 2)
	}

	_, err := parseSpecIDEvent(data)
	assert.Error(t, err)
}

// TestParseCryptoAgileEvent_AlgIDReadError tests algorithm ID read error
func TestParseCryptoAgileEvent_AlgIDReadError(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x000B, DigestSize: 32}, // SHA-256
	}

	// Event with valid header but truncated during algID read
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID - only 1 byte (need 2)
		0x0B,
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err)
}

// TestParseCryptoAgileEvent_UnknownAlgorithmSHA1 tests SHA-1 algorithm fallback
func TestParseCryptoAgileEvent_UnknownAlgorithmSHA1(t *testing.T) {
	// Empty algorithms list - will trigger fallback
	algorithms := []SpecIDAlgorithm{}

	// Event with SHA-1 (0x0004) but no matching algorithm entry
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID = SHA-1 (0x0004)
		0x04, 0x00,
	}
	// Add 20 bytes for SHA-1 digest
	digest := make([]byte, 20)
	data = append(data, digest...)
	// Event data size = 0
	data = append(data, 0x00, 0x00, 0x00, 0x00)

	reader := bytes.NewReader(data)
	entry, err := parseCryptoAgileEvent(reader, algorithms)
	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
}

// TestParseCryptoAgileEvent_UnknownAlgorithmSHA384 tests SHA-384 fallback
func TestParseCryptoAgileEvent_UnknownAlgorithmSHA384(t *testing.T) {
	// Empty algorithms list
	algorithms := []SpecIDAlgorithm{}

	// Event with SHA-384 (0x000C)
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID = SHA-384 (0x000C)
		0x0C, 0x00,
	}
	// Add 48 bytes for SHA-384 digest
	digest := make([]byte, 48)
	data = append(data, digest...)
	// Event data size = 0
	data = append(data, 0x00, 0x00, 0x00, 0x00)

	reader := bytes.NewReader(data)
	entry, err := parseCryptoAgileEvent(reader, algorithms)
	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
}

// TestParseCryptoAgileEvent_UnknownAlgorithmSHA512 tests SHA-512 fallback
func TestParseCryptoAgileEvent_UnknownAlgorithmSHA512(t *testing.T) {
	// Empty algorithms list
	algorithms := []SpecIDAlgorithm{}

	// Event with SHA-512 (0x000D)
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID = SHA-512 (0x000D)
		0x0D, 0x00,
	}
	// Add 64 bytes for SHA-512 digest
	digest := make([]byte, 64)
	data = append(data, digest...)
	// Event data size = 0
	data = append(data, 0x00, 0x00, 0x00, 0x00)

	reader := bytes.NewReader(data)
	entry, err := parseCryptoAgileEvent(reader, algorithms)
	assert.NoError(t, err)
	assert.Equal(t, 0, entry.PCRIndex)
}

// TestParseCryptoAgileEvent_UnknownAlgorithmError tests unknown algorithm error
func TestParseCryptoAgileEvent_UnknownAlgorithmError(t *testing.T) {
	// Empty algorithms list
	algorithms := []SpecIDAlgorithm{}

	// Event with unknown algorithm (0x0099)
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID = unknown (0x0099)
		0x99, 0x00,
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err) // Should fail on unknown algorithm
}

// TestParseCryptoAgileEvent_DigestReadError tests digest read error
func TestParseCryptoAgileEvent_DigestReadError(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x000B, DigestSize: 32}, // SHA-256
	}

	// Event with valid header but truncated digest
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID = SHA-256
		0x0B, 0x00,
		// Only 5 bytes of digest (need 32)
		0x01, 0x02, 0x03, 0x04, 0x05,
	}

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err)
}

// TestParseCryptoAgileEvent_EventDataReadError tests event data read error
func TestParseCryptoAgileEvent_EventDataReadError(t *testing.T) {
	algorithms := []SpecIDAlgorithm{
		{AlgorithmID: 0x000B, DigestSize: 32}, // SHA-256
	}

	// Event with valid digest but truncated event data
	data := []byte{
		// PCR index
		0x00, 0x00, 0x00, 0x00,
		// Event type
		0x01, 0x00, 0x00, 0x00,
		// Digest count = 1
		0x01, 0x00, 0x00, 0x00,
		// Algorithm ID = SHA-256
		0x0B, 0x00,
	}
	// Add 32 bytes for SHA-256 digest
	digest := make([]byte, 32)
	data = append(data, digest...)
	// Event data size = 10 but no actual data
	data = append(data, 0x0A, 0x00, 0x00, 0x00)

	reader := bytes.NewReader(data)
	_, err := parseCryptoAgileEvent(reader, algorithms)
	assert.Error(t, err)
}

// createCryptoAgileEventLogForTest creates a complete crypto-agile event log for testing.
func createCryptoAgileEventLogForTest(algorithms []SpecIDAlgorithm, events []struct {
	pcrIndex  uint32
	eventType uint32
	digests   map[uint16][]byte
	eventData []byte
}) []byte {
	var buf bytes.Buffer

	// Create the spec ID event as the first legacy event
	specIDEventData := createCryptoAgileSpecIDEvent(algorithms)
	buf.Write(createLegacyEventLogEntry(0, EVNoAction, make([]byte, 20), specIDEventData))

	// Add crypto-agile events (TCG_PCR_EVENT2)
	for _, event := range events {
		// PCR index
		_ = binary.Write(&buf, binary.LittleEndian, event.pcrIndex)
		// Event type
		_ = binary.Write(&buf, binary.LittleEndian, event.eventType)
		// Digest count
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(algorithms)))

		// Digests for each algorithm
		for _, alg := range algorithms {
			_ = binary.Write(&buf, binary.LittleEndian, alg.AlgorithmID)
			digest := event.digests[alg.AlgorithmID]
			if digest == nil {
				digest = make([]byte, alg.DigestSize)
			}
			buf.Write(digest)
		}

		// Event data
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(event.eventData)))
		buf.Write(event.eventData)
	}

	return buf.Bytes()
}

func TestParseCryptoAgileEventLog_TPMCoverage(t *testing.T) {
	t.Run("returns error for data too short", func(t *testing.T) {
		_, err := parseCryptoAgileEventLog(make([]byte, 10))
		assert.Error(t, err)
	})

	t.Run("returns error when first event is not EV_NO_ACTION", func(t *testing.T) {
		// Create event with wrong event type
		eventLog := createLegacyEventLogEntry(0, EVAction, make([]byte, 20), []byte("test"))
		_, err := parseCryptoAgileEventLog(eventLog)
		assert.Error(t, err)
	})

	t.Run("returns error when first event PCR is not 0", func(t *testing.T) {
		specIDEventData := createCryptoAgileSpecIDEvent([]SpecIDAlgorithm{
			{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		})
		// Create event with PCR index != 0
		eventLog := createLegacyEventLogEntry(1, EVNoAction, make([]byte, 20), specIDEventData)
		_, err := parseCryptoAgileEventLog(eventLog)
		assert.Error(t, err)
	})

	t.Run("returns error for invalid spec ID event data", func(t *testing.T) {
		// Create EV_NO_ACTION event with invalid spec ID data
		invalidSpecID := []byte("Invalid Spec ID Data")
		eventLog := createLegacyEventLogEntry(0, EVNoAction, make([]byte, 20), invalidSpecID)
		_, err := parseCryptoAgileEventLog(eventLog)
		assert.Error(t, err)
	})

	t.Run("parses valid crypto-agile event log", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{
			{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		}

		events := []struct {
			pcrIndex  uint32
			eventType uint32
			digests   map[uint16][]byte
			eventData []byte
		}{
			{
				pcrIndex:  7,
				eventType: EVEFIAction,
				digests: map[uint16][]byte{
					TCGAlgSHA256: make([]byte, 32),
				},
				eventData: []byte("boot action"),
			},
		}

		eventLog := createCryptoAgileEventLogForTest(algorithms, events)

		entries, _ := parseCryptoAgileEventLog(eventLog)
		assert.NotEmpty(t, entries)
		// First entry is the spec ID event
		assert.Equal(t, "EV_NO_ACTION", entries[0].EventType)
		// Second entry is our event
		if len(entries) > 1 {
			assert.Equal(t, 7, entries[1].PCRIndex)
			assert.Equal(t, "EV_EFI_ACTION", entries[1].EventType)
		}
	})

	t.Run("handles multiple algorithms", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{
			{AlgorithmID: TCGAlgSHA1, DigestSize: 20},
			{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		}

		events := []struct {
			pcrIndex  uint32
			eventType uint32
			digests   map[uint16][]byte
			eventData []byte
		}{
			{
				pcrIndex:  0,
				eventType: EVEFIVariableDriverConfig,
				digests: map[uint16][]byte{
					TCGAlgSHA1:   make([]byte, 20),
					TCGAlgSHA256: make([]byte, 32),
				},
				eventData: []byte("variable config"),
			},
		}

		eventLog := createCryptoAgileEventLogForTest(algorithms, events)

		entries, _ := parseCryptoAgileEventLog(eventLog)
		assert.NotEmpty(t, entries)
	})
}

func TestParseEventLog_TPMCoverage(t *testing.T) {
	t.Run("returns empty for nil input", func(t *testing.T) {
		entries, _ := parseEventLog(nil)
		assert.Empty(t, entries)
	})

	t.Run("returns empty for empty input", func(t *testing.T) {
		entries, _ := parseEventLog([]byte{})
		assert.Empty(t, entries)
	})

	t.Run("parses single legacy event", func(t *testing.T) {
		eventLog := createLegacyEventLogEntry(7, EVEFIAction, make([]byte, 20), []byte("action"))

		entries, _ := parseEventLog(eventLog)
		require.Len(t, entries, 1)
		assert.Equal(t, 7, entries[0].PCRIndex)
		assert.Equal(t, "EV_EFI_ACTION", entries[0].EventType)
	})

	t.Run("parses multiple legacy events", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(createLegacyEventLogEntry(0, EVNoAction, make([]byte, 20), []byte("e1")))
		buf.Write(createLegacyEventLogEntry(4, EVSeparator, make([]byte, 20), []byte("e2")))
		buf.Write(createLegacyEventLogEntry(7, EVEFIAction, make([]byte, 20), []byte("e3")))

		entries, _ := parseEventLog(buf.Bytes())
		require.Len(t, entries, 3)
		assert.Equal(t, 0, entries[0].PCRIndex)
		assert.Equal(t, 4, entries[1].PCRIndex)
		assert.Equal(t, 7, entries[2].PCRIndex)
	})

	t.Run("handles truncated data gracefully", func(t *testing.T) {
		// Start with valid event, then add truncated data
		validEvent := createLegacyEventLogEntry(0, EVNoAction, make([]byte, 20), []byte("valid"))
		truncated := append(validEvent, 0x01, 0x02, 0x03) // Truncated second event

		entries, _ := parseEventLog(truncated)
		assert.Len(t, entries, 1) // Should parse first event successfully
	})

	t.Run("prefers crypto-agile format when valid", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{
			{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		}

		events := []struct {
			pcrIndex  uint32
			eventType uint32
			digests   map[uint16][]byte
			eventData []byte
		}{
			{
				pcrIndex:  7,
				eventType: EVEFIAction,
				digests: map[uint16][]byte{
					TCGAlgSHA256: make([]byte, 32),
				},
				eventData: []byte("crypto-agile event"),
			},
		}

		eventLog := createCryptoAgileEventLogForTest(algorithms, events)

		entries, _ := parseEventLog(eventLog)
		assert.NotEmpty(t, entries)
	})
}

func TestParseLegacyEvent_TPMCoverage(t *testing.T) {
	t.Run("parses valid event", func(t *testing.T) {
		eventData := []byte("test event data")
		eventBytes := createLegacyEventLogEntry(7, EVEFIAction, make([]byte, 20), eventData)
		reader := bytes.NewReader(eventBytes)

		entry, _ := parseLegacyEvent(reader)
		assert.Equal(t, 7, entry.PCRIndex)
		assert.Equal(t, "EV_EFI_ACTION", entry.EventType)
		assert.Len(t, entry.Digest, 20)
		assert.Equal(t, eventData, entry.EventData)
		assert.Equal(t, TCGAlgSHA1, entry.DigestAlg)
	})

	t.Run("returns error for truncated PCR index", func(t *testing.T) {
		reader := bytes.NewReader([]byte{0x00, 0x01}) // Only 2 bytes

		_, err := parseLegacyEvent(reader)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error for truncated event type", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // PCR index
		buf.Write([]byte{0x00, 0x01})                          // Truncated event type

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseLegacyEvent(reader)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error for truncated digest", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // Event type
		buf.Write(make([]byte, 10))                            // Only 10 bytes of digest

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseLegacyEvent(reader)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error for truncated event data size", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // Event type
		buf.Write(make([]byte, 20))                            // Full digest
		buf.Write([]byte{0x01})                                // Truncated size

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseLegacyEvent(reader)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error for oversized event data", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))     // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))     // Event type
		buf.Write(make([]byte, 20))                                // Full digest
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1<<21)) // > 1MB

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseLegacyEvent(reader)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error when event data read fails at EOF", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))  // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))  // Event type
		buf.Write(make([]byte, 20))                             // Full digest
		_ = binary.Write(&buf, binary.LittleEndian, uint32(50)) // Says 50 bytes
		// No event data written at all - Read() will return EOF

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseLegacyEvent(reader)
		// With no data to read, bytes.Reader.Read returns EOF which causes error
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("handles zero-length event data", func(t *testing.T) {
		eventBytes := createLegacyEventLogEntry(0, EVNoAction, make([]byte, 20), []byte{})
		reader := bytes.NewReader(eventBytes)

		entry, _ := parseLegacyEvent(reader)
		assert.Empty(t, entry.EventData)
	})
}

func TestParseCryptoAgileEvent_TPMCoverage(t *testing.T) {
	t.Run("returns error for truncated PCR index", func(t *testing.T) {
		reader := bytes.NewReader([]byte{0x00, 0x01})
		_, err := parseCryptoAgileEvent(reader, nil)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error for truncated event type", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // PCR index
		buf.Write([]byte{0x00, 0x01})                          // Truncated event type

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, nil)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("returns error for truncated digest count", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // Event type
		buf.Write([]byte{0x00, 0x01})                          // Truncated digest count

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, nil)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("infers digest size for known algorithms", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{} // Empty - will use inference

		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(7))            // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(EVEFIAction))  // Event type
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))            // 1 digest
		_ = binary.Write(&buf, binary.LittleEndian, uint16(TCGAlgSHA256)) // SHA-256
		buf.Write(make([]byte, 32))                                       // 32-byte digest
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))            // No event data

		reader := bytes.NewReader(buf.Bytes())
		entry, _ := parseCryptoAgileEvent(reader, algorithms)
		assert.Equal(t, 7, entry.PCRIndex)
		assert.Equal(t, TCGAlgSHA256, entry.DigestAlg)
	})

	t.Run("returns error for unknown algorithm without size info", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{} // Empty

		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))      // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))      // Event type
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))      // 1 digest
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0x9999)) // Unknown algorithm

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, algorithms)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})

	t.Run("uses algorithm from spec ID event", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{
			{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		}

		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(7))            // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(EVEFIAction))  // Event type
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))            // 1 digest
		_ = binary.Write(&buf, binary.LittleEndian, uint16(TCGAlgSHA256)) // Algorithm ID
		buf.Write(make([]byte, 32))                                       // Digest
		_ = binary.Write(&buf, binary.LittleEndian, uint32(4))            // Event data size
		buf.Write([]byte("test"))                                         // Event data

		reader := bytes.NewReader(buf.Bytes())
		entry, _ := parseCryptoAgileEvent(reader, algorithms)
		assert.Equal(t, 7, entry.PCRIndex)
		assert.Equal(t, "EV_EFI_ACTION", entry.EventType)
		assert.Len(t, entry.Digest, 32)
		assert.Equal(t, []byte("test"), entry.EventData)
	})

	t.Run("returns error for oversized event data", func(t *testing.T) {
		algorithms := []SpecIDAlgorithm{
			{AlgorithmID: TCGAlgSHA256, DigestSize: 32},
		}

		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))            // PCR index
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))            // Event type
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))            // 1 digest
		_ = binary.Write(&buf, binary.LittleEndian, uint16(TCGAlgSHA256)) // Algorithm ID
		buf.Write(make([]byte, 32))                                       // Digest
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1<<21))        // > 1MB

		reader := bytes.NewReader(buf.Bytes())
		_, err := parseCryptoAgileEvent(reader, algorithms)
		assert.ErrorIs(t, err, ErrEventLogParsingFailed)
	})
}
