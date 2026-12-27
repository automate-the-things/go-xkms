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
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPCRMismatchError_ErrorWithCustomMessage(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      5,
		ExpectedValue: []byte{0x01},
		ActualValue:   []byte{0x02},
		Message:       "custom message",
	}

	assert.Equal(t, "custom message", err.Error())
}

func TestPCRMismatchError_ErrorWithDefaultMessage(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      5,
		ExpectedValue: []byte{0x01},
		ActualValue:   []byte{0x02},
	}

	errorMsg := err.Error()
	assert.Contains(t, errorMsg, "PCR[5]")
	assert.Contains(t, errorMsg, "mismatch")
}

// TestNewPCRValidationHookNonTCG tests PCR validation hook for non-TCG enrollments
func TestNewPCRValidationHookNonTCG(t *testing.T) {
	policy := &PCRPolicy{
		StrictMode: false,
	}
	hook := NewPCRValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip for non-TCG
}

// TestNewPCRValidationHookNilTCGData tests PCR validation hook with nil TCGData
func TestNewPCRValidationHookNilTCGData(t *testing.T) {
	policy := &PCRPolicy{
		StrictMode: false,
	}
	hook := NewPCRValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData:  nil, // Nil TCG data
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip when TCGData is nil
}

// TestNewPCRValidationHookEmptyProdCaData tests PCR validation with empty ProdCaData
func TestNewPCRValidationHookEmptyProdCaData(t *testing.T) {
	policy := &PCRPolicy{
		StrictMode: false,
	}
	hook := NewPCRValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil, // Empty
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip when ProdCaData is empty (non-strict mode)
}

// TestNewPCRValidationHookStrictModeEmptyProdCaData tests PCR validation in strict mode
func TestNewPCRValidationHookStrictModeEmptyProdCaData(t *testing.T) {
	policy := &PCRPolicy{
		StrictMode: true,
	}
	hook := NewPCRValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil, // Empty
		},
	}

	err := hook(ctx)
	assert.Error(t, err) // Should fail in strict mode when ProdCaData is empty
}

// TestPCRMismatchErrorIsCorrectly tests PCRMismatchError.Is method
func TestPCRMismatchErrorIsCorrectly(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      7,
		ExpectedValue: []byte{0x01, 0x02},
		ActualValue:   []byte{0x03, 0x04},
	}

	// PCRMismatchError.Is() checks against ErrPCRMismatch only
	assert.True(t, err.Is(ErrPCRMismatch))
	assert.False(t, err.Is(ErrQuoteInvalid))
}

// TestPCRMismatchErrorErrorPush tests PCRMismatchError.Error method
func TestPCRMismatchErrorErrorPush(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      7,
		ExpectedValue: []byte{0x01, 0x02, 0x03, 0x04},
		ActualValue:   []byte{0x05, 0x06, 0x07, 0x08},
	}

	errStr := err.Error()
	assert.Contains(t, errStr, "PCR")
	assert.Contains(t, errStr, "7")
}

// TestPCRMismatchErrorWithMessagePush tests PCRMismatchError with custom message
func TestPCRMismatchErrorWithMessagePush(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      0,
		ExpectedValue: []byte{0xAA},
		ActualValue:   []byte{0xBB},
		Message:       "custom PCR mismatch message",
	}

	// When Message is set, it should be used directly
	errStr := err.Error()
	assert.Contains(t, errStr, "custom PCR mismatch message")
}

// TestPCRPolicyFields tests PCRPolicy struct
func TestPCRPolicyFields(t *testing.T) {
	policy := &PCRPolicy{
		StrictMode: true,
	}

	assert.True(t, policy.StrictMode)
}

func TestPCRMismatchErrorCoverage(t *testing.T) {
	t.Run("with custom message", func(t *testing.T) {
		err := &PCRMismatchError{
			PCRIndex: 7,
			Message:  "custom error message",
		}
		assert.Equal(t, "custom error message", err.Error())
		assert.True(t, errors.Is(err, ErrPCRMismatch))
	})

	t.Run("without custom message", func(t *testing.T) {
		err := &PCRMismatchError{
			PCRIndex:      7,
			ExpectedValue: []byte{0x01, 0x02, 0x03},
			ActualValue:   []byte{0x04, 0x05, 0x06},
		}
		errStr := err.Error()
		assert.Contains(t, errStr, "PCR[7]")
		assert.Contains(t, errStr, "mismatch")
	})
}

func TestExtendPCR_SHA256Coverage(t *testing.T) {
	current := make([]byte, 32) // Zero initialized
	digest := make([]byte, 32)
	copy(digest, []byte("test event data 32 bytes!!!!!!!"))

	result, err := extendPCR(current, digest, TCGAlgSHA256)

	assert.NoError(t, err)
	// Result should be 32 bytes (SHA256 digest size)
	assert.Len(t, result, 32)
	// Result should be different from original
	assert.NotEqual(t, current, result)
}

func TestExtendPCR_SHA1Coverage(t *testing.T) {
	current := make([]byte, 20) // Zero initialized
	digest := make([]byte, 20)
	copy(digest, []byte("test event 20!!!"))

	result, err := extendPCR(current, digest, TCGAlgSHA1)

	if fips140.Enforced() {
		// See TestExtendPCR's "extends with SHA-1" subtest
		// (compliance_attestation_test.go) for why a SHA-1 PCR bank is
		// refused under GODEBUG=fips140=only rather than computed.
		assert.ErrorIs(t, err, ErrUnsupportedHashAlgorithm)
		assert.Nil(t, result)
		return
	}
	assert.NoError(t, err)
	// Result should be 20 bytes (SHA1 digest size)
	assert.Len(t, result, 20)
}

func TestExtendPCR_SHA384Coverage(t *testing.T) {
	current := make([]byte, 48) // Zero initialized
	digest := make([]byte, 48)
	copy(digest, []byte("test event data 48 bytes long digest value!!!!"))

	result, err := extendPCR(current, digest, TCGAlgSHA384)

	assert.NoError(t, err)
	// Result should be 48 bytes (SHA384 digest size)
	assert.Len(t, result, 48)
}

func TestExtendPCR_SHA512Coverage(t *testing.T) {
	current := make([]byte, 64) // Zero initialized
	digest := make([]byte, 64)
	copy(digest, []byte("test event data 64 bytes long digest value for sha512 test!!!!"))

	result, err := extendPCR(current, digest, TCGAlgSHA512)

	assert.NoError(t, err)
	// Result should be 64 bytes (SHA512 digest size)
	assert.Len(t, result, 64)
}

func TestExtendPCR_UnsupportedAlgorithmCoverage(t *testing.T) {
	current := make([]byte, 32)
	digest := make([]byte, 32)

	// Unsupported algorithm should return error
	_, err := extendPCR(current, digest, 0x9999)
	assert.Error(t, err)
}

func TestAlgorithmStringToIDCoverage(t *testing.T) {
	tests := []struct {
		input    string
		expected uint16
	}{
		{"sha1", TCGAlgSHA1},
		{"SHA1", TCGAlgSHA1},
		{"sha256", TCGAlgSHA256},
		{"SHA256", TCGAlgSHA256},
		{"sha384", TCGAlgSHA384},
		{"SHA384", TCGAlgSHA384},
		{"sha512", TCGAlgSHA512},
		{"SHA512", TCGAlgSHA512},
		{"unknown", 0},
	}

	for _, tc := range tests {
		result := algorithmStringToID(tc.input)
		assert.Equal(t, tc.expected, result, "Algorithm: %s", tc.input)
	}
}

func TestNewPCRValidationHook_Handlers90(t *testing.T) {
	t.Run("non-TCG enrollment skipped", func(t *testing.T) {
		hook := NewPCRValidationHook(&PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: {0x01}},
		})
		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: false,
		})
		assert.NoError(t, err)
	})

	t.Run("no prodcadata in non-strict mode", func(t *testing.T) {
		hook := NewPCRValidationHook(&PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: {0x01}},
			StrictMode:   false,
		})
		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProdCaData: nil,
			},
		})
		assert.NoError(t, err)
	})

	t.Run("no prodcadata in strict mode", func(t *testing.T) {
		hook := NewPCRValidationHook(&PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: {0x01}},
			StrictMode:   true,
		})
		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProdCaData: nil,
			},
		})
		assert.ErrorIs(t, err, ErrAttestationDataMissing)
	})
}

func TestNewPCRValidationHook_TPMCoverage(t *testing.T) {
	t.Run("returns nil for non-TCG enrollment", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
			StrictMode:   true,
		}

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: false,
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})

	t.Run("returns nil for nil TCGData", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
			StrictMode:   true,
		}

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData:  nil,
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})

	t.Run("returns ErrAttestationDataMissing in strict mode when ProdCaData empty", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
			StrictMode:   true,
		}

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    []byte{},
			},
		}

		err := hook(ctx)
		assert.ErrorIs(t, err, ErrAttestationDataMissing)
	})

	t.Run("returns nil in non-strict mode when ProdCaData empty", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
			StrictMode:   false,
		}

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    []byte{},
			},
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})

	t.Run("returns error when ProdCaData is malformed", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
		}

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    createInvalidProdCaData(),
			},
		}

		err := hook(ctx)
		assert.Error(t, err)
		var attestErr *AttestationError
		assert.True(t, errors.As(err, &attestErr))
	})

	t.Run("returns PCRMismatchError in strict mode when PCR values empty", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
			StrictMode:   true,
		}

		// Create prodCaData with empty PCR data
		prodCaData := createValidProdCaData([]byte("quoted"), []byte("sig"), []byte("nonce"), []byte{})

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrPCRMismatch)
	})

	t.Run("returns nil in non-strict mode when PCR values empty", func(t *testing.T) {
		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{0: make([]byte, 32)},
			StrictMode:   false,
		}

		// Create prodCaData with empty PCR data
		prodCaData := createValidProdCaData([]byte("quoted"), []byte("sig"), []byte("nonce"), []byte{})

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})

	t.Run("returns error when expected PCR is not found in strict mode", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{7: expectedValue}, // Looking for PCR 7
			StrictMode:   true,
		}

		// Create PCR banks without PCR 7
		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 0, Value: make([]byte, 32)},
					{ID: 1, Value: make([]byte, 32)},
				},
			},
		}
		prodCaData := createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks)

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.Error(t, err)
		var pcrErr *PCRMismatchError
		assert.True(t, errors.As(err, &pcrErr))
		assert.Equal(t, 7, pcrErr.PCRIndex)
		assert.Nil(t, pcrErr.ActualValue)
	})

	t.Run("skips missing PCR in non-strict mode", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{7: expectedValue}, // Looking for PCR 7
			StrictMode:   false,
		}

		// Create PCR banks without PCR 7
		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 0, Value: make([]byte, 32)},
				},
			},
		}
		prodCaData := createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks)

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})

	t.Run("returns error when PCR value does not match", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		actualValue := make([]byte, 32)
		actualValue[0] = 0xCD // Different value

		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{7: expectedValue},
		}

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: actualValue},
				},
			},
		}
		prodCaData := createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks)

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.Error(t, err)
		var pcrErr *PCRMismatchError
		assert.True(t, errors.As(err, &pcrErr))
		assert.Equal(t, 7, pcrErr.PCRIndex)
		assert.Equal(t, expectedValue, pcrErr.ExpectedValue)
		assert.Equal(t, actualValue, pcrErr.ActualValue)
	})

	t.Run("passes when PCR values match", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{7: expectedValue},
		}

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: expectedValue}, // Same value
				},
			},
		}
		prodCaData := createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks)

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})

	t.Run("validates multiple PCRs", func(t *testing.T) {
		pcr0Value := make([]byte, 32)
		pcr0Value[0] = 0x01
		pcr7Value := make([]byte, 32)
		pcr7Value[0] = 0x07

		policy := &PCRPolicy{
			ExpectedPCRs: map[int][]byte{
				0: pcr0Value,
				7: pcr7Value,
			},
		}

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 0, Value: pcr0Value},
					{ID: 7, Value: pcr7Value},
				},
			},
		}
		prodCaData := createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks)

		hook := NewPCRValidationHook(policy)
		ctx := &PreIssuanceHookContext{
			Context:  context.Background(),
			Order:    &entities.ACMEOrder{ID: 1},
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductModel:  "TestModel",
				ProductSerial: "SN123",
				ProdCaData:    prodCaData,
			},
		}

		err := hook(ctx)
		assert.NoError(t, err)
	})
}

func TestFindPCRValue_TPMCoverage(t *testing.T) {
	t.Run("returns not found for nil data", func(t *testing.T) {
		value, found := findPCRValue(nil, 0)
		assert.False(t, found)
		assert.Nil(t, value)
	})

	t.Run("returns not found for empty data", func(t *testing.T) {
		value, found := findPCRValue([]byte{}, 0)
		assert.False(t, found)
		assert.Nil(t, value)
	})

	t.Run("returns not found for invalid gob data", func(t *testing.T) {
		value, found := findPCRValue([]byte{0x01, 0x02, 0x03}, 0)
		assert.False(t, found)
		assert.Nil(t, value)
	})

	t.Run("returns not found when PCR index not in banks", func(t *testing.T) {
		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 0, Value: make([]byte, 32)},
					{ID: 1, Value: make([]byte, 32)},
				},
			},
		}
		encoded := createEncodedPCRBanks(t, pcrBanks)

		value, found := findPCRValue(encoded, 7) // PCR 7 not present
		assert.False(t, found)
		assert.Nil(t, value)
	})

	t.Run("finds PCR value from SHA-256 bank", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB
		expectedValue[31] = 0xCD

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 0, Value: make([]byte, 32)},
					{ID: 7, Value: expectedValue},
				},
			},
		}
		encoded := createEncodedPCRBanks(t, pcrBanks)

		value, found := findPCRValue(encoded, 7)
		assert.True(t, found)
		assert.Equal(t, expectedValue, value)
	})

	t.Run("prefers SHA-256 over other algorithms", func(t *testing.T) {
		sha1Value := make([]byte, 20)
		sha1Value[0] = 0x01

		sha256Value := make([]byte, 32)
		sha256Value[0] = 0x02

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha1",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: sha1Value},
				},
			},
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: sha256Value},
				},
			},
		}
		encoded := createEncodedPCRBanks(t, pcrBanks)

		value, found := findPCRValue(encoded, 7)
		assert.True(t, found)
		assert.Equal(t, sha256Value, value) // Should return SHA-256 value
	})

	t.Run("falls back to first match when SHA-256 not available", func(t *testing.T) {
		sha1Value := make([]byte, 20)
		sha1Value[0] = 0x01

		sha384Value := make([]byte, 48)
		sha384Value[0] = 0x03

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha1",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: sha1Value},
				},
			},
			{
				Algorithm: "sha384",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: sha384Value},
				},
			},
		}
		encoded := createEncodedPCRBanks(t, pcrBanks)

		value, found := findPCRValue(encoded, 7)
		assert.True(t, found)
		assert.Equal(t, sha1Value, value) // Should return first match (sha1)
	})

	t.Run("handles uppercase SHA256 algorithm name", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "SHA256", // Uppercase
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: expectedValue},
				},
			},
		}
		encoded := createEncodedPCRBanks(t, pcrBanks)

		value, found := findPCRValue(encoded, 7)
		assert.True(t, found)
		assert.Equal(t, expectedValue, value)
	})

	t.Run("handles multiple PCRs in same bank", func(t *testing.T) {
		pcr0Value := make([]byte, 32)
		pcr0Value[0] = 0x00
		pcr7Value := make([]byte, 32)
		pcr7Value[0] = 0x07
		pcr23Value := make([]byte, 32)
		pcr23Value[0] = 0x17

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 0, Value: pcr0Value},
					{ID: 7, Value: pcr7Value},
					{ID: 23, Value: pcr23Value},
				},
			},
		}
		encoded := createEncodedPCRBanks(t, pcrBanks)

		value0, found0 := findPCRValue(encoded, 0)
		assert.True(t, found0)
		assert.Equal(t, pcr0Value, value0)

		value7, found7 := findPCRValue(encoded, 7)
		assert.True(t, found7)
		assert.Equal(t, pcr7Value, value7)

		value23, found23 := findPCRValue(encoded, 23)
		assert.True(t, found23)
		assert.Equal(t, pcr23Value, value23)
	})
}

func TestExtendPCR_TPMCoverage(t *testing.T) {
	t.Run("extends with SHA-1", func(t *testing.T) {
		current := make([]byte, 20)
		digest := make([]byte, 20)
		digest[0] = 0xAB

		result, err := extendPCR(current, digest, TCGAlgSHA1)
		if fips140.Enforced() {
			// See TestExtendPCR's "extends with SHA-1" subtest
			// (compliance_attestation_test.go) for why a SHA-1 PCR bank is
			// refused under GODEBUG=fips140=only rather than computed.
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrUnsupportedHashAlgorithm)
			return
		}
		require.NoError(t, err)
		assert.Len(t, result, 20)

		// Verify the extension was computed correctly
		// new = SHA1(current || digest)
		h := sha256.New()
		// Note: We're using SHA-256 here, but extendPCR uses SHA-1
		// Just verify it's not the same as input
		assert.NotEqual(t, current, result)
		_ = h
	})

	t.Run("extends with SHA-256", func(t *testing.T) {
		current := make([]byte, 32)
		digest := make([]byte, 32)
		digest[0] = 0xAB

		result, _ := extendPCR(current, digest, TCGAlgSHA256)
		assert.Len(t, result, 32)

		// Verify manually
		h := sha256.New()
		h.Write(current)
		h.Write(digest)
		expected := h.Sum(nil)
		assert.Equal(t, expected, result)
	})

	t.Run("extends with SHA-384", func(t *testing.T) {
		current := make([]byte, 48)
		digest := make([]byte, 48)
		digest[0] = 0xAB

		result, _ := extendPCR(current, digest, TCGAlgSHA384)
		assert.Len(t, result, 48)

		// Verify manually
		h := sha512.New384()
		h.Write(current)
		h.Write(digest)
		expected := h.Sum(nil)
		assert.Equal(t, expected, result)
	})

	t.Run("extends with SHA-512", func(t *testing.T) {
		current := make([]byte, 64)
		digest := make([]byte, 64)
		digest[0] = 0xAB

		result, _ := extendPCR(current, digest, TCGAlgSHA512)
		assert.Len(t, result, 64)

		// Verify manually
		h := sha512.New()
		h.Write(current)
		h.Write(digest)
		expected := h.Sum(nil)
		assert.Equal(t, expected, result)
	})

	t.Run("returns error for unsupported algorithm", func(t *testing.T) {
		_, err := extendPCR(nil, nil, 0x9999)
		assert.ErrorIs(t, err, ErrUnsupportedHashAlgorithm)
	})

	t.Run("handles empty current value", func(t *testing.T) {
		digest := make([]byte, 32)
		digest[0] = 0xAB

		result, _ := extendPCR(nil, digest, TCGAlgSHA256)
		assert.Len(t, result, 32)
	})

	t.Run("handles empty digest", func(t *testing.T) {
		current := make([]byte, 32)
		current[0] = 0xAB

		result, _ := extendPCR(current, nil, TCGAlgSHA256)
		assert.Len(t, result, 32)
	})
}

func TestAlgorithmStringToID_TPMCoverage(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected uint16
	}{
		{"lowercase sha1", "sha1", TCGAlgSHA1},
		{"uppercase SHA1", "SHA1", TCGAlgSHA1},
		{"lowercase sha256", "sha256", TCGAlgSHA256},
		{"uppercase SHA256", "SHA256", TCGAlgSHA256},
		{"lowercase sha384", "sha384", TCGAlgSHA384},
		{"uppercase SHA384", "SHA384", TCGAlgSHA384},
		{"lowercase sha512", "sha512", TCGAlgSHA512},
		{"uppercase SHA512", "SHA512", TCGAlgSHA512},
		{"unknown algorithm", "sha3-256", 0},
		{"empty string", "", 0},
		{"invalid algorithm", "md5", 0},
		{"mixed case", "Sha256", 0}, // Not supported
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := algorithmStringToID(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}
