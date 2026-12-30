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
	"errors"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
)

func TestNewDeviceProfileHookNonTCGPush(t *testing.T) {
	lookupFunc := func(serial, model string) (*DeviceProfile, error) {
		return &DeviceProfile{
			ProductSerial: serial,
			ProductModel:  model,
		}, nil
	}
	hook := NewDeviceProfileHook(lookupFunc)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip for non-TCG
}

// TestNewDeviceProfileHookNilTCGDataPush tests device profile hook with nil TCGData
func TestNewDeviceProfileHookNilTCGDataPush(t *testing.T) {
	lookupFunc := func(serial, model string) (*DeviceProfile, error) {
		return &DeviceProfile{
			ProductSerial: serial,
			ProductModel:  model,
		}, nil
	}
	hook := NewDeviceProfileHook(lookupFunc)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip when TCGData is nil
}

// TestNewDeviceProfileHookEmptyProdCaDataPush tests device profile hook with empty ProdCaData
func TestNewDeviceProfileHookEmptyProdCaDataPush(t *testing.T) {
	lookupFunc := func(serial, model string) (*DeviceProfile, error) {
		return &DeviceProfile{
			ProductSerial: serial,
			ProductModel:  model,
		}, nil
	}
	hook := NewDeviceProfileHook(lookupFunc)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil,
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip when ProdCaData is empty
}

// TestDeviceProfileFields tests DeviceProfile struct
func TestDeviceProfileFields(t *testing.T) {
	profile := &DeviceProfile{
		ProductSerial: "SERIAL123",
		ProductModel:  "MODEL456",
		ExpectedPCRs:  map[int][]byte{0: {0x01, 0x02}},
	}

	assert.Equal(t, "SERIAL123", profile.ProductSerial)
	assert.Equal(t, "MODEL456", profile.ProductModel)
	assert.Len(t, profile.ExpectedPCRs, 1)
}

func TestDeviceProfileErrorCoverage(t *testing.T) {
	innerErr := errors.New("profile lookup failed")
	err := &DeviceProfileError{
		Op:  "lookup",
		Err: innerErr,
	}

	assert.Contains(t, err.Error(), "lookup")
	assert.Contains(t, err.Error(), "device profile")
	assert.ErrorIs(t, err, innerErr)
}

func TestNewDeviceProfileHook_Handlers90(t *testing.T) {
	t.Run("non-TCG enrollment skipped", func(t *testing.T) {
		hook := NewDeviceProfileHook(func(serial, model string) (*DeviceProfile, error) {
			return nil, errors.New("should not be called")
		})

		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: false,
		})
		assert.NoError(t, err)
	})

	t.Run("nil TCGData skipped", func(t *testing.T) {
		hook := NewDeviceProfileHook(func(serial, model string) (*DeviceProfile, error) {
			return nil, errors.New("should not be called")
		})

		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData:  nil,
		})
		assert.NoError(t, err)
	})

	t.Run("lookup error", func(t *testing.T) {
		hook := NewDeviceProfileHook(func(serial, model string) (*DeviceProfile, error) {
			return nil, errors.New("database error")
		})

		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductSerial: "ABC123",
				ProductModel:  "Model-X",
			},
		})
		assert.Error(t, err)
		var profileErr *DeviceProfileError
		assert.True(t, errors.As(err, &profileErr))
	})

	t.Run("no profile found - allowed", func(t *testing.T) {
		hook := NewDeviceProfileHook(func(serial, model string) (*DeviceProfile, error) {
			return nil, nil // No profile found
		})

		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductSerial: "ABC123",
				ProductModel:  "Model-X",
			},
		})
		assert.NoError(t, err)
	})

	t.Run("profile found with no expected PCRs", func(t *testing.T) {
		hook := NewDeviceProfileHook(func(serial, model string) (*DeviceProfile, error) {
			return &DeviceProfile{
				ProductSerial: "ABC123",
				ProductModel:  "Model-X",
				// No ExpectedPCRs
			}, nil
		})

		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProductSerial: "ABC123",
				ProductModel:  "Model-X",
			},
		})
		assert.NoError(t, err)
	})
}

func TestValidateDeviceAgainstProfile_Handlers90(t *testing.T) {
	t.Run("no expected PCRs", func(t *testing.T) {
		profile := &DeviceProfile{
			ExpectedPCRs: nil,
		}
		tcgData := &TCGEnrollmentData{}
		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.NoError(t, err)
	})

	t.Run("no ProdCaData", func(t *testing.T) {
		profile := &DeviceProfile{
			ExpectedPCRs: map[int][]byte{0: {0xde, 0xad, 0xbe, 0xef}},
		}
		tcgData := &TCGEnrollmentData{
			ProdCaData: []byte("invalid-prodcadata"),
		}
		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.Error(t, err)
	})
}

func TestValidateDeviceAgainstProfile_TPMCoverage(t *testing.T) {
	t.Run("passes when profile has no expected PCRs", func(t *testing.T) {
		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ExpectedPCRs:  nil,
		}
		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.NoError(t, err)
	})

	t.Run("passes when profile has empty expected PCRs map", func(t *testing.T) {
		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ExpectedPCRs:  map[int][]byte{},
		}
		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.NoError(t, err)
	})

	t.Run("returns error when ProdCaData unpacking fails", func(t *testing.T) {
		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ExpectedPCRs: map[int][]byte{
				0: make([]byte, 32),
			},
		}
		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ProdCaData:    createInvalidProdCaData(),
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.Error(t, err)
		var attestErr *AttestationError
		assert.True(t, errors.As(err, &attestErr))
		assert.Equal(t, "unpack_prodcadata", attestErr.Op)
	})

	t.Run("returns error when expected PCR not found", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ExpectedPCRs: map[int][]byte{
				7: expectedValue, // Looking for PCR 7
			},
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

		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ProdCaData:    createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks),
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.Error(t, err)
		var pcrErr *PCRMismatchError
		assert.True(t, errors.As(err, &pcrErr))
		assert.Equal(t, 7, pcrErr.PCRIndex)
		assert.Contains(t, pcrErr.Message, "missing expected PCR")
	})

	t.Run("returns error when PCR value mismatches", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		actualValue := make([]byte, 32)
		actualValue[0] = 0xCD

		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ExpectedPCRs: map[int][]byte{
				7: expectedValue,
			},
		}

		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: actualValue},
				},
			},
		}

		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ProdCaData:    createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks),
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.Error(t, err)
		var pcrErr *PCRMismatchError
		assert.True(t, errors.As(err, &pcrErr))
		assert.Equal(t, 7, pcrErr.PCRIndex)
		assert.Equal(t, expectedValue, pcrErr.ExpectedValue)
		assert.Equal(t, actualValue, pcrErr.ActualValue)
	})

	t.Run("passes when all PCR values match", func(t *testing.T) {
		pcr0Value := make([]byte, 32)
		pcr0Value[0] = 0x01
		pcr7Value := make([]byte, 32)
		pcr7Value[0] = 0x07

		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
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

		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ProdCaData:    createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks),
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.NoError(t, err)
	})

	t.Run("uses SHA-256 bank when available", func(t *testing.T) {
		expectedValue := make([]byte, 32)
		expectedValue[0] = 0xAB

		sha1Value := make([]byte, 20)
		sha1Value[0] = 0xCD // Different value

		profile := &DeviceProfile{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ExpectedPCRs: map[int][]byte{
				7: expectedValue,
			},
		}

		// Create banks with both SHA-1 and SHA-256
		pcrBanks := []xkmssdk.PCRBank{
			{
				Algorithm: "sha1",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: sha1Value}, // Different value
				},
			},
			{
				Algorithm: "sha256",
				PCRs: []xkmssdk.PCR{
					{ID: 7, Value: expectedValue}, // Matching value - should be used
				},
			},
		}

		tcgData := &TCGEnrollmentData{
			ProductSerial: "SN123",
			ProductModel:  "TestModel",
			ProdCaData:    createValidProdCaDataWithPCRs(t, []byte("quoted"), []byte("sig"), []byte("nonce"), pcrBanks),
		}

		err := validateDeviceAgainstProfile(tcgData, profile)
		assert.NoError(t, err) // Should pass because SHA-256 value matches
	})
}
