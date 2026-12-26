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

//go:build pkcs11

package pkcs11

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Config contains configuration for PKCS#11 backend operations.
// It specifies the PKCS#11 library to use, token identification,
// and authentication credentials.
type Config struct {
	// CN is the common name identifier for this PKCS#11 instance.
	// Used for logging and identification purposes.
	CN string `yaml:"cn,omitempty" json:"cn,omitempty" mapstructure:"cn"`

	// Library is the path to the PKCS#11 library file.
	// Examples:
	//   - /usr/lib/softhsm/libsofthsm2.so (SoftHSM)
	//   - /usr/lib/libykcs11.so (YubiKey)
	//   - /opt/nfast/toolkits/pkcs11/libcknfast.so (nCipher)
	Library string `yaml:"library" json:"library" mapstructure:"library"`

	// LibraryConfig is the path to the PKCS#11 library configuration file.
	// For SoftHSM, this is typically the softhsm2.conf file path.
	LibraryConfig string `yaml:"config" json:"config" mapstructure:"config"`

	// PIN is the user PIN for the PKCS#11 token. This is used for normal
	// cryptographic operations. Decodes from, and re-encodes to, a plain
	// reference string in YAML/JSON; the resolved plaintext is sealed into
	// this field's own go-enclave sealed enclave rather than kept as a plain Go
	// string. See types.SecretValue and types.SecretValueBytes.
	PIN *types.SecretValue `yaml:"pin,omitempty" json:"pin,omitempty" mapstructure:"pin"`

	// SOPIN is the Security Officer PIN for the PKCS#11 token. This is used
	// for administrative operations like token initialization. Same
	// SecretValue custody rules as PIN.
	SOPIN *types.SecretValue `yaml:"so-pin,omitempty" json:"so_pin,omitempty" mapstructure:"so-pin"`

	// Slot is the slot number where the token is located. Optional: when set it
	// is used as is, without matching TokenLabel; nil finds the slot by label.
	//
	// For YubiKey PIV: This is the PIV slot number (e.g., 0x9a, 0x9c, 0x9d, 0x9e)
	// For standard PKCS#11: This is the physical token slot number (e.g., 0, 1, 2)
	Slot *int `yaml:"slot,omitempty" json:"slot,omitempty" mapstructure:"slot"`

	// TokenLabel is the label of the PKCS#11 token to use. Required, also when
	// Slot is set; it selects the token when Slot is nil.
	TokenLabel string `yaml:"label" json:"label" mapstructure:"label"`

	// KeyStorage is the underlying storage for key metadata.
	// This can be file-based, memory-based, or any implementation
	// of the storage.Backend interface.
	// Note: Actual key material stays in the HSM, this is for metadata only.
	KeyStorage storage.Backend `yaml:"-" json:"-" mapstructure:"-"`

	// CertStorage is the underlying storage for certificate material.
	// This can be file-based, memory-based, or any implementation
	// of the storage.Backend interface.
	CertStorage storage.Backend `yaml:"-" json:"-" mapstructure:"-"`

	// Tracker is the AEAD safety tracker for nonce/bytes tracking.
	// If nil, a default memory-based tracker will be created.
	// For production systems, provide a persistent tracker.
	Tracker types.AEADSafetyTracker `yaml:"-" json:"-" mapstructure:"-"`

	// SessionPoolSize is the number of PKCS#11 sessions to pre-open in the pool.
	// Each session can handle one operation at a time. Higher values allow more
	// concurrent operations but consume more HSM resources.
	// Default: 8
	SessionPoolSize int `yaml:"session-pool-size,omitempty" json:"session_pool_size,omitempty" mapstructure:"session-pool-size"`
}

// Validate checks if the configuration is valid and returns an error if not.
// It verifies that required fields are set and that values meet minimum requirements.
func (c *Config) Validate() error {
	if c == nil {
		return ErrInvalidConfig
	}

	// Library path is required
	if c.Library == "" {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "library path is required"}
	}

	// Check if library file exists
	if _, err := os.Stat(c.Library); os.IsNotExist(err) {
		return &errs.Detail{Err: ErrLibraryNotFound, Detail: c.Library}
	}

	// Token label is required
	if c.TokenLabel == "" {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "token label is required"}
	}

	// If PIN is set, validate length
	pin, err := types.SecretValueBytes(context.Background(), c.PIN)
	if err != nil {
		return &errs.Wrapped{Msg: "resolve PIN", Err: err}
	}
	if len(pin) > 0 && len(pin) < 4 {
		return ErrInvalidPINLength
	}

	// If SOPIN is set, validate length
	sopin, err := types.SecretValueBytes(context.Background(), c.SOPIN)
	if err != nil {
		return &errs.Wrapped{Msg: "resolve SO PIN", Err: err}
	}
	if len(sopin) > 0 && len(sopin) < 4 {
		return ErrInvalidSOPINLength
	}

	// Storage providers are required
	if c.KeyStorage == nil {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "key storage is required"}
	}
	if c.CertStorage == nil {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "cert storage is required"}
	}

	return nil
}

// IsSoftHSM returns true if the library path indicates SoftHSM is being used.
func (c *Config) IsSoftHSM() bool {
	return strings.Contains(c.Library, "libsofthsm")
}

// IsYubiKeyPIV returns true if the library path indicates YubiKey PIV is being used.
func (c *Config) IsYubiKeyPIV() bool {
	return strings.Contains(c.Library, "libykcs11") || strings.Contains(c.Library, "ykcs11")
}

// String returns a string representation of the config with sensitive data masked.
func (c *Config) String() string {
	pinMask := "****"
	if c.PIN == nil {
		pinMask = "<not set>"
	}
	sopinMask := "****"
	if c.SOPIN == nil {
		sopinMask = "<not set>"
	}

	slot := "<not set>"
	if c.Slot != nil {
		slot = fmt.Sprintf("%d", *c.Slot)
	}

	return fmt.Sprintf("PKCS#11 Config{CN: %s, Library: %s, TokenLabel: %s, Slot: %s, PIN: %s, SOPIN: %s}",
		c.CN, c.Library, c.TokenLabel, slot, pinMask, sopinMask)
}

// SoftHSMConfig generates a SoftHSM v2 configuration file content.
// The tokenDir parameter specifies where SoftHSM should store token data.
func SoftHSMConfig(tokenDir string) string {
	return fmt.Sprintf(`# SoftHSM v2 configuration file

directories.tokendir = %s
objectstore.backend = file
objectstore.umask = 0077

# ERROR, WARNING, INFO, DEBUG
log.level = ERROR

# If CKF_REMOVABLE_DEVICE flag should be set
slots.removable = false

# Enable and disable PKCS#11 mechanisms using slots.mechanisms.
slots.mechanisms = ALL

# If the library should reset the state on fork
library.reset_on_fork = false
`, tokenDir)
}
