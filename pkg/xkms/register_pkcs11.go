//go:build pkcs11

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

// Package xkms provides external PKCS#11/HSM backend registration and factory.
//
// The PKCS#11 backend allows integration with external Hardware Security Modules
// (HSMs) and smart cards that provide a PKCS#11 interface.
//
// This file is only compiled when the 'pkcs11' build tag is specified.
package xkms

import (
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendPKCS11)
	RegisterBackendFactory(BackendPKCS11, newPKCS11KeyProvider)
}

// newPKCS11KeyProvider creates a PKCS#11 backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "library" (string): Path to PKCS#11 library (required)
//   - "config" (string): Path to library configuration file (optional)
//   - "pin" (*types.SecretValue): User PIN for token access (optional)
//   - "so_pin" (*types.SecretValue): Security Officer PIN (optional)
//   - "token" (string): Token label for identification (required)
//   - "slot" (int): Token slot number (optional, used instead of matching "token")
//   - "key_dir" (string): directory of the key and certificate metadata, for a
//     storage that is not given below (optional; absent, empty or "memory"
//     keeps the metadata in memory)
//   - "key_storage", "cert_storage" (storage.Backend): where key and
//     certificate metadata is kept (optional)
//
// A value of another type fails with ErrInvalidBackendConfigValue. A PIN given
// as a plain string does too: the host owns the secret value, and keeps it
// until it has closed the backend.
func newPKCS11KeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := pkcs11FactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return keyProvider(pkcs11.NewBackend(cfg))
}

// pkcs11FactoryConfig builds the PKCS#11 backend's configuration from the
// settings map newPKCS11KeyProvider receives.
func pkcs11FactoryConfig(config map[string]interface{}) (*pkcs11.Config, error) {
	r := readSettings(config, BackendPKCS11)
	keyDir := r.text("key_dir")
	keyStorage, _ := hostObject[storage.Backend](r, "key_storage")
	certStorage, _ := hostObject[storage.Backend](r, "cert_storage")
	p11Config := &pkcs11.Config{
		CN:            "pkcs11-backend",
		Library:       r.text("library"),
		LibraryConfig: r.text("config"),
		PIN:           r.secret("pin"),
		SOPIN:         r.secret("so_pin"),
		TokenLabel:    r.text("token"),
		KeyStorage:    keyStorage,
		CertStorage:   certStorage,
	}
	if config["slot"] != nil {
		slot := r.count("slot")
		p11Config.Slot = &slot
	}
	if r.err != nil {
		return nil, r.err
	}

	// Create file-based storage from key_dir when no pre-built backends provided.
	if keyDir != "" && keyDir != "memory" {
		if p11Config.KeyStorage == nil {
			fs, err := file.New(keyDir)
			if err != nil {
				return nil, &errs.Wrapped{Msg: fmt.Sprintf("pkcs11: failed to create key storage at %s", keyDir), Err: err}
			}
			p11Config.KeyStorage = fs
		}
		if p11Config.CertStorage == nil {
			certDir := keyDir + "/certs"
			fs, err := file.New(certDir)
			if err != nil {
				return nil, &errs.Wrapped{Msg: fmt.Sprintf("pkcs11: failed to create cert storage at %s", certDir), Err: err}
			}
			p11Config.CertStorage = fs
		}
	}

	// Fall back to in-memory storage for testing or when no key_dir is set.
	if p11Config.KeyStorage == nil {
		p11Config.KeyStorage = storage.New()
	}
	if p11Config.CertStorage == nil {
		p11Config.CertStorage = storage.New()
	}

	return p11Config, nil
}
