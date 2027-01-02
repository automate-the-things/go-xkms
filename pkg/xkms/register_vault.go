//go:build vault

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

// Package xkms provides HashiCorp Vault backend registration and factory.
//
// The Vault backend integrates with HashiCorp Vault for secret management
// and key storage operations.
//
// This file is only compiled when the 'vault' build tag is specified.
package xkms

import (
	"github.com/jeremyhahn/go-xkms/pkg/backend/vault"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendVault)
	RegisterBackendFactory(BackendVault, newVaultKeyProvider)
}

// newVaultKeyProvider creates a HashiCorp Vault backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "address" (string): Vault server address (required)
//   - "token" (*types.SecretValue): Vault authentication token (required)
//   - "mount_path" (string): Transit secrets engine path (default: "transit")
//   - "namespace" (string): Vault namespace (optional, Enterprise feature)
//   - "tls_ca_file" (string): Path to a PEM-encoded CA certificate (or bundle)
//     used to verify the Vault server's certificate
//   - "tls_ca_path" (string): Path to a directory of PEM-encoded CA
//     certificates used to verify the Vault server's certificate
//   - "tls_cert_file" (string): Path to a client certificate for mTLS to
//     Vault (requires "tls_key_file")
//   - "tls_key_file" (string): Path to the private key for "tls_cert_file"
//     (requires "tls_cert_file")
//   - "key_storage" (storage.Backend): where key metadata is kept (optional, in memory if absent)
//   - "cert_storage" (storage.Backend): required by the backend's Validate, which only
//     checks that it is there; the keystore saves certificates elsewhere, see
//     AutoConfig.BackendConfigs (optional, in memory if absent)
//
// A value of another type, or a nil object, fails with
// ErrInvalidBackendConfigValue. A secret given as a plain string does too: the
// host owns the secret value and may clear it once the factory has returned.
func newVaultKeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := vaultFactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return keyProvider(vault.NewBackend(cfg))
}

// vaultFactoryConfig builds the Vault backend's configuration from the
// settings map newVaultKeyProvider receives.
func vaultFactoryConfig(config map[string]interface{}) (*vault.Config, error) {
	keyStorage, err := cloudStorage(config, BackendVault, "key_storage")
	if err != nil {
		return nil, err
	}
	certStorage, err := cloudStorage(config, BackendVault, "cert_storage")
	if err != nil {
		return nil, err
	}
	r := readSettings(config, BackendVault)
	vaultConfig := &vault.Config{
		Address:     r.text("address"),
		Token:       r.secretText("token"),
		TransitPath: r.text("mount_path"),
		Namespace:   r.text("namespace"),
		TLSCAFile:   r.text("tls_ca_file"),
		TLSCAPath:   r.text("tls_ca_path"),
		TLSCertFile: r.text("tls_cert_file"),
		TLSKeyFile:  r.text("tls_key_file"),
		KeyStorage:  keyStorage,
		CertStorage: certStorage,
	}
	if r.err != nil {
		return nil, r.err
	}
	if vaultConfig.TransitPath == "" {
		vaultConfig.TransitPath = "transit"
	}
	return vaultConfig, nil
}
