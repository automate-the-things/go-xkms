//go:build azurekv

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

// Package xkms provides Azure Key Vault backend registration and factory.
//
// The Azure Key Vault backend integrates with Microsoft Azure Key Vault
// for cloud-based key storage and cryptographic operations.
//
// This file is only compiled when the 'azurekv' build tag is specified.
package xkms

import (
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendAzureKV)
	RegisterBackendFactory(BackendAzureKV, newAzureKVKeyProvider)
}

// newAzureKVKeyProvider creates an Azure Key Vault backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "vault_url" (string): Azure Key Vault URL (required)
//   - "tenant_id" (string): Azure AD tenant ID (optional)
//   - "client_id" (string): Azure service principal client ID (optional)
//   - "client_secret" (*types.SecretValue): Azure service principal secret (optional)
//   - "allow_local_vault_url" (bool): permit "vault_url" to name localhost
//     or 127.0.0.1, for local development against an emulator or mock.
//     Off by default; a value present under this key that is not a bool
//     fails with ErrInvalidBackendConfigValue rather than being ignored
//     (#140).
//   - "credential_source" (cloudidentity.Source): supplies the credential; when it is
//     there, no other credential is used: "tenant_id", "client_id" and "client_secret"
//     are ignored (optional). The names an xkmsd block has here, "instance"
//     and "preseal", are for its seal and change nothing.
//   - "key_storage" (storage.Backend): where key metadata is kept (optional, in memory if absent)
//   - "cert_storage" (storage.Backend): required by the backend's Validate, which only
//     checks that it is there; the keystore saves certificates elsewhere, see
//     AutoConfig.BackendConfigs (optional, in memory if absent)
//
// A value of another type, or a nil object, fails with
// ErrInvalidBackendConfigValue. A secret given as a plain string does too: the
// host owns the secret value, and keeps it until it has closed the backend.
func newAzureKVKeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := azureKVFactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return keyProvider(azurekv.NewBackend(cfg))
}

// azureKVFactoryConfig builds the Azure Key Vault backend's configuration from
// the settings map newAzureKVKeyProvider receives.
func azureKVFactoryConfig(config map[string]interface{}) (*azurekv.Config, error) {
	keyStorage, err := cloudStorage(config, BackendAzureKV, "key_storage")
	if err != nil {
		return nil, err
	}
	certStorage, err := cloudStorage(config, BackendAzureKV, "cert_storage")
	if err != nil {
		return nil, err
	}
	source, err := cloudCredentialSource(withoutSealCredentialName(config), BackendAzureKV)
	if err != nil {
		return nil, err
	}
	r := readSettings(config, BackendAzureKV)
	clientSecret := r.secret("client_secret")
	if source != nil {
		clientSecret = nil // the source replaces it
	}
	azConfig := &azurekv.Config{
		VaultURL:           r.text("vault_url"),
		TenantID:           r.text("tenant_id"),
		ClientID:           r.text("client_id"),
		ClientSecret:       clientSecret,
		AllowLocalVaultURL: r.flag("allow_local_vault_url"),
		KeyStorage:         keyStorage,
		CertStorage:        certStorage,
		Credentials:        source,
	}
	if r.err != nil {
		return nil, r.err
	}
	return azConfig, nil
}
