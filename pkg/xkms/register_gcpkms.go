//go:build gcpkms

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

// Package xkms provides Google Cloud KMS backend registration and factory.
//
// The GCP KMS backend integrates with Google Cloud Key Management Service
// for cloud-based key storage and cryptographic operations.
//
// This file is only compiled when the 'gcpkms' build tag is specified.
package xkms

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendGCPKMS)
	RegisterBackendFactory(BackendGCPKMS, newGCPKMSKeyProvider)
}

// newGCPKMSKeyProvider creates a GCP KMS backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "project_id" (string): GCP project ID (required)
//   - "location" (string): GCP location/region (required)
//   - "key_ring" (string): Key ring identifier (required)
//   - "credentials_file" (string): Path to service account JSON key file (optional)
//   - "mldsa_probe_keys" (list of string): one existing ML-DSA key for each
//     parameter set to probe (optional)
//   - "endpoint" (string): Custom KMS API endpoint (optional)
//   - "insecure" (bool): Plaintext, unauthenticated connection for local emulators (optional, requires "endpoint")
//   - "credential_source" (cloudidentity.Source): supplies the credential; when it is
//     there, no other credential is used (optional). The names an xkmsd block
//     has here, "instance" and "preseal", are for its seal and change nothing.
//   - "key_storage" (storage.Backend): where key metadata is kept (optional, in memory if absent)
//   - "cert_storage" (storage.Backend): required by the backend's Validate, which only
//     checks that it is there; the keystore saves certificates elsewhere, see
//     AutoConfig.BackendConfigs (optional, in memory if absent)
//
// A value of another type, or a nil object, fails with
// ErrInvalidBackendConfigValue.
func newGCPKMSKeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := gcpKMSFactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return keyProvider(gcpkms.NewBackend(context.Background(), cfg))
}

// gcpKMSFactoryConfig builds the GCP KMS backend's configuration from the
// settings map newGCPKMSKeyProvider receives.
func gcpKMSFactoryConfig(config map[string]interface{}) (*gcpkms.Config, error) {
	keyStorage, err := cloudStorage(config, BackendGCPKMS, "key_storage")
	if err != nil {
		return nil, err
	}
	certStorage, err := cloudStorage(config, BackendGCPKMS, "cert_storage")
	if err != nil {
		return nil, err
	}
	source, err := cloudCredentialSource(withoutSealCredentialName(config), BackendGCPKMS)
	if err != nil {
		return nil, err
	}
	r := readSettings(config, BackendGCPKMS)
	gcpConfig := &gcpkms.Config{
		ProjectID:       r.text("project_id"),
		LocationID:      r.text("location"),
		KeyRingID:       r.text("key_ring"),
		CredentialsFile: r.text("credentials_file"),
		Endpoint:        r.text("endpoint"),
		Insecure:        r.flag("insecure"),
		MLDSAProbeKeys:  r.texts("mldsa_probe_keys"),
		KeyStorage:      keyStorage,
		CertStorage:     certStorage,
		Credentials:     source,
	}
	if r.err != nil {
		return nil, r.err
	}
	return gcpConfig, nil
}
