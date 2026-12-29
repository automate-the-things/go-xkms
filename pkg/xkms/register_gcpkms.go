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
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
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
//   - "location_id" (string): GCP location/region (required)
//   - "key_ring_id" (string): Key ring identifier (required)
//   - "credentials_file" (string): Path to service account JSON key file (optional)
//   - "endpoint" (string): Custom KMS API endpoint (optional)
//   - "insecure" (bool): Plaintext, unauthenticated connection for local emulators (optional, requires "endpoint")
//   - "credential_source" (cloudidentity.Source): supplies the credential; when it is
//     there, no other credential is used (optional)
//   - "key_storage" (storage.Backend): where key metadata is kept (optional, in memory if absent)
//   - "cert_storage" (storage.Backend): required by the backend's Validate, which only
//     checks that it is there; the keystore saves certificates elsewhere, see
//     AutoConfig.BackendConfigs (optional, in memory if absent)
//
// A "credential_source", "key_storage" or "cert_storage" that is present but nil
// or of another type fails with ErrInvalidBackendConfigValue.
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
	gcpConfig := &gcpkms.Config{KeyStorage: keyStorage, CertStorage: certStorage}

	if v, present := config["credential_source"]; present {
		source, ok := v.(cloudidentity.Source)
		if !ok {
			return nil, &errs.Detail{
				Err:    ErrInvalidBackendConfigValue,
				Detail: fmt.Sprintf("%s: credential_source must be a cloudidentity.Source, got %T", BackendGCPKMS, v),
			}
		}
		gcpConfig.Credentials = source
	}
	if projectID, ok := config["project_id"].(string); ok {
		gcpConfig.ProjectID = projectID
	}
	if locationID, ok := config["location_id"].(string); ok {
		gcpConfig.LocationID = locationID
	}
	if keyRingID, ok := config["key_ring_id"].(string); ok {
		gcpConfig.KeyRingID = keyRingID
	}
	if credFile, ok := config["credentials_file"].(string); ok {
		gcpConfig.CredentialsFile = credFile
	}
	if endpoint, ok := config["endpoint"].(string); ok {
		gcpConfig.Endpoint = endpoint
	}
	if insecureConn, ok := config["insecure"].(bool); ok {
		gcpConfig.Insecure = insecureConn
	}

	return gcpConfig, nil
}
