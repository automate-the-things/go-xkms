//go:build awskms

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

// Package xkms provides AWS KMS backend registration and factory.
//
// The AWS KMS backend integrates with Amazon Web Services Key Management Service
// for cloud-based key storage and cryptographic operations.
//
// This file is only compiled when the 'awskms' build tag is specified.
package xkms

import (
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendAWSKMS)
	RegisterBackendFactory(BackendAWSKMS, newAWSKMSKeyProvider)
}

// newAWSKMSKeyProvider creates an AWS KMS backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "region" (string): AWS region (required)
//   - "access_key_id" (string): AWS access key ID (optional, uses IAM if empty)
//   - "secret_access_key" (string): AWS secret access key (optional)
//   - "session_token" (string): AWS session token (optional)
//   - "endpoint" (string): Custom KMS endpoint (optional, for the Floci emulator)
//   - "key_id" (string): Default KMS key ID or ARN (optional)
//   - "credential_source" (cloudidentity.Source): supplies the credential; when it is
//     there, no other credential is used (optional)
//   - "key_storage" (storage.Backend): where key metadata is kept (optional, in memory if absent)
//   - "cert_storage" (storage.Backend): required by the backend's Validate, which only
//     checks that it is there; the keystore saves certificates elsewhere, see
//     AutoConfig.BackendConfigs (optional, in memory if absent)
//
// A "credential_source", "key_storage" or "cert_storage" that is present but nil
// or of another type fails with ErrInvalidBackendConfigValue.
func newAWSKMSKeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := awsKMSFactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return keyProvider(awskms.NewBackend(cfg))
}

// awsKMSFactoryConfig builds the AWS KMS backend's configuration from the
// settings map newAWSKMSKeyProvider receives.
func awsKMSFactoryConfig(config map[string]interface{}) (*awskms.Config, error) {
	keyStorage, err := cloudStorage(config, BackendAWSKMS, "key_storage")
	if err != nil {
		return nil, err
	}
	certStorage, err := cloudStorage(config, BackendAWSKMS, "cert_storage")
	if err != nil {
		return nil, err
	}
	awsConfig := &awskms.Config{KeyStorage: keyStorage, CertStorage: certStorage}

	if v, present := config["credential_source"]; present {
		source, ok := v.(cloudidentity.Source)
		if !ok {
			return nil, &errs.Detail{
				Err:    ErrInvalidBackendConfigValue,
				Detail: fmt.Sprintf("%s: credential_source must be a cloudidentity.Source, got %T", BackendAWSKMS, v),
			}
		}
		awsConfig.Credentials = source
	}
	if region, ok := config["region"].(string); ok {
		awsConfig.Region = region
	}
	if accessKey, ok := config["access_key_id"].(string); ok {
		awsConfig.AccessKeyID = accessKey
	}
	if secretKey, ok := config["secret_access_key"].(string); ok {
		awsConfig.SecretAccessKey = secretKey
	}
	if token, ok := config["session_token"].(string); ok {
		awsConfig.SessionToken = token
	}
	if endpoint, ok := config["endpoint"].(string); ok {
		awsConfig.Endpoint = endpoint
	}
	if keyID, ok := config["key_id"].(string); ok {
		awsConfig.KeyID = keyID
	}

	return awsConfig, nil
}
