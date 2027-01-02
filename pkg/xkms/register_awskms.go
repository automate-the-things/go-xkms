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
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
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
//   - "access_key" (string): AWS access key ID (optional, uses IAM if empty)
//   - "secret_key" (*types.SecretValue): AWS secret access key (optional)
//   - "session_token" (*types.SecretValue): AWS session token (optional)
//   - "endpoint" (string): Custom KMS endpoint (optional, for the Floci emulator)
//   - "key_id" (string): Default KMS key ID or ARN (optional)
//   - "mldsa_probe_keys" (list of string): one existing ML-DSA key for each
//     parameter set to probe (optional)
//   - "leases" (leaselock.Leases): the cluster's leases, which serialize key
//     changes between nodes (optional, one process only if absent)
//   - "credential_source" (cloudidentity.Source): supplies the credential; when it is
//     there, no other credential is used and the secrets above are not opened
//     (optional). The names an xkmsd block has here, "instance" and "preseal",
//     are for its seal and change nothing.
//   - "key_storage" (storage.Backend): where key metadata is kept (optional, in memory if absent)
//   - "cert_storage" (storage.Backend): required by the backend's Validate, which only
//     checks that it is there; the keystore saves certificates elsewhere, see
//     AutoConfig.BackendConfigs (optional, in memory if absent)
//
// A value of another type, or a nil object, fails with
// ErrInvalidBackendConfigValue. A secret given as a plain string does too: the
// host owns the secret value and may clear it once the factory has returned.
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
	source, err := cloudCredentialSource(withoutSealCredentialName(config), BackendAWSKMS)
	if err != nil {
		return nil, err
	}
	r := readSettings(config, BackendAWSKMS)
	leases, _ := hostObject[leaselock.Leases](r, "leases")
	awsConfig := &awskms.Config{
		Region:         r.text("region"),
		AccessKeyID:    r.text("access_key"),
		Endpoint:       r.text("endpoint"),
		KeyID:          r.text("key_id"),
		MLDSAProbeKeys: r.texts("mldsa_probe_keys"),
		KeyStorage:     keyStorage,
		CertStorage:    certStorage,
		Credentials:    source,
		Leases:         leases,
	}
	// A source is the only credential used, so the static secrets are checked
	// but not opened: one that no longer resolves must not stop the backend.
	if source != nil {
		r.secret("secret_key")
		r.secret("session_token")
	} else {
		awsConfig.SecretAccessKey = r.secretText("secret_key")
		awsConfig.SessionToken = r.secretText("session_token")
	}
	if r.err != nil {
		return nil, r.err
	}
	return awsConfig, nil
}
