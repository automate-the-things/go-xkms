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

//go:build awskms

package awskms

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/jeremyhahn/go-xkms/internal/cloudsource"
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Config contains configuration for AWS KMS backend operations.
// It specifies the AWS region, credentials, and optional endpoint override.
type Config struct {
	// Region is the AWS region where KMS keys will be managed.
	// Examples: "us-east-1", "us-west-2", "eu-west-1"
	Region string `yaml:"region" json:"region" mapstructure:"region"`

	// Credentials supplies the AWS credential each KMS request is signed with.
	// When it is set it is the only credential used: AccessKeyID,
	// SecretAccessKey and SessionToken are ignored, and a source that refuses
	// fails the operation instead of falling back to them or to the IAM role
	// or environment credentials. The backend asks it for every request and
	// keeps nothing, so a source that is slow to answer does its own caching
	// (cloudidentity.NewCachingSource).
	Credentials cloudidentity.Source `yaml:"-" json:"-" mapstructure:"-"`

	// AccessKeyID is the AWS access key ID.
	// Optional - if not provided, will use IAM role or environment credentials.
	AccessKeyID string `yaml:"access_key_id,omitempty" json:"access_key_id,omitempty" mapstructure:"access_key_id"`

	// SecretAccessKey is the AWS secret access key.
	// Optional - if not provided, will use IAM role or environment credentials.
	SecretAccessKey string `yaml:"secret_access_key,omitempty" json:"secret_access_key,omitempty" mapstructure:"secret_access_key"`

	// SessionToken is the AWS session token for temporary credentials.
	// Optional - used for temporary security credentials.
	SessionToken string `yaml:"session_token,omitempty" json:"session_token,omitempty" mapstructure:"session_token"`

	// Endpoint is a custom KMS endpoint URL.
	// Optional - useful for testing with the Floci emulator or custom KMS endpoints.
	// Example: "http://localhost:4566" for the Floci emulator
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint,omitempty" mapstructure:"endpoint"`

	// KeyID is the default KMS key ID or ARN to use.
	// Optional - can be specified per-operation instead.
	// Examples:
	//   - "1234abcd-12ab-34cd-56ef-1234567890ab" (key ID)
	//   - "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" (key ARN)
	//   - "alias/my-key" (key alias)
	KeyID string `yaml:"key_id,omitempty" json:"key_id,omitempty" mapstructure:"key_id"`

	// MLDSAProbeKeys names one existing ML-DSA key for each parameter set to
	// be used, each in one of the forms KeyID takes. At start the backend
	// signs with each key and verifies the signature, and Capabilities
	// declares the parameter sets of these keys; a key that fails stops the
	// start with a *MLDSAProbeError. The credentials need kms:GetPublicKey
	// and kms:Sign on them. No key is created to find out.
	// Optional - when empty, no post-quantum parameter set is declared.
	MLDSAProbeKeys []string `yaml:"mldsa_probe_keys,omitempty" json:"mldsa_probe_keys,omitempty" mapstructure:"mldsa_probe_keys"`

	// Debug enables debug logging for AWS SDK operations.
	Debug bool `yaml:"debug,omitempty" json:"debug,omitempty" mapstructure:"debug"`

	// KeyStorage is the underlying storage for key metadata.
	// This can be file-based, memory-based, or any implementation
	// of the storage.Backend interface.
	// Note: Actual key material stays in AWS KMS, this is for metadata only.
	KeyStorage storage.Backend `yaml:"-" json:"-" mapstructure:"-"`

	// CertStorage is the underlying storage for certificate material.
	// This can be file-based, memory-based, or any implementation
	// of the storage.Backend interface.
	CertStorage storage.Backend `yaml:"-" json:"-" mapstructure:"-"`

	// Tracker is the AEAD safety tracker for nonce/bytes tracking.
	// If nil, a default memory-based tracker will be created.
	// For production systems, provide a persistent tracker.
	Tracker types.AEADSafetyTracker `yaml:"-" json:"-" mapstructure:"-"`

	// Leases is the cluster lease service (go-qrdb's coordinator) that
	// serializes a key's alias and metadata changes across the nodes sharing
	// this KMS account and key store. If nil, a process mutex serializes them.
	Leases leaselock.Leases `yaml:"-" json:"-" mapstructure:"-"`

	// LegacyTenantKeys names the keys tenants created before keys were
	// bound to their tenant (go-xkms#2636), whose metadata records are
	// stored under their bare CN: CN -> the one tenant that owns it. Only
	// that tenant resolves the record at the bare CN, and only while it
	// has no key of that name in its own namespace; no other tenant ever
	// does, and a bare record carrying a tenant_id is refused
	// (ErrMetadataStorage) instead of being resolved.
	// A caller with no tenant (the operator) keeps its access to an
	// assigned CN's bare record: assigning it to a tenant does not take it
	// away from the unscoped namespace, and ListKeys reports the record
	// under the tenant it is assigned to.
	//
	// A tenant whose CN has a bare record written before binding (one
	// without tenant_bound) that this map does not list gets
	// ErrUnassignedLegacyKey, never ErrKeyNotFound, from every lookup and
	// create of that CN: a get-or-create caller must not replace the old
	// key with a new one that hides it. Empty (the default): no bare
	// record is resolved for any tenant.
	//
	// Never assign an operator key (one the unscoped caller created, such
	// as a CA or seal key) here: the tenant it names gets full use of it,
	// delete included. List operator keys in OperatorKeys instead.
	LegacyTenantKeys map[string]string `yaml:"legacy_tenant_keys,omitempty" json:"legacy_tenant_keys,omitempty" mapstructure:"legacy_tenant_keys"`

	// OperatorKeys names the bare-CN keys stored before tenant binding
	// (go-xkms#2636) that belong to the operator (the unscoped caller),
	// not to any tenant. A tenant never resolves such a record: its
	// lookups of that CN report ErrKeyNotFound, not ErrUnassignedLegacyKey,
	// and it may create its own key of that name in its own namespace. A
	// CN may not be both an operator key and a LegacyTenantKeys entry.
	OperatorKeys []string `yaml:"operator_keys,omitempty" json:"operator_keys,omitempty" mapstructure:"operator_keys"`
}

// Validate checks if the configuration is valid and returns an error if not.
// It verifies that required fields are set and that values meet minimum requirements.
func (c *Config) Validate() error {
	if c == nil {
		return ErrInvalidConfig
	}

	// Region is required
	if c.Region == "" {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "region is required"}
	}

	// Validate region format (basic check)
	if !isValidRegion(c.Region) {
		return &errs.Detail{Err: ErrInvalidRegion, Detail: c.Region}
	}

	// A source that holds nil is not equal to nil: it would pass for the
	// credential to use and panic at the first request
	if cloudsource.HoldsNil(c.Credentials) {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("the credential source must not be nil, got a nil %T", c.Credentials)}
	}

	// If static credentials are provided and used, both access key and secret must be present
	if c.Credentials == nil && (c.AccessKeyID == "") != (c.SecretAccessKey == "") {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "both access_key_id and secret_access_key must be provided together"}
	}

	// Storage providers are required
	if c.KeyStorage == nil {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "key storage is required"}
	}
	if c.CertStorage == nil {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "cert storage is required"}
	}

	// KeyID, when the operator supplies one, must be a syntactically valid
	// AWS KMS key ID, key ARN, alias name, or alias ARN. Existence is not
	// checked here -- that happens against the live AWS KMS API the first
	// time the barrier resolves the key (DescribeKey in GetSymmetricKey).
	if c.KeyID != "" && !isValidKeyID(c.KeyID) {
		return &errs.Detail{Err: ErrInvalidKeyID, Detail: c.KeyID}
	}
	for _, keyID := range c.MLDSAProbeKeys {
		if !isValidKeyID(keyID) {
			return &errs.Detail{Err: ErrInvalidKeyID, Detail: fmt.Sprintf("mldsa_probe_keys: %q", keyID)}
		}
	}

	for cn, tenant := range c.LegacyTenantKeys {
		if tenant == "" {
			return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("legacy_tenant_keys: key %q names no tenant", cn)}
		}
		if _, err := newKeyRef(&types.KeyAttributes{CN: cn}); err != nil || cn == "" {
			return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("legacy_tenant_keys: key name %q is not a valid unscoped key name", cn)}
		}
		if _, err := newKeyRef(&types.KeyAttributes{CN: cn, TenantID: tenant}); err != nil {
			return &errs.Joined{Lead: ErrInvalidConfig, Detail: fmt.Sprintf("legacy_tenant_keys: key %q", cn), Cause: err}
		}
	}
	for _, cn := range c.OperatorKeys {
		if _, err := newKeyRef(&types.KeyAttributes{CN: cn}); err != nil || cn == "" {
			return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("operator_keys: key name %q is not a valid unscoped key name", cn)}
		}
		if tenant, assigned := c.LegacyTenantKeys[cn]; assigned {
			return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("operator_keys: key %q is also assigned to tenant %q in legacy_tenant_keys", cn, tenant)}
		}
	}

	return nil
}

// awsAccountID matches a 12-digit AWS account ID, as used in ARNs.
const awsAccountID = `\d{12}`

// awsPartition matches the "aws" partition segment of an ARN, including the
// aws-cn and aws-us-gov partitions used by the China and GovCloud regions.
const awsPartition = `aws(-cn|-us-gov)?`

// awsKMSKeyUUID matches an AWS KMS key identifier's unique-ID component:
// either the standard hyphenated UUID form, or the 32 hex characters AWS
// packs (with no hyphens) after the "mrk-" prefix it uses for multi-Region
// keys.
const awsKMSKeyUUID = `(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`

// awsAliasName matches the segment of a KMS alias name or alias ARN that
// follows "alias/": letters, digits, and /_- (AWS's own alias character set).
const awsAliasName = `[a-zA-Z0-9/_-]+`

var (
	// keyIDPattern matches a bare AWS KMS key ID, e.g.
	// "1234abcd-12ab-34cd-56ef-1234567890ab" or a multi-Region
	// "mrk-1234abcd12ab34cd56ef1234567890ab".
	keyIDPattern = regexp.MustCompile(`^` + awsKMSKeyUUID + `$`)

	// keyARNPattern matches a full AWS KMS key ARN, e.g.
	// "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab".
	keyARNPattern = regexp.MustCompile(`^arn:` + awsPartition + `:kms:[a-z0-9-]+:` + awsAccountID + `:key/` + awsKMSKeyUUID + `$`)

	// aliasNamePattern matches a bare AWS KMS alias name, e.g. "alias/my-key".
	aliasNamePattern = regexp.MustCompile(`^alias/` + awsAliasName + `$`)

	// aliasARNPattern matches a full AWS KMS alias ARN, e.g.
	// "arn:aws:kms:us-east-1:123456789012:alias/my-key".
	aliasARNPattern = regexp.MustCompile(`^arn:` + awsPartition + `:kms:[a-z0-9-]+:` + awsAccountID + `:alias/` + awsAliasName + `$`)
)

// isValidKeyID reports whether keyID is syntactically one of the four
// identifier forms AWS KMS accepts for an existing customer master key: a
// bare key ID, a key ARN, a bare alias name, or an alias ARN. See
// https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#key-id
// for the reference formats.
func isValidKeyID(keyID string) bool {
	return keyIDPattern.MatchString(keyID) ||
		keyARNPattern.MatchString(keyID) ||
		aliasNamePattern.MatchString(keyID) ||
		aliasARNPattern.MatchString(keyID)
}

// String returns a string representation of the config with sensitive data masked.
// Credentials are masked with asterisks to prevent accidental exposure in logs.
func (c *Config) String() string {
	accessKeyMask := "<not set>"
	if c.AccessKeyID != "" {
		if len(c.AccessKeyID) > 4 {
			accessKeyMask = "****" + c.AccessKeyID[len(c.AccessKeyID)-4:]
		} else {
			accessKeyMask = "****"
		}
	}

	secretKeyMask := "<not set>"
	if c.SecretAccessKey != "" {
		secretKeyMask = "****"
	}

	sessionTokenMask := "<not set>"
	if c.SessionToken != "" {
		sessionTokenMask = "****"
	}

	keyIDDisplay := "<not set>"
	if c.KeyID != "" {
		keyIDDisplay = c.KeyID
	}

	endpointDisplay := "<default>"
	if c.Endpoint != "" {
		endpointDisplay = c.Endpoint
	}

	return fmt.Sprintf("AWS KMS Config{Region: %s, CredentialSource: %t, AccessKeyID: %s, SecretAccessKey: %s, SessionToken: %s, Endpoint: %s, KeyID: %s, Debug: %t}",
		c.Region, c.Credentials != nil, accessKeyMask, secretKeyMask, sessionTokenMask, endpointDisplay, keyIDDisplay, c.Debug)
}

// isValidRegion performs basic validation of AWS region format.
// Valid regions follow the pattern: us-east-1, eu-west-2, ap-southeast-1, etc.
func isValidRegion(region string) bool {
	if region == "" {
		return false
	}

	// Allow "local" for emulator testing
	if region == "local" || region == "us-east-1-local" {
		return true
	}

	// Basic validation: must contain at least one hyphen and be alphanumeric
	parts := strings.Split(region, "-")
	if len(parts) < 2 {
		return false
	}

	// Each part should be alphanumeric
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, c := range part {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return false
			}
		}
	}

	return true
}
