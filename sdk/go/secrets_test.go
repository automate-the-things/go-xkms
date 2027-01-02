// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package xkms

import (
	"errors"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbsecure "github.com/jeremyhahn/go-qrdb/sdk/go/secure"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
)

// A pointer to one type is assignable to a pointer to another only when the
// two are the same type, so this file does not compile once an alias becomes
// a type of its own.
var (
	_ *SecretsClient                          = (*qrdbtransport.CredentialClient)(nil)
	_ *SecretsLifecycleClient                 = (*qrdbtransport.CredentialLifecycleClient)(nil)
	_ *SecretsServicer                        = (*qrdbsdk.ServiceCredentialServicer)(nil)
	_ *SecretsLifecycleServicer               = (*qrdbsdk.CredentialLifecycleServicer)(nil)
	_ *SecretsBuffer                          = (*qrdbsecure.Buffer)(nil)
	_ *SecretsSubmitRequest                   = (*qrdbtransport.CredentialSubmitRequest)(nil)
	_ *SecretsStrategyResponse                = (*qrdbtransport.CredentialStrategyResponse)(nil)
	_ *SecretsListRequest                     = (*qrdbtransport.CredentialListRequest)(nil)
	_ *SecretsListResponse                    = (*qrdbtransport.CredentialListResponse)(nil)
	_ *SecretsRotateRequest                   = (*qrdbtransport.CredentialRotateRequest)(nil)
	_ *SecretsRotateResponse                  = (*qrdbtransport.CredentialRotateResponse)(nil)
	_ *SecretsSetRotationPolicyRequest        = (*qrdbtransport.CredentialSetRotationPolicyRequest)(nil)
	_ *SecretsRotationPolicyResponse          = (*qrdbtransport.CredentialRotationPolicyResponse)(nil)
	_ *SecretsRetrieveVersionRequest          = (*qrdbtransport.CredentialRetrieveVersionRequest)(nil)
	_ *SecretsListVersionsRequest             = (*qrdbtransport.CredentialListVersionsRequest)(nil)
	_ *SecretsListVersionsResponse            = (*qrdbtransport.CredentialListVersionsResponse)(nil)
	_ *SecretsVersionInfo                     = (*qrdbtransport.CredentialVersionInfo)(nil)
	_ *SecretsGCRequest                       = (*qrdbtransport.CredentialGCRequest)(nil)
	_ *SecretsGCResponse                      = (*qrdbtransport.CredentialGCResponse)(nil)
	_ *SecretsMigrationConflict               = (*qrdbtransport.CredentialMigrationConflict)(nil)
	_ *SecretsMigrationConflictsResponse      = (*qrdbtransport.CredentialMigrationConflictsResponse)(nil)
	_ *SecretsResolveMigrationConflictRequest = (*qrdbtransport.CredentialResolveMigrationConflictRequest)(nil)
	_ *SecretsSoftDeleteRequest               = (*qrdbtransport.CredentialSoftDeleteRequest)(nil)
	_ *SecretsUndeleteRequest                 = (*qrdbtransport.CredentialUndeleteRequest)(nil)
	_ *SecretsDestroyVersionsRequest          = (*qrdbtransport.CredentialDestroyVersionsRequest)(nil)
	_ *SecretsSetMetadataRequest              = (*qrdbtransport.CredentialSetMetadataRequest)(nil)
	_ *SecretsDescribeRequest                 = (*qrdbtransport.CredentialDescribeRequest)(nil)
	_ *SecretsDescribeResponse                = (*qrdbtransport.CredentialDescribeResponse)(nil)
	_ *SecretsRotateOptions                   = (*qrdbsdk.RotateOptions)(nil)
	_ *SecretsRotateResult                    = (*qrdbsdk.RotateResult)(nil)
	_ *SecretsVersion                         = (*qrdbsdk.CredentialVersion)(nil)
	_ *SecretsCustodyClass                    = (*qrdbsdk.CredentialCustodyClass)(nil)
	_ *SecretsRotationPolicy                  = (*qrdbsdk.RotationPolicy)(nil)
	_ *SecretsRotationPolicyStatus            = (*qrdbsdk.CredentialRotationPolicyStatus)(nil)
	_ *SecretsInfo                            = (*qrdbsdk.CredentialInfo)(nil)
	_ *SecretsMigrationResolution             = (*qrdbsdk.MigrationResolution)(nil)
	_ *SecretsMigrationConflictError          = (*qrdbsdk.CredentialMigrationConflictError)(nil)
	_ *SecretsKeyNotFoundError                = (*qrdbtransport.KeyNotFoundError)(nil)
	_ *SecretsBarrierSealedError              = (*qrdbtransport.BarrierSealedError)(nil)
	_ *SecretsCapabilityUnsupportedError      = (*qrdbtransport.CapabilityUnsupportedError)(nil)
)

// TestSecretsAliases_AreGoQRDBs holds the constants to go-qrdb's; the
// declarations above hold the types.
func TestSecretsAliases_AreGoQRDBs(t *testing.T) {
	for name, pair := range map[string][2]any{
		"SecretsStrategyManual":           {qrdbsdk.CredentialStrategyManual, SecretsStrategyManual},
		"SecretsStrategyBarrier":          {qrdbsdk.CredentialStrategyBarrier, SecretsStrategyBarrier},
		"SecretsMigrationImport":          {qrdbsdk.MigrationImport, SecretsMigrationImport},
		"SecretsMigrationDiscard":         {qrdbsdk.MigrationDiscard, SecretsMigrationDiscard},
		"SecretsCustodyPlatform":          {qrdbsdk.CredentialCustodyPlatform, SecretsCustodyPlatform},
		"SecretsCustodyProviderEnvelope":  {qrdbsdk.CredentialCustodyProviderEnvelope, SecretsCustodyProviderEnvelope},
		"SecretsCustodyProviderPlaintext": {qrdbsdk.CredentialCustodyProviderPlaintext, SecretsCustodyProviderPlaintext},
	} {
		assert.Equal(t, pair[0], pair[1], name)
	}
}

// TestSecretsErrors_MatchGoQRDBs wraps each error go-qrdb returns and finds
// it by the name this package gives it.
func TestSecretsErrors_MatchGoQRDBs(t *testing.T) {
	for name, pair := range map[string]struct{ returned, want error }{
		"ErrSecretsNotFound":                {qrdbsdk.ErrCredentialNotFound, ErrSecretsNotFound},
		"ErrSecretsVersionNotFound":         {qrdbsdk.ErrVersionNotFound, ErrSecretsVersionNotFound},
		"ErrSecretsVersionExpired":          {qrdbsdk.ErrVersionExpired, ErrSecretsVersionExpired},
		"ErrSecretsVersionDestroyed":        {qrdbsdk.ErrVersionDestroyed, ErrSecretsVersionDestroyed},
		"ErrSecretsDeleted":                 {qrdbsdk.ErrCredentialDeleted, ErrSecretsDeleted},
		"ErrSecretsEmptyName":               {qrdbsdk.ErrEmptyCredentialName, ErrSecretsEmptyName},
		"ErrSecretsEmptyValue":              {qrdbsdk.ErrEmptyCredentialValue, ErrSecretsEmptyValue},
		"ErrSecretsInvalidGracePeriod":      {qrdbsdk.ErrInvalidGracePeriod, ErrSecretsInvalidGracePeriod},
		"ErrSecretsInvalidMetadata":         {qrdbsdk.ErrInvalidMetadata, ErrSecretsInvalidMetadata},
		"ErrSecretsEnumerationNotSupported": {qrdbsdk.ErrEnumerationNotSupported, ErrSecretsEnumerationNotSupported},
		"ErrSecretsKeyWrapStrategyMismatch": {qrdbsdk.ErrKeyWrapStrategyMismatch, ErrSecretsKeyWrapStrategyMismatch},
		"ErrSecretsDataKeyMissing":          {qrdbsdk.ErrDataKeyMissing, ErrSecretsDataKeyMissing},
		"ErrSecretsSealedValueCorrupt":      {qrdbsdk.ErrSealedValueCorrupt, ErrSecretsSealedValueCorrupt},
		"ErrSecretsAuthorizationDenied":     {qrdbtransport.ErrAuthorizationDenied, ErrSecretsAuthorizationDenied},
	} {
		assert.ErrorIs(t, fmt.Errorf("wrapped: %w", pair.returned), pair.want, name)
	}

	var notFound *SecretsKeyNotFoundError
	assert.True(t, errors.As(fmt.Errorf("wrapped: %w", &qrdbtransport.KeyNotFoundError{}), &notFound))
	var sealed *SecretsBarrierSealedError
	assert.True(t, errors.As(fmt.Errorf("wrapped: %w", &qrdbtransport.BarrierSealedError{}), &sealed))
	var unsupported *SecretsCapabilityUnsupportedError
	assert.True(t, errors.As(fmt.Errorf("wrapped: %w", &qrdbtransport.CapabilityUnsupportedError{}), &unsupported))
	var conflict *SecretsMigrationConflictError
	assert.True(t, errors.As(fmt.Errorf("wrapped: %w", &qrdbsdk.CredentialMigrationConflictError{}), &conflict))
}
