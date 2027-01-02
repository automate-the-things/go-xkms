//go:build codec_json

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

package handlers

import (
	"context"
	"crypto"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveTenantSigningCA_NoTenantIDCoverage(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCAForCoverage(t)
	defer cleanup()

	ctx := context.Background()
	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "",
	}

	result, err := service.resolveTenantSigningCA(ctx, account, "general")
	assert.NoError(t, err)
	assert.Nil(t, result)
}

func TestResolveTenantSigningCA_NonTenantAwareFactoryCoverage(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCAForCoverage(t)
	defer cleanup()

	ctx := context.Background()
	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "tenant-1",
	}

	// Default storage factory is not tenant-aware: a tenant-bound account
	// fails closed rather than using the global CA.
	result, err := service.resolveTenantSigningCA(ctx, account, "general")
	assert.ErrorIs(t, err, ErrTenantStorageUnsupported)
	assert.Nil(t, result)
}

func TestGetTenantCASigner_NilSigningCAInfoCoverage(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCAForCoverage(t)
	defer cleanup()

	ctx := context.Background()
	result, err := service.getTenantCASigner(ctx, nil)
	assert.NoError(t, err)
	assert.Nil(t, result)
}

func TestGetTenantCASigner_UseGlobalDefaultCoverage(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCAForCoverage(t)
	defer cleanup()

	ctx := context.Background()
	signingCAInfo := &entities.SigningCAInfo{
		UseGlobalDefault: true,
	}

	result, err := service.getTenantCASigner(ctx, signingCAInfo)
	assert.NoError(t, err)
	assert.Nil(t, result)
}

func TestResolveTenantComplianceConfig_NoTenantIDCoverage(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCAForCoverage(t)
	defer cleanup()

	ctx := context.Background()
	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "",
	}

	result := service.resolveTenantComplianceConfig(ctx, account)
	assert.Nil(t, result)
}

func TestResolveTenantComplianceConfig_WithGlobalConfigCoverage(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCAForCoverage(t)
	defer cleanup()

	service.globalComplianceConfig = &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}

	ctx := context.Background()
	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "",
	}

	result := service.resolveTenantComplianceConfig(ctx, account)
	assert.NotNil(t, result)
	assert.True(t, result.Enabled)
}

// TestCov92_ResolveTenantComplianceConfig_NoTenantID tests compliance config
// resolution when the account has no tenant ID.
func TestCov92_ResolveTenantComplianceConfig_NoTenantID(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		TenantID: "",
	}

	service.globalComplianceConfig = nil
	result := service.resolveTenantComplianceConfig(context.Background(), account)
	assert.Nil(t, result)

	service.globalComplianceConfig = &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	result = service.resolveTenantComplianceConfig(context.Background(), account)
	require.NotNil(t, result)
	assert.True(t, result.Enabled)
}

// TestCov92_ResolveTenantComplianceConfig_NotTenantAwareFactory tests the path
// where the storage factory doesn't implement TenantAwareFactory.
func TestCov92_ResolveTenantComplianceConfig_NotTenantAwareFactory(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		TenantID: "tenant-123",
	}

	service.globalComplianceConfig = nil
	result := service.resolveTenantComplianceConfig(context.Background(), account)
	assert.Nil(t, result)

	service.globalComplianceConfig = &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	result = service.resolveTenantComplianceConfig(context.Background(), account)
	require.NotNil(t, result)
	assert.True(t, result.Enabled)
}

func TestCoveragePush_ResolveTenantComplianceConfig_NoTenantID(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "", // No tenant ID
	}

	// With global config
	globalConfig := &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	service.globalComplianceConfig = globalConfig

	result := service.resolveTenantComplianceConfig(context.Background(), account)
	assert.NotNil(t, result)
	assert.True(t, result.Enabled)
}

func TestCoveragePush_ResolveTenantComplianceConfig_NoTenantID_NoGlobalConfig(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "", // No tenant ID
	}

	service.globalComplianceConfig = nil

	result := service.resolveTenantComplianceConfig(context.Background(), account)
	assert.Nil(t, result)
}

func TestCoveragePush_ResolveTenantComplianceConfig_NonTenantAwareFactory(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "tenant-123",
	}

	// Global config should be used when factory doesn't support tenants
	globalConfig := &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	service.globalComplianceConfig = globalConfig

	result := service.resolveTenantComplianceConfig(context.Background(), account)
	assert.NotNil(t, result)
	assert.True(t, result.Enabled)
}

func TestCoveragePush_ResolveTenantSigningCA_NoTenantID(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "",
	}

	result, err := service.resolveTenantSigningCA(context.Background(), account, "general")
	assert.NoError(t, err)
	assert.Nil(t, result)
}

func TestCoveragePush_ResolveTenantSigningCA_NonTenantAwareFactory(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	account := &entities.ACMEAccount{
		ID:       12345,
		TenantID: "tenant-123",
	}

	// Standard storage factory doesn't support TenantAwareFactory: a
	// tenant-bound account fails closed rather than using the global CA.
	result, err := service.resolveTenantSigningCA(context.Background(), account, "general")
	assert.ErrorIs(t, err, ErrTenantStorageUnsupported)
	assert.Nil(t, result)
}

func TestCoveragePush_GetTenantCASigner_NilSigningCAInfo(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	signer, err := service.getTenantCASigner(context.Background(), nil)
	assert.NoError(t, err)
	assert.Nil(t, signer)
}

func TestCoveragePush_GetTenantCASigner_UseGlobalDefault(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	signingCAInfo := &entities.SigningCAInfo{
		UseGlobalDefault: true,
	}

	signer, err := service.getTenantCASigner(context.Background(), signingCAInfo)
	assert.NoError(t, err)
	assert.Nil(t, signer)
}

func TestCoveragePush_GetTenantCASigner_NoKMSService(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.kmsService = nil

	signingCAInfo := &entities.SigningCAInfo{
		UseGlobalDefault: false,
		TenantID:         "tenant-123",
		Type:             entities.SigningCATypeIntermediate,
	}

	signer, err := service.getTenantCASigner(context.Background(), signingCAInfo)
	assert.ErrorIs(t, err, ErrTenantSignerUnavailable)
	assert.Nil(t, signer)
}

func TestCoveragePush_GetTenantCASigner_UnknownType(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Set up mock KMS
	service.kmsService = &mockKMSServiceCovPush{}

	signingCAInfo := &entities.SigningCAInfo{
		UseGlobalDefault: false,
		TenantID:         "tenant-123",
		Type:             "unknown-type", // Invalid type
	}

	signer, err := service.getTenantCASigner(context.Background(), signingCAInfo)
	assert.ErrorIs(t, err, ErrTenantCATypeUnsupported)
	assert.Nil(t, signer)
}

// mockKMSServiceCovPush for testing
type mockKMSServiceCovPush struct{}

func (m *mockKMSServiceCovPush) CreateSigningKey(_ context.Context, _ string, _ kms.KeyPurpose, _ string) (*kms.KeyMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) GetSigningKey(_ context.Context, _ string, _ kms.KeyPurpose) (crypto.Signer, error) {
	return nil, errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) ListSigningKeys(_ context.Context, _ string) ([]*kms.KeyMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) DeleteSigningKey(_ context.Context, _, _ string) error {
	return errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) EnableSigningKey(_ context.Context, _, _ string) error {
	return errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) DisableSigningKey(_ context.Context, _, _ string) error {
	return errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) StoreCertificate(_ context.Context, _ string, _ kms.KeyPurpose, _ []byte) error {
	return errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) GetCertificate(_ context.Context, _ string, _ kms.KeyPurpose) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (m *mockKMSServiceCovPush) DeleteCertificate(_ context.Context, _ string, _ kms.KeyPurpose) error {
	return errors.New("not implemented")
}
