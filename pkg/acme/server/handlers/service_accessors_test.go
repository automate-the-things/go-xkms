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
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoveragePush_GetStorageFactory(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	factory := service.GetStorageFactory()
	assert.NotNil(t, factory)
	assert.Equal(t, service.storageFactory, factory)
}

func TestCoveragePush_GetNonceService(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	nonceService := service.GetNonceService()
	assert.NotNil(t, nonceService)
	assert.Equal(t, service.nonceService, nonceService)
}

func TestCoveragePush_SetOrderFinalizeHooks(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	registry := NewOrderFinalizeHookRegistry()
	service.SetOrderFinalizeHooks(registry)

	assert.Equal(t, registry, service.orderFinalizeHooks)
	assert.Equal(t, registry, service.params.OrderFinalizeHooks)
}

func TestCoveragePush_SetOrderFinalizeHooks_NilParams(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Set params to nil to test nil check
	service.params = nil

	registry := NewOrderFinalizeHookRegistry()
	service.SetOrderFinalizeHooks(registry)

	assert.Equal(t, registry, service.orderFinalizeHooks)
}

func TestCoveragePush_GetOrderFinalizeHooks(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	registry := NewOrderFinalizeHookRegistry()
	service.orderFinalizeHooks = registry

	result := service.GetOrderFinalizeHooks()
	assert.Equal(t, registry, result)
}

func TestCoveragePush_SetPreIssuanceHooks(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	registry := NewPreIssuanceHookRegistry()
	service.SetPreIssuanceHooks(registry)

	assert.Equal(t, registry, service.preIssuanceHooks)
	assert.Equal(t, registry, service.params.PreIssuanceHooks)
}

func TestCoveragePush_SetPreIssuanceHooks_NilParams(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Set params to nil to test nil check
	service.params = nil

	registry := NewPreIssuanceHookRegistry()
	service.SetPreIssuanceHooks(registry)

	assert.Equal(t, registry, service.preIssuanceHooks)
}

func TestCoveragePush_GetPreIssuanceHooks(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	registry := NewPreIssuanceHookRegistry()
	service.preIssuanceHooks = registry

	result := service.GetPreIssuanceHooks()
	assert.Equal(t, registry, result)
}

func TestCoveragePush_SetGlobalComplianceConfig(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	config := &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	service.SetGlobalComplianceConfig(config)

	assert.Equal(t, config, service.globalComplianceConfig)
	assert.Equal(t, config, service.params.GlobalComplianceConfig)
}

func TestCoveragePush_SetGlobalComplianceConfig_NilParams(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Set params to nil to test nil check
	service.params = nil

	config := &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	service.SetGlobalComplianceConfig(config)

	assert.Equal(t, config, service.globalComplianceConfig)
}

func TestCoveragePush_GetGlobalComplianceConfig(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	config := &GlobalComplianceConfig{
		ComplianceConfig: ComplianceConfig{
			Enabled: true,
		},
	}
	service.globalComplianceConfig = config

	result := service.GetGlobalComplianceConfig()
	assert.Equal(t, config, result)
}

func TestCoveragePush_GetGlobalComplianceConfig_Nil(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.globalComplianceConfig = nil
	result := service.GetGlobalComplianceConfig()
	assert.Nil(t, result)
}

// mockCAAValidatorCovPush for testing CAA validation
type mockCAAValidatorCovPush struct {
	err error
}

func (m *mockCAAValidatorCovPush) Validate(_ context.Context, _ string, _ bool, _ string, _ string) error {
	return m.err
}

func TestCoveragePush_SetCAAValidator(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	validator := &mockCAAValidatorCovPush{}
	service.SetCAAValidator(validator)

	assert.Equal(t, validator, service.caaValidator)
}

func TestCoveragePush_GetCAAValidator(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	validator := &mockCAAValidatorCovPush{}
	service.caaValidator = validator

	result := service.GetCAAValidator()
	assert.Equal(t, validator, result)
}

func TestCoveragePush_GetCAAValidator_Nil(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.caaValidator = nil
	result := service.GetCAAValidator()
	assert.Nil(t, result)
}

func TestCoveragePush_SetNonceGenerator(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	customGen := func() (string, error) {
		return "custom-nonce", nil
	}
	service.SetNonceGenerator(customGen)

	// Verify by calling the generator
	nonce, err := service.nonceGenerator()
	assert.NoError(t, err)
	assert.Equal(t, "custom-nonce", nonce)
}

func TestCoveragePush_GetNonceGenerator(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	gen := service.GetNonceGenerator()
	assert.NotNil(t, gen)

	// Test that it works
	nonce, err := gen()
	assert.NoError(t, err)
	assert.NotEmpty(t, nonce)
}

func TestCoveragePush_NewRestService_CustomNonceGenerator(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	customGen := func() (string, error) {
		return "custom-nonce", nil
	}

	params := &Params{
		BaseRESTURI:    "https://acme.test.example.com",
		CA:             &MockCA{},
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		StorageFactory: service.storageFactory,
		NonceGenerator: customGen,
	}

	newService, err := NewRestService(params)
	require.NoError(t, err)

	restService := newService.(*RestService)
	nonce, err := restService.generateNonce()
	assert.NoError(t, err)
	assert.Equal(t, "custom-nonce", nonce)
}
