//go:build codec_json

// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// newTenantWithSettings returns a service holding waivedTenant with settings
// that only its stored record can carry in full.
func newTenantWithSettings(t *testing.T) *waiverSetup {
	t.Helper()
	w := newWaiverSetup(t)
	tenant := w.stored(t)
	tenant.Settings = &entities.TenantSettings{
		MaxCertificates:      5,
		AllowedKeyAlgorithms: []string{"ES256"},
		ComplianceConfig: &entities.ComplianceConfig{
			Enabled: true, RequireSignedReport: true, CustomPolicyPath: "/policy/site.rego", FailOpen: true,
		},
		CustomMetadata: map[string]string{"site": "west"},
	}
	require.NoError(t, w.service.tenantDAO.Save(w.ctx, tenant))
	return w
}

func TestUpdateTenant_KeepsTheSettingsTheRequestLeavesOut(t *testing.T) {
	w := newTenantWithSettings(t)
	want := w.stored(t).Settings

	updated, err := w.service.UpdateTenant(w.ctx, waivedTenant, UpdateTenantRequest{
		Settings: &TenantSettingsInfo{MaxCertificates: 9},
	})
	require.NoError(t, err)

	got := w.stored(t).Settings
	assert.Equal(t, 9, got.MaxCertificates)
	assert.Equal(t, want.ComplianceConfig, got.ComplianceConfig)
	assert.Equal(t, want.CustomMetadata, got.CustomMetadata)
	require.NotNil(t, updated.Settings.ComplianceConfig)
	assert.Equal(t, "/policy/site.rego", updated.Settings.ComplianceConfig.CustomPolicyPath)
}

func TestUpdateTenant_SettingsReadAndSentBackAreUnchanged(t *testing.T) {
	w := newTenantWithSettings(t)
	want := w.stored(t).Settings

	read, err := w.service.GetTenant(w.ctx, waivedTenant)
	require.NoError(t, err)
	assert.Equal(t, &ComplianceConfigInfo{
		Enabled: true, RequireSignedReport: true, CustomPolicyPath: "/policy/site.rego", FailOpen: true,
	}, read.Settings.ComplianceConfig)
	_, err = w.service.UpdateTenant(w.ctx, waivedTenant, UpdateTenantRequest{Settings: read.Settings})
	require.NoError(t, err)

	assert.Equal(t, want, w.stored(t).Settings)
}

func TestUpdateTenant_StoresTheComplianceConfigItIsGiven(t *testing.T) {
	w := newTenantWithSettings(t)

	_, err := w.service.UpdateTenant(w.ctx, waivedTenant, UpdateTenantRequest{
		Settings: &TenantSettingsInfo{ComplianceConfig: &ComplianceConfigInfo{CustomPolicyPath: "/policy/other.rego"}},
	})
	require.NoError(t, err)

	assert.Equal(t, &entities.ComplianceConfig{CustomPolicyPath: "/policy/other.rego"}, w.stored(t).Settings.ComplianceConfig)
}

// An answer is the caller's to change: nothing it holds is the stored record's.
func TestTenantSettings_AnswerSharesNothingWithTheRecord(t *testing.T) {
	stored := &entities.TenantSettings{
		AllowedKeyAlgorithms:  []string{"ES256"},
		AllowedChallengeTypes: []string{"endorse-01"},
		ComplianceConfig:      &entities.ComplianceConfig{CustomPolicyPath: "/policy/site.rego"},
	}
	change := func(info *TenantSettingsInfo) {
		info.AllowedKeyAlgorithms[0] = "changed"
		info.AllowedChallengeTypes[0] = "changed"
		info.ComplianceConfig.CustomPolicyPath = "changed"
	}
	check := func(settings *entities.TenantSettings) {
		t.Helper()
		assert.Equal(t, []string{"ES256"}, settings.AllowedKeyAlgorithms)
		assert.Equal(t, []string{"endorse-01"}, settings.AllowedChallengeTypes)
		assert.Equal(t, "/policy/site.rego", settings.ComplianceConfig.CustomPolicyPath)
	}

	info := tenantSettingsEntityToInfo(stored)
	fromInfo := tenantSettingsInfoToEntity(info)
	change(info)

	check(stored)
	check(fromInfo)
}
