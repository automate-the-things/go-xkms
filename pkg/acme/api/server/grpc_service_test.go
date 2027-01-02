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

//go:build !integration

package server

import (
	"context"
	"testing"
	"time"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Proto Conversion Edge Case Tests ---

func TestCov90_ConvertAdminCertToProto_WithTimes(t *testing.T) {
	now := time.Now()

	cert := &admin.CertificateInfo{
		SerialNumber: "123456",
		Subject:      "CN=test",
		Issuer:       "CN=issuer",
		NotBefore:    now,
		NotAfter:     now.AddDate(1, 0, 0),
		IssuedAt:     now,
		Status:       "active",
		CertURL:      "https://example.com/cert",
	}

	result := convertAdminCertToProto(cert)

	assert.NotNil(t, result)
	assert.NotNil(t, result.NotBefore)
	assert.NotNil(t, result.NotAfter)
	assert.NotNil(t, result.IssuedAt)
	assert.Equal(t, "https://example.com/cert", result.CertUrl)
}

func TestCov90_ConvertProtoSettingsToAdmin_WithAllFields(t *testing.T) {
	settings := &adminv1.TenantSettings{
		MaxCertificates:         1000,
		MaxAccounts:             50,
		AllowedKeyAlgorithms:    []string{"RSA", "ECDSA"},
		AllowedChallengeTypes:   []string{"http-01", "dns-01"},
		CertificateValidityDays: 365,
		RequireEab:              true,
		AllowEndorse_01:         true,
		AllowEnroll_01:          false,
	}

	result := convertProtoSettingsToAdmin(settings)

	assert.NotNil(t, result)
	assert.Equal(t, 1000, result.MaxCertificates)
	assert.Equal(t, 50, result.MaxAccounts)
	assert.True(t, result.RequireEAB)
	assert.True(t, result.AllowEndorse01)
	assert.False(t, result.AllowEnroll01)
}

// --- gRPC Success Path Tests with Full Data ---

func TestCov90_GRPC_RevokeCertificate_Success(t *testing.T) {
	mockAdmin := &mockAdminService{}
	server := NewAdminServiceServer(mockAdmin, nil, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.RevokeCertificate(context.Background(), &adminv1.RevokeCertificateRequest{
		Serial: "123456",
		Reason: "key compromise",
	})

	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestCov90_GRPC_GetStatus_Success(t *testing.T) {
	mockAdmin := &mockAdminService{
		caStatus: &admin.CAStatus{
			Identity:    "test-ca",
			Initialized: true,
			Version:     "1.0.0",
			StartedAt:   time.Now(),
		},
	}
	server := NewAdminServiceServer(mockAdmin, nil, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.GetStatus(context.Background(), nil)

	require.NoError(t, err)
	assert.Equal(t, "test-ca", resp.Identity)
	assert.True(t, resp.Initialized)
}

func TestCov90_GRPC_GetStats_Success(t *testing.T) {
	mockAdmin := &mockAdminService{
		caStats: &admin.CAStats{
			TotalCertificates:   100,
			ValidCertificates:   90,
			RevokedCertificates: 10,
		},
	}
	server := NewAdminServiceServer(mockAdmin, nil, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.GetStats(context.Background(), nil)

	require.NoError(t, err)
	assert.Equal(t, int32(100), resp.TotalCertificates)
	assert.Equal(t, int32(90), resp.ValidCertificates)
}

// --- Conversion Function Tests ---

func TestCov90_ConvertAdminTenantToProto_WithSettings(t *testing.T) {
	tenant := &admin.TenantInfo{
		ID:     "tenant-1",
		Name:   "Test Tenant",
		Status: "active",
		Settings: &admin.TenantSettingsInfo{
			MaxCertificates:         500,
			MaxAccounts:             25,
			AllowedKeyAlgorithms:    []string{"RSA"},
			AllowedChallengeTypes:   []string{"http-01"},
			CertificateValidityDays: 90,
			RequireEAB:              true,
			AllowEndorse01:          true,
			AllowEnroll01:           false,
		},
	}

	result := convertAdminTenantToProto(tenant)

	assert.NotNil(t, result)
	assert.NotNil(t, result.Settings)
	assert.Equal(t, int32(500), result.Settings.MaxCertificates)
	assert.True(t, result.Settings.RequireEab)
}
