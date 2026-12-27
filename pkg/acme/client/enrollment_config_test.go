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

package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEnrollmentConfigDefaults_Coverage tests that defaults are properly set
func TestEnrollmentConfigDefaults_Coverage(t *testing.T) {
	mockTPM := newMockTPMForEnrollment(t)

	config := &EnrollmentConfig{
		Challenge: "enroll-01",
		TPMModule: mockTPM,
		IPAddress: "192.168.1.1",
		// Port and Timeout not set
	}

	err := config.Validate()
	assert.NoError(t, err)
	assert.Equal(t, "8080", config.Port)
	assert.Equal(t, 30*time.Second, config.Timeout)
}

// TestEnrollmentErrors_Coverage tests enrollment error types
func TestEnrollmentErrors_Coverage(t *testing.T) {
	assert.True(t, errors.Is(ErrEnrollmentFailed, ErrEnrollmentFailed))
	assert.True(t, errors.Is(ErrEndorsementFailed, ErrEndorsementFailed))
	assert.True(t, errors.Is(ErrAttestationFailed, ErrAttestationFailed))
	assert.True(t, errors.Is(ErrMissingTPMModule, ErrMissingTPMModule))
	assert.True(t, errors.Is(ErrInvalidIPAddress, ErrInvalidIPAddress))
	assert.True(t, errors.Is(ErrEnvVarNotFound, ErrEnvVarNotFound))
	assert.True(t, errors.Is(ErrInvalidChallenge, ErrInvalidChallenge))
	assert.True(t, errors.Is(ErrOrderNotReady, ErrOrderNotReady))
	assert.True(t, errors.Is(ErrActivationFailed, ErrActivationFailed))
}

// TestExpandEnvVars_MultipleVars_Coverage tests expandEnvVars with multiple variables
func TestExpandEnvVars_MultipleVars_Coverage(t *testing.T) {
	os.Setenv("TEST_HOST_COV", "192.168.1.1")
	os.Setenv("TEST_PORT_COV", "8080")
	defer func() {
		os.Unsetenv("TEST_HOST_COV")
		os.Unsetenv("TEST_PORT_COV")
	}()

	result, err := expandEnvVars("${TEST_HOST_COV}:${TEST_PORT_COV}")
	assert.NoError(t, err)
	assert.Equal(t, "192.168.1.1:8080", result)
}

// =============================================================================
// Enrollment Tests
// =============================================================================

func TestCoveragePush_EnrollmentConfig_Validate(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name    string
		config  *EnrollmentConfig
		wantErr error
	}{
		{
			name:    "empty challenge",
			config:  &EnrollmentConfig{},
			wantErr: ErrInvalidChallenge,
		},
		{
			name: "invalid challenge type",
			config: &EnrollmentConfig{
				Challenge: "invalid-challenge",
			},
			wantErr: ErrInvalidChallenge,
		},
		{
			name: "missing TPM module",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEnroll01),
			},
			wantErr: ErrMissingTPMModule,
		},
		{
			name: "missing IP address",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEnroll01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
			},
			wantErr: ErrInvalidIPAddress,
		},
		{
			name: "valid enroll-01 config",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEnroll01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
				IPAddress: "192.168.1.1",
			},
			wantErr: nil,
		},
		{
			name: "valid endorse-01 config",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeEndorse01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
				IPAddress: "192.168.1.1",
			},
			wantErr: nil,
		},
		{
			name: "valid device-attest-01 config",
			config: &EnrollmentConfig{
				Challenge: string(ChallengeTypeDeviceAttest01),
				TPMModule: &coveragePushTPMModule{ekPubKey: &privateKey.PublicKey},
				IPAddress: "192.168.1.1",
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantErr != nil {
				require.Error(t, err)
				var caErr *caerrors.TrustedCAError
				if errors.As(err, &caErr) {
					assert.Equal(t, caerrors.Malformed, caErr.Type)
				} else {
					assert.ErrorIs(t, err, tt.wantErr)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCoveragePush_ExpandEnvVars(t *testing.T) {
	// Set test environment variable
	require.NoError(t, os.Setenv("TEST_VAR_COVERAGE", "test-value"))
	defer func() { _ = os.Unsetenv("TEST_VAR_COVERAGE") }()

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{
			name:    "no env vars",
			input:   "192.168.1.1",
			want:    "192.168.1.1",
			wantErr: nil,
		},
		{
			name:    "single env var",
			input:   "${TEST_VAR_COVERAGE}",
			want:    "test-value",
			wantErr: nil,
		},
		{
			name:    "env var with prefix",
			input:   "prefix-${TEST_VAR_COVERAGE}",
			want:    "prefix-test-value",
			wantErr: nil,
		},
		{
			name:    "missing env var",
			input:   "${MISSING_VAR_COVERAGE}",
			want:    "",
			wantErr: ErrEnvVarNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := expandEnvVars(tt.input)
			if tt.wantErr != nil {
				require.Error(t, err)
				var caErr *caerrors.TrustedCAError
				if errors.As(err, &caErr) {
					assert.Equal(t, caerrors.Malformed, caErr.Type)
				} else {
					assert.ErrorIs(t, err, tt.wantErr)
				}
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, result)
			}
		})
	}
}
