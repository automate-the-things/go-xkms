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

package mcp

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// TestMapCAError_DomainSentinels asserts the JSON-RPC code for each sentinel
// mapCAError classifies, matching pkg/api/grpc/service_ca.go's classification
// of the same conditions (a nil CA instance -> Unavailable; a missing
// required field -> InvalidArgument).
func TestMapCAError_DomainSentinels(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"CA not configured", xkms.ErrNotConfigured, ErrCodeServiceUnavailable},
		{"nil request", xkms.ErrNilRequest, ErrCodeInvalidParams},
		{"nil data", xkms.ErrNilData, ErrCodeInvalidParams},
		{"fleet agent claim requested", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrFleetAgentClaimRequested}, ErrCodeInvalidParams},
		{"validation failure", &xkms.ErrValidation{Sentinel: xkms.ErrMissingRequiredField, Detail: "common_name is required"}, ErrCodeInvalidParams},
		{"tenant binding refusal", &xkms.TenantBindingError{Op: "sign csr", CallerTenantID: "a", TargetTenantID: "b"}, sdkssh.JSONRPCCodeNotFound},
		{"spiffe kind refusal", &xkms.ErrValidation{Sentinel: xkms.ErrSPIFFEKindWithoutTenant}, ErrCodeInvalidParams},
		{"service lifetime in days", &xkms.ErrValidation{Sentinel: xkms.ErrServiceValidityDays}, ErrCodeInvalidParams},
		{"service of a tenant without a ca", workloadidentity.ErrSVIDTenantCARequired, ErrCodeForbidden},
		{"service of an inactive tenant", xkms.ErrServiceTenantInactive, ErrCodeForbidden},
		{"svc kind without permission", &xkms.SPIFFEKindPermissionError{Kind: "svc", Permission: "certs:issue_service", Err: errors.New("denied")}, ErrCodeForbidden},
		{"ak profile refused on sign csr", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrAKProfileRefused}, ErrCodeForbidden},
		{"ak profile refused on issue", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrAKProfileRefused}, ErrCodeForbidden},
		{"ek profile refused on sign csr", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrEKProfileRefused}, ErrCodeForbidden},
		{"ek profile refused on issue", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrEKProfileRefused}, ErrCodeForbidden},
		{"publisher profile refused on sign csr", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrPublisherProfileRefused}, ErrCodeForbidden},
		// A profile's refusal of the request is Invalid params (-32602).
		{"validity exceeds profile on sign csr", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrValidityExceedsProfile}, ErrCodeInvalidParams},
		{"validity exceeds profile on issue", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrValidityExceedsProfile}, ErrCodeInvalidParams},
		{"negative validity", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrInvalidValidity}, ErrCodeInvalidParams},
		{"ca request", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrCARequestNotPermitted}, ErrCodeInvalidParams},
		{"extended key usage", &xkms.ErrCAOperation{Operation: "issue certificate", Err: ca.ErrExtKeyUsageNotPermitted}, ErrCodeInvalidParams},
		{"key usage", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrKeyUsageNotPermitted}, ErrCodeInvalidParams},
		{"subject", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrSubjectNotCommonNameOnly}, ErrCodeInvalidParams},
		{"subject alternative name", &xkms.ErrCAOperation{Operation: "sign csr", Err: ca.ErrSubjectAltNameNotPermitted}, ErrCodeInvalidParams},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := mapCAError(tt.err)
			var keyErr *KeyOpError
			require.ErrorAs(t, err, &keyErr)
			assert.Equal(t, tt.code, keyErr.Code)
			assert.ErrorIs(t, err, tt.err)
		})
	}
}

// TestMapCAError_Unclassified proves mapCAError's floor: a wrapped
// *xkms.ErrCAOperation (or any other error outside its sentinel checks)
// becomes ErrCodeInternalError, matching gRPC's fixed codes.Internal
// fallback for a CA servicer failure.
func TestMapCAError_Unclassified(t *testing.T) {
	err := mapCAError(&xkms.ErrCAOperation{Operation: "sign csr", Err: errors.New("hsm exploded")})
	var keyErr *KeyOpError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, ErrCodeInternalError, keyErr.Code)
}

// TestMapCAError_Nil proves mapCAError passes a nil error through unchanged.
func TestMapCAError_Nil(t *testing.T) {
	assert.NoError(t, mapCAError(nil))
}
