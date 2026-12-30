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

package grpc

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestUnauthenticatedStatus_EveryHandlerGroup proves every handler group's
// error mapper answers a call the service refused for carrying no identity
// as codes.Unauthenticated, never Internal or a group-specific code.
func TestUnauthenticatedStatus_EveryHandlerGroup(t *testing.T) {
	ctx := context.Background()
	refused := fmt.Errorf("some operation: %w", auth.ErrUnauthenticated)
	mappers := map[string]func(error) error{
		"write":                  func(err error) error { return wrapWriteError(ctx, nil, err, codes.Internal, "failed: %v", err) },
		"key operations":         func(err error) error { return mapKeyOpError(ctx, nil, err) },
		"import/export":          func(err error) error { return mapImportExportError("import failed", err) },
		"attestation appraisal":  func(err error) error { return attestationAppraisalCallError(ctx, nil, err) },
		"attestation (mapper)":   mapAttestationAppraisalError,
		"bootstrap":              mapBootstrapError,
		"CA sign CSR":            func(err error) error { return mapSignCSRError(ctx, nil, err) },
		"CA":                     func(err error) error { return status.Error(caCode(err, codes.Internal), err.Error()) },
		"devices":                func(err error) error { return mapDeviceError(ctx, nil, err) },
		"OIDC credentials":       mapOIDCCredentialError,
		"password access mode":   mapAccessModeError,
		"password":               mapPasswordError,
		"PIN":                    func(err error) error { return mapPINError(err, "set PIN") },
		"PIV":                    func(err error) error { return mapPIVError(err, "list PIV slots") },
		"PKCS#11 state":          mapPKCS11StateError,
		"seal store":             mapSealStoreError,
		"signing keys":           mapSigningKeyError,
		"tenants":                func(err error) error { return mapTenantError(err, "get tenant") },
		"TPM policy":             mapTPMPolicyError,
		"trust roots":            mapTrustRootError,
		"unauthenticated helper": unauthenticatedStatus,
	}
	for name, mapper := range mappers {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, codes.Unauthenticated, status.Code(mapper(refused)))
		})
	}
	assert.NoError(t, unauthenticatedStatus(fmt.Errorf("other")), "other errors are left to the group's mapper")
}
