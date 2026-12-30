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

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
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

// refusingCA answers every CA call the way the service answers a call that
// carries no caller identity.
type refusingCA struct{}

func (refusingCA) refuse(op string) error { return fmt.Errorf("%s: %w", op, auth.ErrUnauthenticated) }

func (c refusingCA) GetCACertificate(context.Context, *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error) {
	return nil, c.refuse("get ca certificate")
}

func (c refusingCA) SignCSR(context.Context, *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	return nil, c.refuse("sign csr")
}

func (c refusingCA) IssueCertificate(context.Context, *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	return nil, c.refuse("issue certificate")
}

func (c refusingCA) RevokeCertificate(context.Context, *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error) {
	return nil, c.refuse("revoke certificate")
}

func (c refusingCA) GenerateCRL(context.Context, *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error) {
	return nil, c.refuse("generate crl")
}

func (c refusingCA) IsRevoked(context.Context, *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error) {
	return nil, c.refuse("is revoked")
}

// TestCAHandlers_NoIdentityIsUnauthenticated proves every CA handler answers
// a CA refusal for a missing identity as codes.Unauthenticated once a CA is
// configured, never Internal.
func TestCAHandlers_NoIdentityIsUnauthenticated(t *testing.T) {
	s := &Service{}
	s.SetCA(refusingCA{})
	ctx := context.Background()
	calls := map[string]func() error{
		"GetCACertificate": func() error { _, err := s.GetCACertificate(ctx, &pb.GetCACertificateRequest{}); return err },
		"SignCSR":          func() error { _, err := s.SignCSR(ctx, &pb.SignCSRRequest{CsrPem: []byte("csr")}); return err },
		"IssueCertificate": func() error {
			_, err := s.IssueCertificate(ctx, &pb.IssueCertificateRequest{CommonName: "cn"})
			return err
		},
		"RevokeCertificate": func() error {
			_, err := s.RevokeCertificate(ctx, &pb.RevokeCertificateRequest{SerialNumber: "0a"})
			return err
		},
		"GenerateCRL": func() error { _, err := s.GenerateCRL(ctx, &pb.GenerateCRLRequest{}); return err },
		"IsRevoked":   func() error { _, err := s.IsRevoked(ctx, &pb.IsRevokedRequest{SerialNumber: "0a"}); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, codes.Unauthenticated, status.Code(call()))
		})
	}
}
