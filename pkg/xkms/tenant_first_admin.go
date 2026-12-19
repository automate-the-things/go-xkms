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

package xkms

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TenantFirstAdmin names a new tenant's first admin: the user created in the
// tenant with the Admin role, and the fingerprint of the key bound to it.
type TenantFirstAdmin struct {
	Username string
	// KeyFingerprint is the lowercase hex SHA-256 of the admin key's
	// DER SubjectPublicKeyInfo.
	KeyFingerprint string
}

// FirstAdminRequiredError refuses a tenant create that names no first admin,
// or names one without the field Missing.
type FirstAdminRequiredError struct {
	TenantID string
	Missing  string
}

func (e *FirstAdminRequiredError) Error() string {
	return fmt.Sprintf("keystore: creating tenant %q requires its first admin's %s", e.TenantID, e.Missing)
}

// ErrFirstAdminCertInvalid reports an admin certificate in a create request
// that is not one PEM-encoded X.509 certificate.
var ErrFirstAdminCertInvalid = errors.New("keystore: first admin certificate is not a PEM X.509 certificate")

func (a TenantFirstAdmin) validate(tenantID string) error {
	if strings.TrimSpace(a.Username) == "" {
		return &FirstAdminRequiredError{TenantID: tenantID, Missing: "username"}
	}
	if strings.TrimSpace(a.KeyFingerprint) == "" {
		return &FirstAdminRequiredError{TenantID: tenantID, Missing: "key fingerprint"}
	}
	return nil
}

// KeyFingerprint returns the TenantFirstAdmin.KeyFingerprint of a public key
// given as DER SubjectPublicKeyInfo.
func KeyFingerprint(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return hex.EncodeToString(sum[:])
}

// firstAdminFromRequest reads the first admin of a transport create request:
// the username, and the fingerprint of the admin certificate's key when the
// request carries one.
func firstAdminFromRequest(req *transport.CreateTenantRequest) (TenantFirstAdmin, error) {
	admin := TenantFirstAdmin{Username: req.AdminUsername}
	if strings.TrimSpace(req.AdminCertPEM) == "" {
		return admin, nil
	}
	block, _ := pem.Decode([]byte(req.AdminCertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return TenantFirstAdmin{}, ErrFirstAdminCertInvalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return TenantFirstAdmin{}, fmt.Errorf("%w: %w", ErrFirstAdminCertInvalid, err)
	}
	admin.KeyFingerprint = KeyFingerprint(cert.RawSubjectPublicKeyInfo)
	return admin, nil
}

// FirstAdminBinder returns the binder that creates a new tenant's first admin
// named by username and key fingerprint, for callers that create tenants
// through go-qrdb directly (the admin plane).
func (s *XKMSService) FirstAdminBinder(username, keyFingerprint string) qrdbsdk.FirstAdminBinder {
	return s.firstAdminBinder(TenantFirstAdmin{Username: username, KeyFingerprint: keyFingerprint})
}

// firstAdminBinder is the binder go-qrdb runs inside CreateTenant: it creates
// the admin user in the new tenant with the Admin role and binds the admin's
// key fingerprint to it. ctx is bound to the new tenant by go-qrdb.
func (s *XKMSService) firstAdminBinder(admin TenantFirstAdmin) qrdbsdk.FirstAdminBinder {
	return qrdbsdk.FirstAdminBinderFunc(func(ctx context.Context, info *qrdbsdk.ServiceTenantInfo) error {
		if s.users == nil {
			return ErrNotConfigured
		}
		u, err := s.users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
			Username:             admin.Username,
			WithoutEmailLoginKey: true,
			TenantID:             info.ID,
			RoleIDs:              []string{qrdbsdk.SystemRoleID(info.ID, qrdbsdk.PermissionRoleAdmin)},
		})
		if err != nil {
			return &ErrUserOperation{Operation: "create first admin", Err: err}
		}
		if _, err := s.users.AddCertBinding(ctx, u.ID, admin.KeyFingerprint, 0); err != nil {
			s.rollbackCreatedUser(ctx, u.ID)
			return &ErrUserOperation{Operation: "bind first admin key", Err: err}
		}
		return nil
	})
}
