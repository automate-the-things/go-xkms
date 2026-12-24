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
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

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
	// NotAfter ends the key binding; zero binds the key with no end. A
	// create naming the admin by certificate sets it to the certificate's
	// NotAfter.
	NotAfter time.Time
}

// notAfterUnix is NotAfter in the form go-qrdb's AddCertBinding takes: Unix
// seconds, 0 for no end.
func (a TenantFirstAdmin) notAfterUnix() int64 {
	if a.NotAfter.IsZero() {
		return 0
	}
	return a.NotAfter.Unix()
}

// FirstAdminRequiredError refuses a tenant create that names no first admin,
// names one without the field Missing, or names a key fingerprint that is not
// 64 hex characters (Missing then says the form it must take).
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

// ErrFirstAdminCertNotValidNow reports an admin certificate in a create
// request that has expired or is not yet valid.
var ErrFirstAdminCertNotValidNow = errors.New("keystore: first admin certificate is outside its validity window")

// firstAdminNow is the clock a first admin certificate's validity window is
// checked against; tests replace it.
var firstAdminNow = time.Now

func (a TenantFirstAdmin) validate(tenantID string) error {
	if strings.TrimSpace(a.Username) == "" {
		return &FirstAdminRequiredError{TenantID: tenantID, Missing: "username"}
	}
	if strings.TrimSpace(a.KeyFingerprint) == "" {
		return &FirstAdminRequiredError{TenantID: tenantID, Missing: "key fingerprint"}
	}
	if sum, err := hex.DecodeString(a.KeyFingerprint); err != nil || len(sum) != sha256.Size {
		return &FirstAdminRequiredError{TenantID: tenantID, Missing: firstAdminFingerprintForm}
	}
	return nil
}

// firstAdminFingerprintForm is FirstAdminRequiredError.Missing for a key
// fingerprint that is not the hex SHA-256 of a SubjectPublicKeyInfo.
const firstAdminFingerprintForm = "key fingerprint as 64 hex characters (the SHA-256 of its SubjectPublicKeyInfo)"

// thumbprint returns the key fingerprint in the form go-qrdb binds an mTLS
// identity under: the same SHA-256 of the SubjectPublicKeyInfo, base64url
// with no padding (qrdbsdk.ComputeSPKIThumbprint). Call it only after
// validate has passed.
func (a TenantFirstAdmin) thumbprint() string {
	sum, _ := hex.DecodeString(a.KeyFingerprint)
	return base64.RawURLEncoding.EncodeToString(sum)
}

// KeyFingerprint returns the TenantFirstAdmin.KeyFingerprint of a public key
// given as DER SubjectPublicKeyInfo.
func KeyFingerprint(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return hex.EncodeToString(sum[:])
}

// firstAdminFromRequest reads the first admin of a transport create request:
// the username, and the fingerprint and NotAfter of the admin certificate's
// key when the request carries one. A certificate outside its validity window
// is refused.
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
	if now := firstAdminNow(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return TenantFirstAdmin{}, fmt.Errorf("%w: valid %s to %s", ErrFirstAdminCertNotValidNow,
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
	}
	admin.KeyFingerprint = KeyFingerprint(cert.RawSubjectPublicKeyInfo)
	admin.NotAfter = cert.NotAfter
	return admin, nil
}

// FirstAdminBinder returns the binder that creates a new tenant's first admin
// named by username and key fingerprint, for callers that create tenants
// through go-qrdb directly (the admin plane).
func (s *XKMSService) FirstAdminBinder(username, keyFingerprint string) qrdbsdk.FirstAdminBinder {
	return s.firstAdminBinder(TenantFirstAdmin{Username: username, KeyFingerprint: keyFingerprint})
}

// FirstAdminUserService is the slice of the embedded node's user service a
// new tenant's first admin is created through. It is the node's own service,
// not a caller's client: the caller was authorized to create the tenant, and
// the admin is part of that create (go-qrdb binds it inside CreateTenant).
type FirstAdminUserService interface {
	CreateUser(ctx context.Context, req *qrdbsdk.CreateUserRequest) (*qrdbsdk.User, error)
	AddCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbsdk.User, error)
	DeleteUser(ctx context.Context, id uint64) error
}

// SetFirstAdminUsers wires the node user service a new tenant's first admin
// is created through; node is read at each create and may return nil while
// the node is not serving, which refuses the create.
func (s *XKMSService) SetFirstAdminUsers(node func() FirstAdminUserService) {
	s.firstAdminUsers = node
}

// firstAdminBinder is the binder go-qrdb runs inside CreateTenant: it creates
// the admin user in the new tenant with the Admin role and binds the admin's
// key fingerprint to it. ctx is bound to the new tenant by go-qrdb. A failed
// binding removes the user it created, so the undone create leaves nothing.
func (s *XKMSService) firstAdminBinder(admin TenantFirstAdmin) qrdbsdk.FirstAdminBinder {
	return qrdbsdk.FirstAdminBinderFunc(func(ctx context.Context, info *qrdbsdk.ServiceTenantInfo) error {
		if info == nil {
			return ErrNilRequest
		}
		if err := admin.validate(info.ID); err != nil {
			return err
		}
		// The tenant's built-in Admin role: SystemRoleID takes a role name,
		// the one go-qrdb's own bootstrap gives a tenant's administrator.
		roleIDs := []string{qrdbsdk.SystemRoleID(info.ID, qrdbsdk.RoleNameAdmin)}
		if s.firstAdminUsers != nil {
			return bindFirstAdminOnNode(ctx, s.firstAdminUsers(), info.ID, admin, roleIDs)
		}
		if s.users == nil {
			return ErrNotConfigured
		}
		u, err := s.users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
			Username:             admin.Username,
			WithoutEmailLoginKey: true,
			TenantID:             info.ID,
			RoleIDs:              roleIDs,
		})
		if err != nil {
			return &ErrUserOperation{Operation: "create first admin", Err: err}
		}
		if _, err := s.users.AddCertBinding(ctx, u.ID, admin.thumbprint(), admin.notAfterUnix()); err != nil {
			s.rollbackCreatedUser(ctx, u.ID)
			return &ErrUserOperation{Operation: "bind first admin key", Err: err}
		}
		return nil
	})
}

// bindFirstAdminOnNode creates the first admin through the node user service
// users and binds its key; a nil users (node not serving) refuses.
func bindFirstAdminOnNode(ctx context.Context, users FirstAdminUserService, tenantID string, admin TenantFirstAdmin, roleIDs []string) error {
	if users == nil {
		return ErrNotConfigured
	}
	u, err := users.CreateUser(ctx, &qrdbsdk.CreateUserRequest{
		Username:             admin.Username,
		WithoutEmailLoginKey: true,
		TenantID:             tenantID,
		RoleIDs:              roleIDs,
	})
	if err != nil {
		return &ErrUserOperation{Operation: "create first admin", Err: err}
	}
	if _, err := users.AddCertBinding(ctx, u.ID, admin.thumbprint(), admin.notAfterUnix()); err != nil {
		if delErr := users.DeleteUser(ctx, u.ID); delErr != nil {
			log.Printf("xkms: rollback of first admin %d of tenant %q failed: %v", u.ID, tenantID, delErr)
		}
		return &ErrUserOperation{Operation: "bind first admin key", Err: err}
	}
	return nil
}
