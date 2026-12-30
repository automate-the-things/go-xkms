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

package testutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

var firstAdmin struct {
	once        sync.Once
	certPEM     string
	fingerprint string
}

func generateFirstAdmin() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic("testutil: generate first admin key: " + err.Error())
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: FirstBootTenantAdmin},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic("testutil: create first admin certificate: " + err.Error())
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic("testutil: parse first admin certificate: " + err.Error())
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	firstAdmin.certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	firstAdmin.fingerprint = hex.EncodeToString(sum[:])
}

// FirstAdminCertPEM returns a test first admin's certificate, generated once
// per test binary, for tenant-create requests that carry the admin's
// certificate (username FirstBootTenantAdmin).
func FirstAdminCertPEM() string {
	firstAdmin.once.Do(generateFirstAdmin)
	return firstAdmin.certPEM
}

// FirstAdminKeyFingerprint returns the hex SHA-256 of the SubjectPublicKeyInfo
// of FirstAdminCertPEM's key, for tenant-create requests that name the first
// admin by key fingerprint.
func FirstAdminKeyFingerprint() string {
	firstAdmin.once.Do(generateFirstAdmin)
	return firstAdmin.fingerprint
}

// NoFirstAdmin is the CreateTenantOption a fixture passes to go-qrdb's
// TenantService.CreateTenant when the tenant's admin user is not under test:
// it names a first-admin binder that binds nobody.
func NoFirstAdmin() qrdbsdk.CreateTenantOption {
	return qrdbsdk.WithFirstAdmin(qrdbsdk.FirstAdminBinderFunc(
		func(context.Context, *qrdbsdk.ServiceTenantInfo) error { return nil }))
}

// FirstAdminUsers is an in-memory stand-in for the embedded node's user
// service a new tenant's first admin is created through
// (xkms.XKMSService.SetFirstAdminUsers), for fixtures with no node. It keeps
// the users it creates and their key bindings; BindErr, when set, fails
// every AddCertBinding.
type FirstAdminUsers struct {
	mu       sync.Mutex
	nextID   uint64
	users    map[uint64]*qrdbsdk.User
	bindings map[uint64]string
	notAfter map[uint64]int64
	BindErr  error
}

// NewFirstAdminUsers returns an empty FirstAdminUsers.
func NewFirstAdminUsers() *FirstAdminUsers {
	return &FirstAdminUsers{users: map[uint64]*qrdbsdk.User{}, bindings: map[uint64]string{}, notAfter: map[uint64]int64{}}
}

// CreateUser records a user in req.TenantID; a username taken in that tenant
// is refused.
func (f *FirstAdminUsers) CreateUser(_ context.Context, req *qrdbsdk.CreateUserRequest) (*qrdbsdk.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.TenantID == req.TenantID && u.Username == req.Username {
			return nil, errors.New("testutil: username taken in tenant")
		}
	}
	f.nextID++
	u := &qrdbsdk.User{ID: f.nextID, Username: req.Username, TenantID: req.TenantID, RoleIDs: append([]string(nil), req.RoleIDs...)}
	f.users[u.ID] = u
	return u, nil
}

// AddCertBinding binds thumbprint to the user, or fails with BindErr. Like
// the node's user service, it refuses a thumbprint that is not a base64url
// (unpadded) SHA-256, the form qrdbsdk.ComputeSPKIThumbprint returns.
func (f *FirstAdminUsers) AddCertBinding(_ context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbsdk.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.BindErr != nil {
		return nil, f.BindErr
	}
	if sum, err := base64.RawURLEncoding.DecodeString(thumbprint); err != nil || len(sum) != sha256.Size {
		return nil, errors.New("testutil: thumbprint is not a base64url SHA-256 SPKI thumbprint")
	}
	u, ok := f.users[userID]
	if !ok {
		return nil, errors.New("testutil: no such user")
	}
	f.bindings[userID] = thumbprint
	f.notAfter[userID] = notAfterUnix
	return u, nil
}

// DeleteUser removes the user and its binding.
func (f *FirstAdminUsers) DeleteUser(_ context.Context, id uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.users, id)
	delete(f.bindings, id)
	delete(f.notAfter, id)
	return nil
}

// Admin returns the user named username in tenantID and the thumbprint bound
// to it; ok is false when there is none.
func (f *FirstAdminUsers) Admin(tenantID, username string) (u *qrdbsdk.User, thumbprint string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, rec := range f.users {
		if rec.TenantID == tenantID && rec.Username == username {
			return rec, f.bindings[id], true
		}
	}
	return nil, "", false
}

// BindingNotAfter returns the end (Unix seconds, 0 for none) of the key
// binding of the user named username in tenantID; ok is false when there is
// no such user.
func (f *FirstAdminUsers) BindingNotAfter(tenantID, username string) (notAfterUnix int64, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, rec := range f.users {
		if rec.TenantID == tenantID && rec.Username == username {
			return f.notAfter[id], true
		}
	}
	return 0, false
}

// FirstAdminCertPEMValid returns a fresh self-signed first admin
// certificate valid from notBefore to notAfter, and the hex SHA-256 of its
// key's SubjectPublicKeyInfo, for tests of a certificate's validity window.
func FirstAdminCertPEMValid(notBefore, notAfter time.Time) (certPEM, fingerprint string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic("testutil: generate first admin key: " + err.Error())
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: FirstBootTenantAdmin},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic("testutil: create first admin certificate: " + err.Error())
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic("testutil: parse first admin certificate: " + err.Error())
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sum[:])
}

// Count returns how many users FirstAdminUsers holds.
func (f *FirstAdminUsers) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.users)
}
