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
	"encoding/hex"
	"encoding/pem"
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
