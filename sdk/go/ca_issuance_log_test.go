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

package xkms_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// sdkIssuanceLog implements the CA's transparency log with the SDK's
// exported names alone, the way an application on the public SDK does.
type sdkIssuanceLog struct {
	mu      sync.Mutex
	entries []xkms.TrustedCAIssuedEntry
	err     error
}

var _ xkms.TrustedCAIssuanceLog = (*sdkIssuanceLog)(nil)

func (l *sdkIssuanceLog) AppendIssued(_ context.Context, entry *xkms.TrustedCAIssuedEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	l.entries = append(l.entries, *entry)
	return nil
}

func newSDKLoggedCA(t *testing.T, log xkms.TrustedCAIssuanceLog) (xkms.TrustedCA, error) {
	t.Helper()
	config := xkms.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "SDK Logged Root CA"
	config.Identity[0].Keys[0].KeyType = "CA"
	return newSDKLoggedCAWithConfig(t, config, log)
}

func newSDKLoggedCAWithConfig(t *testing.T, config *xkms.TrustedCAMultiIdentityConfig, log xkms.TrustedCAIssuanceLog) (xkms.TrustedCA, error) {
	t.Helper()
	sw, err := xkms.NewSoftwareBackend(&xkms.SoftwareBackendConfig{KeyStorage: xkms.NewStorageMemory()})
	if err != nil {
		t.Fatalf("software backend: %v", err)
	}
	keyStore, err := xkms.NewServiceBackend(&xkms.ServiceBackendConfig{Backend: sw, CertStorage: xkms.NewStorageMemory()})
	if err != nil {
		t.Fatalf("service backend: %v", err)
	}
	certs, err := xkms.NewCertStore(&xkms.CertStoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("cert store: %v", err)
	}
	trustedCA, err := xkms.NewTrustedCAFromMultiIdentityConfig(&xkms.TrustedCAMultiIdentityParams{
		Config:   config,
		KeyStore: keyStore,
		BackendForStore: func(string, xkms.StoreType) (xkms.ServiceBackend, error) {
			return keyStore, nil
		},
		RevocationStore: xkms.NewStorageMemory(),
		CertStore:       certs,
		IssuanceLog:     log,
	})
	if err != nil {
		t.Fatalf("new CA: %v", err)
	}
	return trustedCA, trustedCA.Init(context.Background())
}

// An SDK-only application supplies the CA's transparency log and sees the
// refusals through the SDK's own error names.
func TestSDK_TrustedCAIssuanceLog(t *testing.T) {
	t.Run("entries", func(t *testing.T) {
		log := &sdkIssuanceLog{}
		trustedCA, err := newSDKLoggedCA(t, log)
		if err != nil {
			t.Fatalf("init CA: %v", err)
		}
		root, err := trustedCA.CACertificate()
		if err != nil {
			t.Fatalf("root: %v", err)
		}
		log.mu.Lock()
		defer log.mu.Unlock()
		if len(log.entries) == 0 || log.entries[0].CertificateSHA256 != sha256.Sum256(root.Raw) {
			t.Fatalf("the root certificate has no cert-issued entry: %+v", log.entries)
		}
	})

	t.Run("append fails", func(t *testing.T) {
		_, err := newSDKLoggedCA(t, &sdkIssuanceLog{err: errors.New("log unavailable")})
		if !errors.Is(err, xkms.ErrCAIssuanceLogFailed) {
			t.Fatalf("want ErrCAIssuanceLogFailed, got %v", err)
		}
	})

	t.Run("no log", func(t *testing.T) {
		_, err := newSDKLoggedCA(t, nil)
		if !errors.Is(err, xkms.ErrCAIssuanceLogRequired) {
			t.Fatalf("want ErrCAIssuanceLogRequired, got %v", err)
		}
	})
}
