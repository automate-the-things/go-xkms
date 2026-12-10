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

package xkms

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	pkgca "github.com/jeremyhahn/go-xkms/pkg/ca"
)

func TestDefaultRootValidityYears_MatchesPkgCA(t *testing.T) {
	if DefaultRootValidityYears != pkgca.DefaultRootValidityYears {
		t.Fatalf("DefaultRootValidityYears = %d, want %d", DefaultRootValidityYears, pkgca.DefaultRootValidityYears)
	}
}

func TestNewLocalTrustedCA_LoadsTheSameRootOnReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	open := func() TrustedCA {
		t.Helper()
		store, err := NewFileStorageBackend(dir)
		if err != nil {
			t.Fatalf("NewFileStorageBackend() returned error: %v", err)
		}
		ca, err := NewLocalTrustedCA(ctx, store, "Local Test CA")
		if err != nil {
			t.Fatalf("NewLocalTrustedCA() returned error: %v", err)
		}
		return ca
	}

	first, err := open().CACertificate()
	if err != nil {
		t.Fatalf("CACertificate() returned error: %v", err)
	}
	second, err := open().CACertificate()
	if err != nil {
		t.Fatalf("CACertificate() after reopen returned error: %v", err)
	}
	if first.SerialNumber.Cmp(second.SerialNumber) != 0 {
		t.Fatalf("reopen created a new root: serial %s, want %s", second.SerialNumber, first.SerialNumber)
	}
	if first.Subject.CommonName != "Local Test CA" {
		t.Fatalf("root CN = %q, want %q", first.Subject.CommonName, "Local Test CA")
	}
}

type trustedCAOnly struct {
	TrustedCA
}

func TestSetServiceCA_RejectsANonProviderCA(t *testing.T) {
	if err := SetServiceCA(nil, trustedCAOnly{}); !errors.Is(err, ErrEmbeddedCAUnsupported) {
		t.Fatalf("SetServiceCA() error = %v, want ErrEmbeddedCAUnsupported", err)
	}
}

func TestNewEmbeddedService_AttachesCA(t *testing.T) {
	ctx := context.Background()
	store, err := NewFileStorageBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStorageBackend() returned error: %v", err)
	}
	ca, err := NewLocalTrustedCA(ctx, store, "Embedded Test CA")
	if err != nil {
		t.Fatalf("NewLocalTrustedCA() returned error: %v", err)
	}

	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: filepath.Join(t.TempDir(), "svc"), CA: ca})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	t.Cleanup(Reset)
	client, err := NewEmbedded(svc)
	if err != nil {
		t.Fatalf("NewEmbedded() returned error: %v", err)
	}
	resp, err := client.GetCACertificate(ctx, &GetCACertificateRequest{})
	if err != nil {
		t.Fatalf("GetCACertificate() returned error: %v", err)
	}
	if !resp.IsCA {
		t.Fatal("the embedded service's CA certificate is not a CA")
	}
}
