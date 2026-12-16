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
	"testing"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// embeddedDEKReader is the accessor the embedded servicer exposes for the
// DEK status source SafetyReport counts through.
type embeddedDEKReader interface {
	DEKStatusSource() pkgxkms.DEKStatusSource
}

// fakeEmbeddedDEKs is a DEKClient that answers only TenantDEKStatus; the
// embedded interface is nil, so any other call panics.
type fakeEmbeddedDEKs struct {
	DEKClient
	status *DEKStatusResponse
}

func (f *fakeEmbeddedDEKs) TenantDEKStatus(context.Context, *DEKRequest) (*DEKStatusResponse, error) {
	return f.status, nil
}

func TestNewEmbeddedService_WiresTheDEKClientSafetyReportCounts(t *testing.T) {
	defer Reset()

	deks := &fakeEmbeddedDEKs{status: &DEKStatusResponse{CurrentVersion: 1}}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir(), DEKs: deks})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedDEKReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its DEK status source", svc)
	}
	src := r.DEKStatusSource()
	if src == nil {
		t.Fatal("DEKStatusSource() = nil, want the configured DEK client")
	}
	got, err := src.TenantDEKStatus(context.Background(), &DEKRequest{})
	if err != nil {
		t.Fatalf("TenantDEKStatus() returned error: %v", err)
	}
	if got != deks.status {
		t.Errorf("TenantDEKStatus() = %v, want the configured client's answer", got)
	}
}

func TestNewEmbeddedService_NoDEKClientLeavesItUnset(t *testing.T) {
	defer Reset()

	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedDEKReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its DEK status source", svc)
	}
	if got := r.DEKStatusSource(); got != nil {
		t.Errorf("DEKStatusSource() = %v, want nil", got)
	}
}
