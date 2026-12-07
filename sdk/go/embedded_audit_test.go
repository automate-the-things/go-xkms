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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

type embeddedAuditReader interface {
	AuditLogger() QRDBNodeAuditLogger
}

func TestNewEmbeddedService_WiresAuditLogger(t *testing.T) {
	defer Reset()

	rec := &audittest.Recorder{}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{
		KeyDir:      t.TempDir(),
		AuditLogger: rec,
	})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedAuditReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its audit logger", svc)
	}
	if got := r.AuditLogger(); got != rec {
		t.Errorf("AuditLogger() = %v, want the configured recorder %p", got, rec)
	}
}

func TestNewEmbeddedService_NoAuditLoggerLeavesItUnset(t *testing.T) {
	defer Reset()

	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedAuditReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its audit logger", svc)
	}
	if got := r.AuditLogger(); got != nil {
		t.Errorf("AuditLogger() = %v, want nil", got)
	}
}
