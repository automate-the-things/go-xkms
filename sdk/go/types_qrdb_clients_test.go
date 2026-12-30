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
	"reflect"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// TestQRDBClients_AreAliases checks that each service client is go-qrdb's own
// type. A redeclared interface with the same methods has another identity and
// fails.
func TestQRDBClients_AreAliases(t *testing.T) {
	tests := []struct {
		name      string
		got, want reflect.Type
	}{
		{"BarrierClient", reflect.TypeFor[BarrierClient](), reflect.TypeFor[qrdbtransport.BarrierClient]()},
		{"CeremonyClient", reflect.TypeFor[CeremonyClient](), reflect.TypeFor[qrdbtransport.CeremonyClient]()},
		{"BackupClient", reflect.TypeFor[BackupClient](), reflect.TypeFor[qrdbtransport.BackupClient]()},
		{"AuditClient", reflect.TypeFor[AuditClient](), reflect.TypeFor[qrdbtransport.AuditClient]()},
		{"InvitationClient", reflect.TypeFor[InvitationClient](), reflect.TypeFor[qrdbtransport.InvitationClient]()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s is %v, want go-qrdb's %v", tt.name, tt.got, tt.want)
			}
			if tt.got.Name() != tt.name {
				t.Errorf("type name = %q, want go-qrdb's own name %q", tt.got.Name(), tt.name)
			}
		})
	}
}
