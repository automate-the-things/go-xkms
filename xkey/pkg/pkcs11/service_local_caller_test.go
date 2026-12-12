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

package pkcs11

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// TestEmbeddedTransport_KeyUseNamesTheLocalCaller pins that a key use the
// PKCS#11 module makes through the in-process service is audited under the
// local service principal, never an empty one.
func TestEmbeddedTransport_KeyUseNamesTheLocalCaller(t *testing.T) {
	sink := &audittest.Recorder{}
	xkms.Reset()
	if err := xkms.AutoInitialize(&xkms.AutoConfig{KeyUseAudit: sink}); err != nil {
		t.Fatalf("AutoInitialize() error = %v", err)
	}
	t.Cleanup(xkms.Reset)
	tr, err := NewEmbeddedTransport()
	if err != nil {
		t.Fatalf("NewEmbeddedTransport() error = %v", err)
	}
	newSymmetricKey(t, "local-caller-key", true)

	if _, err := tr.Encrypt(context.Background(), &transport.EncryptRequest{
		Backend: deriveBackend, KeyID: "local-caller-key", Plaintext: []byte("data"),
	}); err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	events := sink.Events()
	if len(events) == 0 {
		t.Fatal("the key use emitted no audit event")
	}
	for _, ev := range events {
		if ev.Subject != auth.LocalServiceSubject {
			t.Errorf("event %s subject = %q, want %q", ev.Action, ev.Subject, auth.LocalServiceSubject)
		}
	}
}
