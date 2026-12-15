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

package ssh

import (
	"context"
	"errors"
	"io"
	"testing"
)

// TestResolveHostKeyOwner_Exported covers the exported pin-owner rule that
// the tenancy client and xkey call directly.
func TestResolveHostKeyOwner_Exported(t *testing.T) {
	scope, owner, err := ResolveHostKeyOwner("user", "alice", "", "")
	if err != nil || scope != "user" || owner != "alice" {
		t.Fatalf("ResolveHostKeyOwner(user, alice) = %q, %q, %v; want user, alice, nil", scope, owner, err)
	}
	scope, owner, err = ResolveHostKeyOwner("user", "alice", "tenant", "acme")
	if err != nil || scope != "tenant" || owner != "acme" {
		t.Fatalf("ResolveHostKeyOwner(explicit host pin) = %q, %q, %v; want tenant, acme, nil", scope, owner, err)
	}
	_, _, err = ResolveHostKeyOwner("tenant", "", "", "")
	var invalid *InvalidRequestError
	if !errors.As(err, &invalid) {
		t.Fatalf("ResolveHostKeyOwner(tenant, no owner) = %v, want InvalidRequestError", err)
	}
}

// TestNewClientForServerContext_Exported covers the exported context-bound
// server dial that xkey calls directly.
func TestNewClientForServerContext_Exported(t *testing.T) {
	ctx := context.Background()
	c, err := NewClientForServerContext(ctx, "http://127.0.0.1:1", ServerOptions{Token: "t"})
	if err != nil || c == nil {
		t.Fatalf("NewClientForServerContext(http) = %v, %v; want a client", c, err)
	}
	if closer, ok := c.(io.Closer); ok {
		_ = closer.Close()
	}

	_, err = NewClientForServerContext(ctx, "", ServerOptions{})
	var nilInput *NilInputError
	if !errors.As(err, &nilInput) {
		t.Fatalf("NewClientForServerContext(empty) = %v, want NilInputError", err)
	}

	_, err = NewClientForServerContext(ctx, "ftp://127.0.0.1:1", ServerOptions{})
	var proto *ProtocolError
	if !errors.As(err, &proto) {
		t.Fatalf("NewClientForServerContext(ftp) = %v, want ProtocolError", err)
	}
}
