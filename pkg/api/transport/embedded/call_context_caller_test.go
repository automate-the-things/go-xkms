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

package embedded

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// callerService records the identity and the audit actor a call reaches the
// service with.
type callerService struct {
	mockService
	reached  bool
	identity *auth.Identity
	actor    string
}

func (c *callerService) Rewrap(ctx context.Context, req *transport.RewrapRequest) (*transport.RewrapResponse, error) {
	c.reached, c.identity, c.actor = true, auth.GetIdentity(ctx), auth.AuditActor(ctx)
	return c.mockService.Rewrap(ctx, req)
}

// TestCallContext_MarksEveryCallLocalAndKeepsItsCaller proves the two things
// the transport adds to a call: every call is marked in-process, and the
// transport's caller is bound only when the call carries none. The mark alone
// gives a call no identity, so the service still refuses it. An identity with
// no subject shows the mark: its key uses are audited as the local service.
func TestCallContext_MarksEveryCallLocalAndKeepsItsCaller(t *testing.T) {
	bound := &auth.Identity{TenantID: "tenant-a"}
	host := &auth.Identity{Subject: "embedded-host"}
	unnamedHost := &auth.Identity{TenantID: "tenant-h"}

	tests := []struct {
		name      string
		transport *auth.Identity
		ctx       context.Context
		identity  *auth.Identity
		actor     string
	}{
		{"bound caller, no transport caller", nil, auth.WithIdentity(context.Background(), bound), bound, auth.LocalServiceSubject},
		{"bound caller wins over the transport's", host, auth.WithIdentity(context.Background(), bound), bound, auth.LocalServiceSubject},
		{"no caller, transport caller bound", host, context.Background(), host, "embedded-host"},
		{"no caller, transport caller without a subject", unnamedHost, context.Background(), unnamedHost, auth.LocalServiceSubject},
		{"no caller at all", nil, context.Background(), nil, auth.LocalServiceSubject},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &callerService{}
			tr, err := New(svc)
			if tt.transport != nil {
				tr, err = NewAs(svc, tt.transport)
			}
			require.NoError(t, err)

			_, _ = tr.Rewrap(tt.ctx, &transport.RewrapRequest{})
			require.True(t, svc.reached)
			assert.Equal(t, tt.identity, svc.identity)
			assert.Equal(t, tt.actor, svc.actor)
		})
	}
}
