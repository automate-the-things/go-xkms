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
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/platformcaller/defaultcaller"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// newWithCaller opens a transport whose default caller is caller, through the
// hook internal/platformcaller uses.
func newWithCaller(service XKMSServicer, caller *auth.Identity) (*Transport, error) {
	tr, err := New(service)
	if err != nil {
		return nil, err
	}
	if err := defaultcaller.Bind(tr, caller); err != nil {
		return nil, err
	}
	return tr, nil
}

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
				tr, err = newWithCaller(svc, tt.transport)
			}
			require.NoError(t, err)

			_, _ = tr.Rewrap(tt.ctx, &transport.RewrapRequest{})
			require.True(t, svc.reached)
			assert.Equal(t, tt.identity, svc.identity)
			assert.Equal(t, tt.actor, svc.actor)
		})
	}
}

// TestBindCaller_RefusesNoCallerAndOtherClients proves the hook binds an
// identity, and only to an embedded transport.
func TestBindCaller_RefusesNoCallerAndOtherClients(t *testing.T) {
	_, err := newWithCaller(&mockService{}, nil)
	require.ErrorIs(t, err, errNilCaller)
	require.ErrorIs(t, defaultcaller.Bind(nil, &auth.Identity{Subject: "embedded-host"}), errNotEmbedded)
}

// TestBindCaller_KeepsItsOwnCopyOfTheCaller proves a change the host makes to
// its identity after it is bound, to a field or inside a slice or map, does not reach
// the transport's calls.
func TestBindCaller_KeepsItsOwnCopyOfTheCaller(t *testing.T) {
	newCaller := func() *auth.Identity {
		id := &auth.Identity{
			Subject:          "embedded-host",
			TenantID:         "tenant-h",
			Roles:            []string{"reader"},
			Groups:           []string{"hosts"},
			ScopePermissions: []string{"keys:read"},
			Metadata:         map[string]string{"source": "cli"},
			Attributes:       map[string]string{"site": "a"},
		}
		id.RoleBindings = append(id.RoleBindings, struct{ RoleID, TenantID string }{"reader", "tenant-h"})
		return id
	}
	caller := newCaller()
	svc := &callerService{}
	tr, err := newWithCaller(svc, caller)
	require.NoError(t, err)

	caller.TenantID = "tenant-x"
	caller.Roles[0] = "admin"
	caller.Groups[0] = "admins"
	caller.RoleBindings[0].RoleID = "admin"
	caller.ScopePermissions[0] = "*:*"
	caller.Metadata["source"] = "changed"
	caller.Attributes["site"] = "changed"

	_, _ = tr.Rewrap(context.Background(), &transport.RewrapRequest{})
	require.True(t, svc.reached)
	assert.Equal(t, newCaller(), svc.identity)
}

// TestCopyIdentity_CoversEveryReferenceField fills every slice and map of an
// identity and proves the copy shares none, so a field go-qrdb adds to
// Identity is copied too.
func TestCopyIdentity_CoversEveryReferenceField(t *testing.T) {
	id := &auth.Identity{}
	src := reflect.ValueOf(id).Elem()
	for i := range src.NumField() {
		if f := src.Field(i); f.CanSet() {
			switch f.Kind() {
			case reflect.Slice:
				f.Set(reflect.MakeSlice(f.Type(), 1, 1))
			case reflect.Map:
				f.Set(reflect.MakeMap(f.Type()))
			}
		}
	}

	dst := reflect.ValueOf(copyIdentity(id)).Elem()
	for i := range src.NumField() {
		name := src.Type().Field(i).Name
		switch f := src.Field(i); f.Kind() {
		case reflect.Slice, reflect.Map:
			require.True(t, f.CanSet(), "%s is an unexported reference field", name)
			assert.NotEqual(t, f.Pointer(), dst.Field(i).Pointer(), "%s is shared", name)
		case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Chan:
			// A host cannot change what an unexported field refers to.
			assert.False(t, f.CanSet(), "%s is shared", name)
		}
	}
}
