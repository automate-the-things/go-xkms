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

package auth

import (
	"context"
	"net/http/httptest"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc/metadata"
)

// staticTokenAdminRoleID is the role ID the test's bound go-qrdb user holds.
const staticTokenAdminRoleID = "role-system-admin"

// newStaticAuth binds the loopback token to the go-qrdb user desktop-owner
// in tenant system, which holds staticTokenAdminRoleID. The binding itself
// carries a role the user does not hold: the authenticator must never read it.
func newStaticAuth(t *testing.T) *StaticTokenAuthenticator {
	t.Helper()
	fake := testutil.NewQRDBFakeTransport()
	_, err := fake.CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username:             "desktop-owner",
		WithoutEmailLoginKey: true,
		TenantID:             "system",
		RoleIDs:              []string{staticTokenAdminRoleID},
	})
	require.NoError(t, err)
	return NewStaticTokenAuthenticator("secret-token", Identity{
		Subject:  "desktop-owner",
		TenantID: "system",
		Roles:    []string{"claimed-role"},
	}, NewQRDBUserResolver(fake))
}

func TestStaticToken_AcceptsLoopbackWithToken(t *testing.T) {
	a := newStaticAuth(t)
	req := httptest.NewRequest("GET", "/api/v1/keys", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Authorization", "Bearer secret-token")

	id, err := a.AuthenticateHTTP(req)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if id.Subject != "desktop-owner" || id.TenantID != "system" {
		t.Errorf("unexpected identity: %+v", id)
	}
	if id.Metadata["auth_method"] != "loopback-token" {
		t.Errorf("expected loopback-token auth_method, got %q", id.Metadata["auth_method"])
	}
	if len(id.Roles) != 1 || id.Roles[0] != staticTokenAdminRoleID {
		t.Errorf("expected the bound user's role ID, got %v", id.Roles)
	}
}

func TestStaticToken_RejectsWrongToken(t *testing.T) {
	a := newStaticAuth(t)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Authorization", "Bearer wrong")

	if _, err := a.AuthenticateHTTP(req); err == nil {
		t.Fatal("expected failure for wrong token")
	}
}

func TestStaticToken_RejectsMissingToken(t *testing.T) {
	a := newStaticAuth(t)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"

	if _, err := a.AuthenticateHTTP(req); err == nil {
		t.Fatal("expected failure with no Authorization header")
	}
}

func TestStaticToken_RejectsNonLoopback(t *testing.T) {
	a := newStaticAuth(t)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.5:443"
	req.Header.Set("Authorization", "Bearer secret-token")

	// Even the correct token must be refused off the loopback interface.
	if _, err := a.AuthenticateHTTP(req); err == nil {
		t.Fatal("expected failure for non-loopback remote with valid token")
	}
}

func TestStaticToken_RejectsGRPC(t *testing.T) {
	a := newStaticAuth(t)
	if _, err := a.AuthenticateGRPC(context.Background(), metadata.New(nil)); err == nil {
		t.Fatal("expected gRPC authentication to be refused")
	}
}

func TestStaticToken_IdentityIsCopied(t *testing.T) {
	a := newStaticAuth(t)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Authorization", "Bearer secret-token")

	first, err := a.AuthenticateHTTP(req)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the returned identity must not affect the next result.
	first.Metadata["tampered"] = "yes"
	first.Roles[0] = "attacker"

	second, err := a.AuthenticateHTTP(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := second.Metadata["tampered"]; ok {
		t.Error("identity metadata leaked between requests")
	}
	if second.Roles[0] != staticTokenAdminRoleID {
		t.Errorf("identity roles leaked between requests: %v", second.Roles)
	}
}

// TestStaticToken_RolesComeFromBoundQRDBUser proves the loopback token's
// identity carries the role IDs of the go-qrdb user it binds to, never the
// roles the binding names (row authz-claim-roles, #2605).
func TestStaticToken_RolesComeFromBoundQRDBUser(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Authorization", "Bearer secret-token")

	id, err := newStaticAuth(t).AuthenticateHTTP(req)
	require.NoError(t, err)
	assert.Equal(t, []string{staticTokenAdminRoleID}, id.Roles)
	assert.Equal(t, "desktop-owner", id.Subject)
	assert.Equal(t, "system", id.TenantID)
	assert.Equal(t, "loopback-token", id.Metadata["auth_method"])
}

// TestStaticToken_RefusesUnboundSubject proves a token whose subject no
// go-qrdb user backs, or an authenticator with no resolver, is refused.
func TestStaticToken_RefusesUnboundSubject(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Authorization", "Bearer secret-token")
	binding := Identity{Subject: "desktop-owner", TenantID: "system", Roles: []string{"claimed-role"}}

	unbound := NewStaticTokenAuthenticator("secret-token", binding, NewQRDBUserResolver(testutil.NewQRDBFakeTransport()))
	id, err := unbound.AuthenticateHTTP(req)
	assert.Nil(t, id)
	assert.ErrorIs(t, err, ErrAuthenticationFailed)

	noResolver := NewStaticTokenAuthenticator("secret-token", binding, nil)
	id, err = noResolver.AuthenticateHTTP(req)
	assert.Nil(t, id)
	assert.ErrorIs(t, err, ErrAuthenticationFailed)
}

func TestStaticToken_Name(t *testing.T) {
	if newStaticAuth(t).Name() != "statictoken" {
		t.Errorf("unexpected name %q", newStaticAuth(t).Name())
	}
}

func TestIsLoopbackRemote(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8443", true},
		{"[::1]:8443", true},
		{"127.0.0.1", true},
		{"10.0.0.1:443", false},
		{"192.168.1.5:80", false},
		{"garbage", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isLoopbackRemote(c.addr); got != c.want {
			t.Errorf("isLoopbackRemote(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
}
