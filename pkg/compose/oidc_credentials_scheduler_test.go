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

package compose

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

// heldLeases is a lease table whose every key another node holds. It reports
// each key it is asked for.
type heldLeases struct{ asked chan string }

func (l *heldLeases) AcquireLease(_ context.Context, key string, _ time.Duration) (qrdbsdk.Lease, error) {
	select {
	case l.asked <- key:
	default:
	}
	return nil, &qrdbsdk.LeaseHeldError{Key: key}
}

// grantedLeases grants every lease it is asked for.
type grantedLeases struct{}

func (grantedLeases) AcquireLease(_ context.Context, key string, _ time.Duration) (qrdbsdk.Lease, error) {
	return grantedLease(key), nil
}

type grantedLease string

func (l grantedLease) Key() string                 { return string(l) }
func (grantedLease) Renew(context.Context) error   { return nil }
func (grantedLease) Release(context.Context) error { return nil }
func (grantedLease) Done() <-chan struct{}         { return nil }

// TestBuildOIDCCredentialService_StartsTheRefreshScheduler proves the builder
// starts the scheduler: with no consumer calling the service, it campaigns
// for the scheduler's lease.
func TestBuildOIDCCredentialService_StartsTheRefreshScheduler(t *testing.T) {
	leases := &heldLeases{asked: make(chan string, 1)}
	svc, err := BuildOIDCCredentialService(OIDCCredentialParams{
		Registry:          hostdeps.NewBarrierRegistry(t),
		Leases:            leases,
		SchedulerInterval: 10 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })

	select {
	case key := <-leases.asked:
		assert.Equal(t, "xkms/oidc/scheduler", key)
	case <-time.After(10 * time.Second):
		t.Fatal("the refresh scheduler never asked for its lease")
	}
}

// TestBuildOIDCCredentialService_RefreshesACredentialNearExpiry stores a
// login close to its expiry on a tenant barrier and proves the built service
// refreshes it with no consumer asking for its token.
func TestBuildOIDCCredentialService_RefreshesACredentialNearExpiry(t *testing.T) {
	var refreshes atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshes.Add(1)
		assert.Equal(t, "refresh_token", r.FormValue("grant_type"))
		assert.Equal(t, "rt-0", r.FormValue("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-1", "refresh_token": "rt-1", "token_type": "Bearer", "expires_in": 3600,
		}))
	}))
	t.Cleanup(idp.Close)

	const tenant = "acme"
	registry := hostdeps.NewBarrierRegistry(t)
	hostdeps.RegisterTenant(t, registry, tenant)
	svc, err := BuildOIDCCredentialService(OIDCCredentialParams{
		Registry:          registry,
		Leases:            grantedLeases{},
		SchedulerInterval: 10 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })

	ctx := context.Background()
	alice := scope.Principal{TenantID: tenant, Subject: "alice", Authenticated: true}
	ref := credential.Ref{Scope: scope.Tenant, Name: "codex"}
	_, err = svc.Create(ctx, alice, ref,
		credential.Config{Issuer: idp.URL, ClientID: "client-1", TokenEndpoint: idp.URL + "/token"},
		&credential.Tokens{AccessToken: "at-0", RefreshToken: "rt-0", ExpiresAt: time.Now().Add(time.Minute)})
	require.NoError(t, err)

	// Get reads the record and never refreshes it, so only the scheduler can
	// move the expiry.
	require.Eventually(t, func() bool {
		c, err := svc.Get(ctx, alice, ref)
		return err == nil && c.ExpiresAt.After(time.Now().Add(30*time.Minute))
	}, 10*time.Second, 10*time.Millisecond, "the scheduler refreshes the credential")
	token, err := svc.GetAccessToken(ctx, alice, ref)
	require.NoError(t, err)
	assert.Equal(t, "at-1", token.AccessToken)
	assert.Equal(t, int32(1), refreshes.Load(), "a fresh token is not refreshed again")
}
