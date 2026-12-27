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
	"fmt"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
)

// oidcTestService returns the service with an OIDC credential service over
// real barriers of tenant acme, and a context carrying user alice of acme.
func oidcTestService(t *testing.T) (*XKMSService, context.Context) {
	t.Helper()
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	registry := barriertest.NewRegistry(t)
	barriertest.RegisterTenant(t, registry, "acme")
	creds, err := credential.New(credential.RegistryBarriers(registry))
	require.NoError(t, err)
	svc.SetOIDCCredentialService(creds)
	t.Cleanup(func() { svc.SetOIDCCredentialService(nil) })
	ctx := auth.WithIdentity(systemCtx(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	return svc, ctx
}

func TestOIDCCredential_NotConfigured(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	svc.SetOIDCCredentialService(nil)
	ctx := systemCtx()
	ref := &transport.OIDCCredentialRef{Scope: "user", Name: "x"}

	_, err = svc.OIDCCredentialGet(ctx, ref)
	assert.ErrorIs(t, err, ErrNotConfigured)
	_, err = svc.OIDCCredentialList(ctx, &transport.OIDCCredentialListRequest{})
	assert.ErrorIs(t, err, ErrNotConfigured)
	assert.ErrorIs(t, svc.OIDCCredentialDelete(ctx, ref), ErrNotConfigured)
	_, err = svc.OIDCCredentialGetAccessToken(ctx, ref)
	assert.ErrorIs(t, err, ErrNotConfigured)
	assert.Nil(t, svc.OIDCCredentialService())
}

func TestOIDCCredential_NilRequests(t *testing.T) {
	svc, ctx := oidcTestService(t)
	_, err := svc.OIDCCredentialCreate(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.OIDCCredentialImport(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.OIDCCredentialGet(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.OIDCCredentialList(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	assert.ErrorIs(t, svc.OIDCCredentialDelete(ctx, nil), ErrNilRequest)
	_, err = svc.OIDCCredentialGetAccessToken(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.OIDCCredentialRefresh(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.OIDCCredentialDeviceStart(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.OIDCCredentialDevicePoll(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
}

func TestOIDCCredential_RoundTrip(t *testing.T) {
	svc, ctx := oidcTestService(t)
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	ref := transport.OIDCCredentialRef{Scope: "user", Name: "claude"}

	created, err := svc.OIDCCredentialCreate(ctx, &transport.OIDCCredentialCreateRequest{
		OIDCCredentialRef: ref,
		Config:            transport.OIDCCredentialConfig{Template: "anthropic", RefreshMarginSeconds: 60},
		Tokens:            &transport.OIDCCredentialTokens{AccessToken: "sk-ant-oat01-x", ExpiresAt: &expires},
	})
	require.NoError(t, err)
	assert.Equal(t, "acme", created.TenantID)
	assert.Equal(t, "alice", created.Owner, "a personal credential belongs to the caller")
	assert.Equal(t, transport.OIDCCredentialStatusActive, created.Status)
	assert.Equal(t, int64(60), created.Config.RefreshMarginSeconds)
	assert.Equal(t, int64(365*24*3600), created.Config.TokenLifetimeSeconds)
	require.NotNil(t, created.ExpiresAt)
	assert.True(t, created.ExpiresAt.Equal(expires))

	got, err := svc.OIDCCredentialGet(ctx, &ref)
	require.NoError(t, err)
	assert.Equal(t, created.Name, got.Name)

	list, err := svc.OIDCCredentialList(ctx, &transport.OIDCCredentialListRequest{})
	require.NoError(t, err)
	require.Len(t, list.Credentials, 1)

	tok, err := svc.OIDCCredentialGetAccessToken(ctx, &ref)
	require.NoError(t, err)
	assert.Equal(t, "sk-ant-oat01-x", tok.AccessToken)
	assert.Equal(t, "Bearer", tok.TokenType)

	imported, err := svc.OIDCCredentialImport(ctx, &transport.OIDCCredentialImportRequest{
		OIDCCredentialRef: ref,
		Tokens:            transport.OIDCCredentialTokens{AccessToken: "sk-ant-oat01-y"},
	})
	require.NoError(t, err)
	assert.Equal(t, transport.OIDCCredentialStatusActive, imported.Status)

	_, err = svc.OIDCCredentialRefresh(ctx, &ref)
	assert.ErrorIs(t, err, credential.ErrNotRefreshable)
	_, err = svc.OIDCCredentialDeviceStart(ctx, &ref)
	assert.ErrorIs(t, err, credential.ErrFlowUnsupported)
	_, err = svc.OIDCCredentialDevicePoll(ctx, &ref)
	assert.ErrorIs(t, err, credential.ErrNoDeviceLogin)

	require.NoError(t, svc.OIDCCredentialDelete(ctx, &ref))
	_, err = svc.OIDCCredentialGet(ctx, &ref)
	assert.ErrorIs(t, err, credential.ErrNotFound)
}

func TestOIDCCredential_RefusesOtherUsersAndBadScopes(t *testing.T) {
	svc, ctx := oidcTestService(t)
	_, err := svc.OIDCCredentialCreate(ctx, &transport.OIDCCredentialCreateRequest{
		OIDCCredentialRef: transport.OIDCCredentialRef{Scope: "user", Name: "mine"},
		Config:            transport.OIDCCredentialConfig{Template: "anthropic"},
		Tokens:            &transport.OIDCCredentialTokens{AccessToken: "x"},
	})
	require.NoError(t, err)

	bob := auth.WithIdentity(systemCtx(), &auth.Identity{Subject: "bob", TenantID: "acme"})
	_, err = svc.OIDCCredentialGetAccessToken(bob, &transport.OIDCCredentialRef{Scope: "user", Owner: "alice", Name: "mine"})
	assert.ErrorIs(t, err, scope.ErrRefused)

	_, err = svc.OIDCCredentialGet(ctx, &transport.OIDCCredentialRef{Scope: "bogus", Name: "mine"})
	var invalid *scope.InvalidScopeError
	assert.ErrorAs(t, err, &invalid)
}

// oidcCredentialCalls calls each OIDCCredential method that reaches the
// credential service with a valid request in tenantID ("" is the caller's).
func oidcCredentialCalls(svc *XKMSService, tenantID string) map[string]func(context.Context) error {
	ref := transport.OIDCCredentialRef{TenantID: tenantID, Scope: transport.OIDCCredentialScopeTenant, Name: "ci"}
	return map[string]func(context.Context) error{
		"Create": func(ctx context.Context) error {
			_, err := svc.OIDCCredentialCreate(ctx, &transport.OIDCCredentialCreateRequest{
				OIDCCredentialRef: ref, Config: transport.OIDCCredentialConfig{Template: "anthropic"},
			})
			return err
		},
		"Import": func(ctx context.Context) error {
			_, err := svc.OIDCCredentialImport(ctx, &transport.OIDCCredentialImportRequest{
				OIDCCredentialRef: ref, Tokens: transport.OIDCCredentialTokens{AccessToken: "at"},
			})
			return err
		},
		"Get": func(ctx context.Context) error { _, err := svc.OIDCCredentialGet(ctx, &ref); return err },
		"List": func(ctx context.Context) error {
			_, err := svc.OIDCCredentialList(ctx, &transport.OIDCCredentialListRequest{TenantID: tenantID})
			return err
		},
		"Delete":  func(ctx context.Context) error { return svc.OIDCCredentialDelete(ctx, &ref) },
		"Refresh": func(ctx context.Context) error { _, err := svc.OIDCCredentialRefresh(ctx, &ref); return err },
		"GetAccessToken": func(ctx context.Context) error {
			_, err := svc.OIDCCredentialGetAccessToken(ctx, &ref)
			return err
		},
		"DeviceStart": func(ctx context.Context) error { _, err := svc.OIDCCredentialDeviceStart(ctx, &ref); return err },
		"DevicePoll":  func(ctx context.Context) error { _, err := svc.OIDCCredentialDevicePoll(ctx, &ref); return err },
	}
}

// oidcDirectory is a tenant directory with a fixed answer that records the
// tenants it is asked for.
type oidcDirectory struct {
	qrdbsdk.ServiceTenantServicer
	info  *qrdbsdk.ServiceTenantInfo
	err   error
	asked []string
}

func (d *oidcDirectory) GetTenant(_ context.Context, tenantID string) (*qrdbsdk.ServiceTenantInfo, error) {
	d.asked = append(d.asked, tenantID)
	return d.info, d.err
}

// oidcNoBarrierService returns a service whose barrier registry holds no
// barrier for any tenant, and a context carrying user alice of tenant
// shared.
func oidcNoBarrierService(t *testing.T) (*XKMSService, context.Context) {
	t.Helper()
	creds, err := credential.New(credential.RegistryBarriers(barriertest.NewRegistry(t)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, creds.Close()) })
	svc := &XKMSService{}
	svc.SetOIDCCredentialService(creds)
	return svc, auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "shared"})
}

// The barrier registry reports a tenant without a barrier of its own as it
// reports an unknown one. Every method tells them apart by the tenant
// directory, and keeps the registry's error when the directory cannot say
// the tenant exists.
func TestOIDCCredential_TenantWithoutABarrier(t *testing.T) {
	tenant := func(id string, status qrdbsdk.TenantStatus) *qrdbsdk.ServiceTenantInfo {
		return &qrdbsdk.ServiceTenantInfo{ID: id, IsolationType: qrdbsdk.TenantIsolationPrefix, Status: status}
	}
	active := tenant("shared", qrdbsdk.TenantStatusActive)
	unavailable := errors.New("directory unavailable")
	tests := []struct {
		name      string
		directory *oidcDirectory
		records   TenantRecords
		typed     bool
	}{
		{name: "exists", directory: &oidcDirectory{info: active}, typed: true},
		{name: "exists with an active record", directory: &oidcDirectory{info: active},
			records: &recordsFake{record: &transport.TenantRecord{Status: transport.TenantStatusActive}}, typed: true},
		{name: "suspended", directory: &oidcDirectory{info: tenant("shared", qrdbsdk.TenantStatusSuspended)}, typed: true},
		{name: "unknown", directory: &oidcDirectory{err: fmt.Errorf("lookup: %w", qrdbsdk.ErrTenantMissing)}},
		{name: "recorded as deleted", directory: &oidcDirectory{info: active},
			records: &recordsFake{record: &transport.TenantRecord{Status: transport.TenantStatusDeleted}}},
		{name: "no directory"},
		{name: "failing directory", directory: &oidcDirectory{err: unavailable}},
		{name: "failing records", directory: &oidcDirectory{info: active}, records: &recordsFake{err: unavailable}},
		{name: "empty answer", directory: &oidcDirectory{}},
		{name: "answer for another tenant", directory: &oidcDirectory{info: tenant("other", qrdbsdk.TenantStatusActive)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, ctx := oidcNoBarrierService(t)
			if tt.directory != nil {
				svc.SetTenantService(tt.directory)
			}
			if tt.records != nil {
				svc.SetTenantRecords(tt.records)
			}
			// An empty tenant is the caller's own: the error names it.
			for _, tenantID := range []string{"", "shared"} {
				for method, call := range oidcCredentialCalls(svc, tenantID) {
					err := call(ctx)
					if !tt.typed {
						assert.Equal(t, seal.ErrTenantNotFound, err, "%s in %q", method, tenantID)
						continue
					}
					var noBarrier *credential.TenantBarrierError
					if assert.ErrorAs(t, err, &noBarrier, "%s in %q", method, tenantID) {
						assert.Equal(t, "shared", noBarrier.TenantID, method)
						assert.Contains(t, err.Error(), "tenant shared has no barrier of its own", method)
					}
				}
			}
			if tt.directory != nil {
				assert.Len(t, tt.directory.asked, 18, "one lookup for each call")
				assert.NotContains(t, tt.directory.asked, "", "the resolved tenant is looked up")
			}
		})
	}
}

// A caller of another tenant is refused before the directory is asked, so
// the answer is the same whether or not the tenant exists. A context with no
// identity is refused before the credential service is reached.
func TestOIDCCredential_ForeignTenantIsRefusedBeforeTheDirectory(t *testing.T) {
	svc, _ := oidcNoBarrierService(t)
	directory := &oidcDirectory{info: &qrdbsdk.ServiceTenantInfo{ID: "shared", Status: qrdbsdk.TenantStatusActive}}
	svc.SetTenantService(directory)
	for name, tc := range map[string]struct {
		ctx  context.Context
		want error
	}{
		"another tenant":  {auth.WithIdentity(context.Background(), &auth.Identity{Subject: "mallory", TenantID: "globex"}), scope.ErrRefused},
		"system tenant":   {auth.WithIdentity(context.Background(), &auth.Identity{Subject: "root", TenantID: scope.SystemTenant}), scope.ErrRefused},
		"unauthenticated": {context.Background(), auth.ErrUnauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			for method, call := range oidcCredentialCalls(svc, "shared") {
				err := call(tc.ctx)
				assert.ErrorIs(t, err, tc.want, method)
				var noBarrier *credential.TenantBarrierError
				assert.False(t, errors.As(err, &noBarrier), method)
			}
		})
	}
	assert.Empty(t, directory.asked)
}

func TestOIDCCredentialToTransport_DeviceLogin(t *testing.T) {
	expires := time.Now().Add(time.Minute)
	out := OIDCCredentialToTransport(&credential.Credential{
		Ref:    credential.Ref{TenantID: "acme", Scope: scope.Tenant, Name: "g"},
		Status: credential.StatusPending,
		DeviceLogin: &credential.DeviceLogin{
			UserCode: "CODE", VerificationURI: "https://idp.example.com/device", Interval: 5 * time.Second, ExpiresAt: expires,
		},
	})
	require.NotNil(t, out.DeviceLogin)
	assert.Equal(t, int64(5), out.DeviceLogin.IntervalSeconds)
	assert.Equal(t, "CODE", out.DeviceLogin.UserCode)
	assert.Nil(t, out.ExpiresAt, "an unknown expiry is absent, not the zero time")
	assert.Nil(t, out.LastRefresh)
}
