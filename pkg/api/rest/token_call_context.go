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

package rest

import (
	"context"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
)

// CallContextFunc derives the context a go-qrdb call runs on from the caller's.
type CallContextFunc func(context.Context) (context.Context, error)

// boundRefreshStore runs every call of the wrapped store on the bound context.
type boundRefreshStore struct {
	inner token.RefreshStore
	bind  CallContextFunc
}

// bindRefreshStore wraps store so its calls run on bind's context; nil bind returns store.
func bindRefreshStore(store token.RefreshStore, bind CallContextFunc) token.RefreshStore {
	if bind == nil {
		return store
	}
	return &boundRefreshStore{inner: store, bind: bind}
}

func (b *boundRefreshStore) Save(ctx context.Context, rec *token.Record) error {
	c, err := b.bind(ctx)
	if err != nil {
		return err
	}
	return b.inner.Save(c, rec)
}

func (b *boundRefreshStore) Get(ctx context.Context, family, jti string) (*token.Record, error) {
	c, err := b.bind(ctx)
	if err != nil {
		return nil, err
	}
	return b.inner.Get(c, family, jti)
}

func (b *boundRefreshStore) MarkRotated(ctx context.Context, family, jti string) error {
	c, err := b.bind(ctx)
	if err != nil {
		return err
	}
	return b.inner.MarkRotated(c, family, jti)
}

func (b *boundRefreshStore) RevokeFamily(ctx context.Context, family string) error {
	c, err := b.bind(ctx)
	if err != nil {
		return err
	}
	return b.inner.RevokeFamily(c, family)
}

func (b *boundRefreshStore) RevokeBySubject(ctx context.Context, tenant, subject string) error {
	c, err := b.bind(ctx)
	if err != nil {
		return err
	}
	return b.inner.RevokeBySubject(c, tenant, subject)
}

// ErrRefreshUserBinderRequired refuses a refresh of an issuer that has a qrdb
// client but no user re-check binder: the re-check never falls back to the
// request's context. Set TokenIssuerParams.UserCallContext (on a REST host,
// HostConfig.UserCallContext or HostConfig.ServiceCallContext).
var ErrRefreshUserBinderRequired = errors.New("rest: refresh refused: no user re-check binder; set HostConfig.UserCallContext (TokenIssuerParams.UserCallContext for BuildTokenIssuer)")

// callerContextKey carries a refresh caller's context on the context the user
// binder derived from it, so tenant admission still runs on the caller's.
type callerContextKey struct{}

// admitOnCallerContext runs admit on the refresh caller's context when the
// context it is given was derived by a user binder; nil admit returns nil.
func admitOnCallerContext(admit func(context.Context, string) (bool, error)) func(context.Context, string) (bool, error) {
	if admit == nil {
		return nil
	}
	return func(ctx context.Context, tenantID string) (bool, error) {
		if caller, ok := ctx.Value(callerContextKey{}).(context.Context); ok {
			ctx = caller
		}
		return admit(ctx, tenantID)
	}
}

// boundUserResolver runs every lookup of the wrapped resolver on the context
// bind derives for the refresh token's own tenant.
type boundUserResolver struct {
	inner        token.UserResolver
	bind         func(ctx context.Context, tenantID string) (context.Context, error)
	systemTenant string
}

// bindUserResolver wraps resolver so its lookups run on bind's context for the
// token's tenant (an empty one is systemTenant); nil bind refuses every lookup.
func bindUserResolver(resolver token.UserResolver, bind func(context.Context, string) (context.Context, error), systemTenant string) token.UserResolver {
	return &boundUserResolver{inner: resolver, bind: bind, systemTenant: systemTenant}
}

func (b *boundUserResolver) ResolveUser(ctx context.Context, id *auth.Identity) (*auth.Identity, error) {
	if b.bind == nil {
		return nil, ErrRefreshUserBinderRequired
	}
	tenant := b.systemTenant
	if id != nil && id.TenantID != "" {
		tenant = id.TenantID
	}
	c, err := b.bind(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return b.inner.ResolveUser(context.WithValue(c, callerContextKey{}, ctx), id)
}
