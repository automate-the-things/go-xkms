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

package server

import (
	"context"
	"errors"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// initializeTokenIssuer provisions the session-token signing key and builds
// the token issuer behind every login flow (WebAuthn passkey login, PIV/mTLS
// cert login) and the /api/v1/auth session endpoints. Runs after the
// keystore is initialized; a missing xkms service (no backends) leaves the
// issuer nil and the login surfaces unmounted.
//
// Provisioning and issuer construction are delegated to rest.BuildTokenIssuer
// — the construction path shared with a host's self-built REST surface
// (pkg/api/rest NewHostServer / pkg/apimodule), so xkmsd and a host mint and
// verify session tokens identically.
func (s *Server) initializeTokenIssuer() error {
	// Use the server's own freshly initialized backends, not the xkms
	// singleton: a stale singleton from a previous composition (tests,
	// reload) would hand back closed backends.
	backend, ok := s.backends[s.defaultBackendName]
	if !ok || backend == nil {
		s.logger.Info("Token issuer skipped: no default backend")
		return nil
	}

	cn := ""
	issuerName := ""
	var audience []string
	if s.config.WebAuthn != nil {
		cn = s.config.WebAuthn.JWTKeyID
		issuerName = s.config.WebAuthn.JWTIssuer
		audience = s.config.WebAuthn.JWTAudience
	}

	accessTTL, refreshTTL := s.sessionTTLs()

	issuer, err := rest.BuildTokenIssuer(s.ctx, rest.TokenIssuerParams{
		Backend:          backend,
		BackendName:      s.defaultBackendName,
		SigningKeyCN:     cn,
		IssuerName:       issuerName,
		Audience:         audience,
		AccessTTL:        accessTTL,
		RefreshTTL:       refreshTTL,
		QRDBClient:       s.identityClient(),
		StoreCallContext: s.refreshStoreCallContext(),
		UserCallContext:  s.refreshUserCallContext(),
		Logger:           s.logger,
		Retry:            retryNotLeader,
		SystemTenant:     webAuthnSystemTenant,
		TenantUsers:      s.ceremonyUsers(),
		// Refresh re-checks tenant admission (active record) as login does.
		TenantExists: s.refreshTenantExists(),
	})
	if err != nil {
		// A signing-key backend failure (provisioning or signer
		// construction) is soft: the login surfaces stay unmounted and the
		// daemon still serves — loudly, so the operator knows browser and
		// desktop logins cannot work on this deployment. On a cluster this
		// runs while the initial leader election may still be settling;
		// retryNotLeader absorbs the transient not-leader condition.
		// Anything else (a refresh-store or issuer config error) is a
		// programming/configuration error worth aborting startup over.
		var backendErr *rest.TokenIssuerBackendError
		if errors.As(err, &backendErr) {
			s.logger.Error("Token issuer disabled: JWT signing key provisioning failed; "+
				"WebAuthn and PIV/mTLS logins will not work",
				"backend", s.defaultBackendName, "error", err)
			return nil
		}
		return &ErrServiceInit{Service: "token issuer", Err: err}
	}

	if cn == "" {
		cn = rest.DefaultJWTSigningKeyCN
	}
	s.tokenIssuer = issuer
	s.logger.Info("Token issuer initialized",
		"key", cn,
		"backend", s.defaultBackendName,
		"access_ttl", accessTTL.String(),
		"refresh_ttl", refreshTTL.String())
	return nil
}

// sessionTTLs resolves the configured token lifetimes. Config validation
// already proved the strings parse, so parse failures fall back to defaults.
func (s *Server) sessionTTLs() (access, refresh time.Duration) {
	access = token.DefaultAccessTTL
	refresh = token.DefaultRefreshTTL
	if s.config.Auth.Session == nil {
		return access, refresh
	}
	if v := s.config.Auth.Session.AccessTokenTTL; v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			access = d
		}
	}
	if v := s.config.Auth.Session.RefreshTokenTTL; v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			refresh = d
		}
	}
	return access, refresh
}

// refreshTenantExists returns refresh's tenant admission. With an embedded
// node it asks the composed XKMSService (go-qrdb's tenant service and the
// local tenant record). Against a remote go-qrdb, which has no tenant
// service in process, it reads the remote tenant directory as the dialed
// client's credential: only a matching, active tenant is admitted.
func (s *Server) refreshTenantExists() func(context.Context, string) (bool, error) {
	if s.qrdbNode == nil {
		if client := s.identityClient(); client != nil {
			return remoteTenantExists(client.Tenants())
		}
	}
	return func(ctx context.Context, tenantID string) (bool, error) {
		x := s.XKMSService()
		if x == nil {
			return false, xkms.ErrTenantServiceNotConfigured
		}
		return x.WebAuthnTenantExists(ctx, tenantID)
	}
}

// remoteTenantExists admits a tenant from a remote go-qrdb tenant
// directory: a missing tenant (the remote answers not found) is not
// admitted, any other read failure fails closed.
func remoteTenantExists(tenants qrdbtransport.TenantClient) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, tenantID string) (bool, error) {
		if tenantID == "" {
			return false, nil
		}
		resp, err := tenants.GetTenant(ctx, tenantID)
		if err != nil {
			var missing *qrdbtransport.KeyNotFoundError
			if errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err) || errors.As(err, &missing) {
				return false, nil
			}
			return false, err
		}
		if resp == nil || resp.Tenant.ID != tenantID {
			return false, nil
		}
		return resp.Tenant.Status == qrdbtransport.TenantStatusActive, nil
	}
}
