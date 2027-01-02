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

package rest

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ratelimit"
	"github.com/jeremyhahn/go-xkms/pkg/webui"
)

// BindRoute binds a RouteSpec's handler on s with the middleware profile its
// RouteGroup carries on the legacy router — authentication, tenant
// enforcement, and the login rate limiter — but WITHOUT the per-route RBAC
// decorator: on the unified API server the per-route permission is enforced
// by go-qrdb's authorization layer at the registration site
// (pkg/apimodule), and a second in-handler RBAC pass would double-authorize
// every call against a different decision point.
//
// Authentication is qrdb's: its middleware authenticates every non-public
// route (mTLS chain first, then the module's AuthenticateHTTP fallback for
// xkms session tokens) and binds the identity into the request context
// before the handler chain runs — the identity plane is shared by
// construction (xkms auth.Identity IS qrdb's Identity).
func (s *Server) BindRoute(spec RouteSpec) http.Handler {
	// The request body bound is xkms's own per-route concern, identical to
	// the legacy router's (registerRoutes).
	h := BodyLimitMiddleware(spec.bodyLimit())(spec.Handler(s))

	// A tenant lifecycle route's decision depends on the tenant it targets
	// (own tenant, or another one under a cross permission), which the
	// router's flat resource:action check cannot express; the module mounts
	// it identity-gated and TenantGate renders it here (go-xkms#794).
	if spec.Auth == RouteAuthTenant {
		h = s.tenantGate.Require(spec)(h)
	}

	// Authentication is NOT applied here: on the unified server go-qrdb's
	// middleware authenticates every non-public route — its own mTLS chain
	// first, then the module's fallback (Server.AuthenticateHTTP, the
	// composite jwt+mtls session vehicles) — and the ONE qrdb authorizer
	// renders the decision before the handler runs. Only xkms-specific
	// per-group concerns remain on the route chain.
	switch spec.Group {
	case GroupAPIv1, GroupSSH:
		h = s.TenantMiddleware()(h)
	case GroupAuthSession, GroupWebAuthn, GroupInvite:
		if s.authRateLimiter != nil && s.authRateLimiter.IsEnabled() {
			h = ratelimit.Middleware(s.authRateLimiter, s.trustedProxies)(h)
		}
	}

	h = answerInTime(h)

	// Outermost on the route chain: binds the request to the ResponseWriter
	// so writeError can log an internal error it withholds from the client
	// (go-xkms#1118), matching setupRouter on the legacy router.
	return s.errorLogMiddleware()(h)
}

// answerInTime ends the request context while the serving http.Server can
// still send a response: after five sixths of its WriteTimeout (25 s of
// go-qrdb's 30 s). A handler that runs on past the WriteTimeout has its work
// done and its answer lost, and over TLS the client is not even told so: the
// server numbers and encrypts the response record, cannot write it, and then
// sends its close_notify alert under the next sequence number (RFC 9846,
// section 5.3), which the client reports as "bad record MAC" (#4159). A
// server without a WriteTimeout, or one that is not net/http's, sets no bound.
func answerInTime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv, ok := r.Context().Value(http.ServerContextKey).(*http.Server)
		if !ok || srv.WriteTimeout <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), srv.WriteTimeout*5/6)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// AuthenticateHTTP authenticates a request with xkms's configured
// authenticator chain (the composite jwt+mtls session vehicles). It backs
// the module's qrdb ModuleAuthFallback: on the unified server, go-qrdb's
// middleware runs its own authenticators first and consults this method
// only when they produce no identity — the returned identity then flows
// through qrdb's store-resolved role enrichment and the ONE authorizer,
// exactly like an mTLS identity. Fails closed on any authentication error.
func (s *Server) AuthenticateHTTP(r *http.Request) (*auth.Identity, error) {
	if s.authenticator == nil {
		return nil, ErrAuthenticatorRequired
	}
	return s.authenticator.AuthenticateHTTP(r)
}

// RouteEnabled reports whether the route's backing subsystem is configured
// on s.
func (s *Server) RouteEnabled(spec RouteSpec) bool {
	return spec.Enabled == nil || spec.Enabled(s)
}

// UIHandler returns the embedded web UI as a standalone handler (SPA mount
// plus the browser security headers), together with its normalized mount
// prefix and whether GET / should redirect to it. ok is false when no UI is
// configured on this server. On the unified API server the module registers
// this under the prefix (pkg/apimodule); on the legacy loopback engine
// setupRouter mounts it directly.
func (s *Server) UIHandler() (h http.Handler, prefix string, redirectRoot bool, ok bool) {
	if s.ui == nil || !s.ui.Enabled || s.ui.Assets == nil {
		return nil, "", false, false
	}
	prefix, err := webui.NormalizePrefix(s.ui.PathPrefix)
	if err != nil {
		s.logger.Error("web UI handler: invalid path prefix",
			slog.String("prefix", s.ui.PathPrefix), slog.Any("error", err))
		return nil, "", false, false
	}
	r := chi.NewRouter()
	r.Use(SecurityHeadersMiddleware)
	if err := webui.MountChi(r, s.ui.Assets, prefix, s.logger); err != nil {
		s.logger.Error("web UI handler: mount failed", slog.Any("error", err))
		return nil, "", false, false
	}
	return r, prefix, s.ui.RedirectRoot, true
}
