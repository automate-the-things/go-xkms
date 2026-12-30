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
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/tenantgate"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	webauthnhttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
)

// responseWriter wraps http.ResponseWriter to capture status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
	written    bool
}

// newResponseWriter creates a new responseWriter.
func newResponseWriter(w http.ResponseWriter) *responseWriter {
	return &responseWriter{
		ResponseWriter: w,
		statusCode:     http.StatusOK,
	}
}

// WriteHeader captures the status code.
func (rw *responseWriter) WriteHeader(code int) {
	if !rw.written {
		rw.statusCode = code
		rw.written = true
		rw.ResponseWriter.WriteHeader(code)
	}
}

// Write ensures WriteHeader is called.
func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.written {
		rw.WriteHeader(http.StatusOK)
	}
	return rw.ResponseWriter.Write(b)
}

// Unwrap returns the underlying ResponseWriter, following the
// http.ResponseController convention.
func (rw *responseWriter) Unwrap() http.ResponseWriter { return rw.ResponseWriter }

// invitePathPrefix starts the path of every invitation route:
// /api/v1/invites/{tenant_id}/{token}, with the step after it.
const invitePathPrefix = "/api/v1/invites/"

// redactInviteToken returns path with the token of an invitation replaced: the
// token alone lets its holder enrol a credential, so no log may contain it. It
// reads the path itself, because the request is logged before it is routed.
func redactInviteToken(path string) string {
	rest, ok := strings.CutPrefix(path, invitePathPrefix)
	if !ok {
		return path
	}
	tenant, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return path
	}
	_, step, ok := strings.Cut(rest, "/")
	if ok {
		step = "/" + step
	}
	return invitePathPrefix + tenant + "/{token}" + step
}

// LoggingMiddleware logs HTTP requests using the configured logger. The path of
// an invitation is logged without its token.
func (s *Server) LoggingMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := newResponseWriter(w)
			ctx := r.Context()
			path := redactInviteToken(r.URL.Path)

			// Get identity from context if available
			identity := auth.GetIdentity(ctx)
			subject := "anonymous"
			if identity != nil {
				subject = identity.Subject
			}

			// Use context-aware logging to include correlation ID
			s.logger.DebugContext(ctx, "Request started",
				slog.String("method", r.Method),
				slog.String("path", path),
				slog.String("subject", subject))

			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)
			s.logger.InfoContext(ctx, "Request completed",
				slog.String("method", r.Method),
				slog.String("path", path),
				slog.Int("status", wrapped.statusCode),
				slog.String("duration", duration.String()),
				slog.String("subject", subject))
		})
	}
}

// corsAllowHeaders lists the request headers a cross-origin browser may send.
// The WebAuthn RP correlates its begin/finish ceremonies through the
// X-Session-Id request header, so it must be permitted or the preflight for
// /api/v1/webauthn/*/finish fails.
// The tenant-aware ceremonies also send X-Tenant-Id on finish.
const corsAllowHeaders = "Content-Type, Authorization, " + webauthnhttp.HeaderSessionID + ", " + webauthnhttp.HeaderTenantID

// corsExposeHeaders lists the response headers a cross-origin browser may read.
// The WebAuthn RP returns the session correlation identifier on its begin
// responses; without exposing it a cross-origin client cannot complete the
// ceremony.
// The tenant-aware add-passkey begin also returns X-Tenant-Id.
const corsExposeHeaders = webauthnhttp.HeaderSessionID + ", " + webauthnhttp.HeaderTenantID

// CORSOptions configures cross-origin resource sharing for the REST router.
// A nil options value — or one with an empty AllowedOrigins list — disables
// CORS entirely: no CORS headers are emitted and preflight requests fall
// through to the router. The embedded web UI is served same-origin and needs
// no CORS; only deployments that intentionally serve browser clients from
// another origin should enable it.
type CORSOptions struct {
	// AllowedOrigins lists the exact origins (scheme://host[:port]) permitted
	// to make cross-origin requests. Validate (called by NewServer and
	// apimodule.NewModule) refuses the wildcard "*" and every malformed entry.
	AllowedOrigins []string

	// AllowCredentials sets Access-Control-Allow-Credentials on allowed
	// responses. It is ignored for the wildcard origin: the Fetch standard
	// forbids credentials with "Access-Control-Allow-Origin: *".
	AllowCredentials bool

	// MaxAgeSeconds caps how long browsers may cache a preflight response.
	// Values <= 0 default to 3600.
	MaxAgeSeconds int
}

// allowsOrigin reports whether origin is in the allowlist, and whether the
// match was the wildcard entry.
func (o *CORSOptions) allowsOrigin(origin string) (allowed, wildcard bool) {
	for _, a := range o.AllowedOrigins {
		if a == "*" {
			return true, true
		}
		if strings.EqualFold(strings.TrimRight(a, "/"), origin) {
			return true, false
		}
	}
	return false, false
}

// NewCORSMiddleware returns middleware emitting CORS headers per opts. With
// nil opts (or no allowed origins) it is a pass-through: same-origin browsers
// need no CORS headers, and omitting them fails closed for everyone else.
func NewCORSMiddleware(opts *CORSOptions) func(http.Handler) http.Handler {
	if opts == nil || len(opts.AllowedOrigins) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}

	maxAge := opts.MaxAgeSeconds
	if maxAge <= 0 {
		maxAge = 3600
	}
	maxAgeValue := strconv.Itoa(maxAge)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin == "" {
				// Same-origin or non-browser request: no CORS headers apply.
				next.ServeHTTP(w, r)
				return
			}

			allowed, wildcard := opts.allowsOrigin(origin)
			if !allowed {
				// Not allow-listed: emit nothing and let the browser's
				// same-origin policy block the response. Preflights still
				// fall through so the 404/405 semantics stay unchanged.
				next.ServeHTTP(w, r)
				return
			}

			h := w.Header()
			if wildcard {
				// The Fetch standard forbids credentials with the wildcard
				// origin, so wildcard responses never carry the credentials
				// header — credentialed cross-origin access requires listing
				// the origin explicitly.
				h.Set("Access-Control-Allow-Origin", "*")
			} else {
				h.Set("Access-Control-Allow-Origin", origin)
				h.Add("Vary", "Origin")
				if opts.AllowCredentials {
					h.Set("Access-Control-Allow-Credentials", "true")
				}
			}
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", corsAllowHeaders)
			h.Set("Access-Control-Expose-Headers", corsExposeHeaders)
			h.Set("Access-Control-Max-Age", maxAgeValue)

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RecoveryMiddleware recovers from panics and returns a 500 error.
func (s *Server) RecoveryMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if err := recover(); err != nil {
					s.logger.Error("Panic recovered",
						slog.String("method", r.Method),
						slog.String("path", r.URL.Path),
						slog.Any("error", err))
					writeErrorWithMessage(w, ErrInternalError, "An unexpected error occurred", http.StatusInternalServerError)
				}
			}()

			next.ServeHTTP(w, r)
		})
	}
}

// ContentTypeMiddleware ensures Content-Type is set for JSON responses.
func ContentTypeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		next.ServeHTTP(w, r)
	})
}

// AuthenticationMiddleware authenticates HTTP requests.
func (s *Server) AuthenticationMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Authenticate the request
			identity, err := s.authenticator.AuthenticateHTTP(r)
			if err != nil {
				s.logger.Warn("Authentication failed",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.String("remote_addr", r.RemoteAddr),
					slog.String("error", err.Error()))
				writeErrorWithMessage(w, ErrUnauthorized, "Authentication failed", http.StatusUnauthorized)
				return
			}

			// Store identity in context
			ctx := auth.WithIdentity(r.Context(), identity)
			r = r.WithContext(ctx)

			s.logger.Debug("Request authenticated",
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("subject", identity.Subject))

			next.ServeHTTP(w, r)
		})
	}
}

// optionalIdentity serves a public route with the caller's identity when
// the request authenticates, and without one when it does not: the route
// answers both, an authenticated caller with more (the algorithm discovery
// route's allowed set). A failed authentication is not refused, since the
// route needs none.
//
// The identity passes the same checks as on the authenticated /api/v1
// group: the authenticator itself refuses a disabled user or a revoked
// session (auth.ErrUserDisabled, the token store), and the tenant gate
// (TenantMiddleware's tenantgate.Access) refuses an identity whose tenant
// is unknown or sealed. An identity refused by either is served as an
// anonymous caller, never with its tenant's allowed set. A credential the
// request presents and that fails is logged as AuthenticationMiddleware
// logs it, so a credential tried on this route is in the same audit trail
// as one tried on any authenticated route (which answers it 401).
func (s *Server) optionalIdentity(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authenticator == nil {
			next(w, r)
			return
		}
		identity, err := s.authenticator.AuthenticateHTTP(r)
		if err != nil || identity == nil {
			if err != nil && presentsCredentials(r) && s.logger != nil {
				s.logger.Warn("Authentication failed",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.String("remote_addr", r.RemoteAddr),
					slog.String("error", err.Error()))
			}
			next(w, r)
			return
		}
		tb, err := tenantgate.Access(identity, s.barrierRegistry)
		if err != nil {
			if s.logger != nil {
				s.logger.Warn("tenant access check failed; serving the public answer",
					slog.String("path", r.URL.Path),
					slog.String("error", err.Error()))
			}
			next(w, r)
			return
		}
		ctx := auth.WithIdentity(r.Context(), identity)
		if tb != nil {
			ctx = auth.WithTenantBarrier(ctx, tb)
		}
		next(w, r.WithContext(ctx))
	}
}

// presentsCredentials reports whether the request carries a credential an
// authenticator reads: an Authorization header or a TLS client certificate.
func presentsCredentials(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return true
	}
	return r.TLS != nil && len(r.TLS.PeerCertificates) > 0
}

// SecurityHeadersMiddleware sets the browser security headers for the
// embedded web UI: a same-origin Content Security Policy that also refuses
// framing, MIME-type sniffing protection, and a no-referrer policy. It is
// applied to the UI mount only; API responses are not browser documents.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
