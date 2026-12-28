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

// This file is the construction path a HOST that merely embeds go-xkms's
// qrdb ServiceModule (pkg/apimodule) uses to get a working REST surface
// without reimplementing xkmsd's own wiring. xkmsd (pkg/server) composes
// the identical login plane -- token issuer, WebAuthn service, session
// authenticator -- from richer, config-file-driven inputs; the functions
// here are the shared primitives both xkmsd and NewHostServer build on, so
// a host's self-built surface mints and verifies session tokens exactly the
// way xkmsd does.
package rest

import (
	"context"
	stdcrypto "crypto"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log/slog"
	"reflect"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwk"
	"github.com/jeremyhahn/go-xkms/pkg/ratelimit"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// DefaultJWTSigningKeyCN is the reserved backend key CN that signs session
// tokens when no operator override is configured. It matches xkmsd's own
// default (pkg/server jwt_signing.go) so a host and xkmsd provision the
// identical key when both point at the same backend.
const DefaultJWTSigningKeyCN = "xkms-jwt-signing"

// DefaultWebAuthnTenant is the qrdb tenant scope WebAuthn users and
// credentials persist under when a caller does not specify one.
const DefaultWebAuthnTenant = "system"

// ---------------------------------------------------------------------------
// Token issuer construction
// ---------------------------------------------------------------------------

// RetryFunc customizes how BuildTokenIssuer retries a transient signing-key
// provisioning failure (e.g. a raft-clustered backend still settling its
// leader election). Nil means "try once and return the error." xkmsd passes
// its own cluster-aware retry (pkg/server retryNotLeader); a host with a
// non-clustered backend has no need for one.
type RetryFunc func(ctx context.Context, logger *slog.Logger, what string, op func() error) error

// TokenIssuerParams configures BuildTokenIssuer.
type TokenIssuerParams struct {
	// Backend provisions and signs with the JWT signing key. Required.
	Backend xkms.Backend

	// BackendName identifies Backend for logging and key-attribute scoping.
	BackendName string

	// SigningKeyCN is the reserved key CN. Empty selects
	// DefaultJWTSigningKeyCN.
	SigningKeyCN string

	// IssuerName is the iss claim. Empty selects the token package default.
	IssuerName string

	// Audience is the aud claim. Empty selects the token package default.
	Audience []string

	// AccessTTL is the access token lifetime. Zero selects
	// token.DefaultAccessTTL.
	AccessTTL time.Duration

	// RefreshTTL is the refresh token lifetime. Zero selects
	// token.DefaultRefreshTTL.
	RefreshTTL time.Duration

	// QRDBClient persists refresh-token records on the qrdb identity plane
	// when set; nil falls back to an in-memory store (sessions then end on
	// restart).
	QRDBClient *qrdbsdk.Client

	// StoreCallContext binds the refresh store's calls; nil uses the caller's
	// context. The records are system-owned storage, so a revocation run from
	// a tenant administrator's request must still reach them. It never binds
	// a user read.
	StoreCallContext CallContextFunc

	// UserCallContext binds the refresh re-check of the token's user to
	// tenantID, the tenant on the refresh token (empty selects SystemTenant),
	// never the request's. Required for refresh, with or without QRDBClient:
	// without it every refresh is refused with ErrRefreshUserBinderRequired,
	// and login still mints. It is never built from the caller's context.
	UserCallContext func(ctx context.Context, tenantID string) (context.Context, error)

	// Logger receives provisioning diagnostics. Nil selects slog.Default().
	Logger *slog.Logger

	// Retry customizes transient-failure retry. Nil tries once.
	Retry RetryFunc

	// SystemTenant is the tenant whose refresh subjects resolve through
	// QRDBClient.Users() under CallContext. Empty selects
	// DefaultWebAuthnTenant.
	SystemTenant string

	// TenantUsers returns the tenant-confined user client (auth.CeremonyUsers)
	// a refresh of another tenant's token re-resolves its subject through
	// (go-xkms#2319); nil, or a nil result, keeps the system resolver.
	TenantUsers func(tenantID string) qrdbtransport.UserClient
	// TenantExists admits a refresh of another tenant's token: a tenant
	// it reports absent (deleted) ends that tenant's sessions.
	TenantExists func(ctx context.Context, tenantID string) (bool, error)
}

// TokenIssuerBackendError reports a signing-key backend failure (key
// provisioning or signer construction) from BuildTokenIssuer. Callers treat
// it as soft: the session/login surfaces stay unmounted rather than
// aborting startup, mirroring xkmsd's own lenient behavior when a backend
// cannot persist the signing key.
type TokenIssuerBackendError struct {
	Backend string
	Err     error
}

// Error implements the error interface.
func (e *TokenIssuerBackendError) Error() string {
	return "rest: token issuer signing-key backend \"" + e.Backend + "\" failed: " + e.Err.Error()
}

// Unwrap exposes the underlying backend error for errors.As/errors.Is.
func (e *TokenIssuerBackendError) Unwrap() error { return e.Err }

// TokenIssuerConfigError reports a refresh-store or issuer construction
// failure from BuildTokenIssuer -- a configuration or programming error
// distinct from a transient backend problem. Callers typically treat it as
// fatal.
type TokenIssuerConfigError struct {
	Err error
}

// Error implements the error interface.
func (e *TokenIssuerConfigError) Error() string {
	return "rest: token issuer construction failed: " + e.Err.Error()
}

// Unwrap exposes the underlying error for errors.As/errors.Is.
func (e *TokenIssuerConfigError) Unwrap() error { return e.Err }

// BuildTokenIssuer provisions the JWT signing key on p.Backend (generating
// it on first use, reusing it across restarts) and constructs the
// token.Issuer behind every login flow (WebAuthn passkey login, PIV/mTLS
// cert login, and the /api/v1/auth session endpoints). It is the
// construction path shared by xkmsd's own composition (pkg/server
// initializeTokenIssuer) and a host's self-built REST surface
// (NewHostServer), so a host mints and verifies session tokens exactly like
// xkmsd does.
func BuildTokenIssuer(ctx context.Context, p TokenIssuerParams) (*token.Issuer, error) {
	logger := p.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if p.Backend == nil {
		return nil, &TokenIssuerBackendError{Backend: p.BackendName, Err: ErrTokenIssuerBackendRequired}
	}

	cn := sessionSigningKeyCN(p.SigningKeyCN)
	attrs := sessionSigningKeyAttributes(cn, p.BackendName, p.Backend.Type())

	// Reuse the key across restarts; generate it on first boot.
	provision := func() error {
		if _, err := p.Backend.GetKey(ctx, attrs); err != nil {
			if _, genErr := p.Backend.GenerateECDSA(ctx, attrs); genErr != nil {
				return genErr
			}
			logger.Info("JWT signing key provisioned", "cn", cn, "backend", p.BackendName)
		}
		return nil
	}
	var err error
	if p.Retry != nil {
		err = p.Retry(ctx, logger, "jwt signing key", provision)
	} else {
		err = provision()
	}
	if err != nil {
		return nil, &TokenIssuerBackendError{Backend: p.BackendName, Err: err}
	}

	signer, err := p.Backend.Signer(ctx, attrs)
	if err != nil {
		return nil, &TokenIssuerBackendError{Backend: p.BackendName, Err: err}
	}

	// Refresh-token records live on the qrdb identity plane when available,
	// falling back to process memory (sessions then end on restart, which
	// is the correct fail-closed behavior without a durable identity plane).
	//
	// With a qrdb client the refresh token's subject is re-checked against
	// the CURRENT user record on every refresh (go-xkms#1297), on the
	// UserCallContext binder. Without a binder every refresh is refused,
	// with or without a qrdb client; a binder without a qrdb client has no
	// identity plane to check against, so the resolver stays nil.
	var (
		refreshStore token.RefreshStore
		userResolver token.UserResolver
	)
	if p.QRDBClient != nil {
		qs, storeErr := token.NewQRDBRefreshStore(p.QRDBClient.KV())
		if storeErr != nil {
			return nil, &TokenIssuerConfigError{Err: storeErr}
		}
		refreshStore = bindRefreshStore(qs, p.StoreCallContext)
		systemTenant := p.SystemTenant
		if systemTenant == "" {
			systemTenant = DefaultWebAuthnTenant
		}
		// The binder wraps the complete resolver, so a tenant's own user
		// client (TenantUsers) runs on the bound context too; tenant
		// admission keeps the caller's context. With no binder every
		// refresh is refused, the tenant path included.
		var inner token.UserResolver = auth.NewQRDBUserResolver(p.QRDBClient.Users())
		if p.TenantUsers != nil || p.TenantExists != nil {
			inner = auth.NewTenantUserResolver(systemTenant, inner, p.TenantUsers).
				WithTenantAdmission(admitOnCallerContext(p.TenantExists)).
				WithSystemAdmission(p.TenantExists != nil && systemTenant != DefaultWebAuthnTenant)
		}
		userResolver = bindUserResolver(inner, p.UserCallContext, systemTenant)
	} else {
		refreshStore = token.NewMemoryRefreshStore()
	}
	if p.UserCallContext == nil && userResolver == nil {
		// No binder and no qrdb client: refresh is refused, never minted
		// on the token's own claims. With a qrdb client the bound resolver
		// above refuses the same way.
		userResolver = bindUserResolver(nil, nil, "")
	}

	accessTTL := p.AccessTTL
	if accessTTL <= 0 {
		accessTTL = token.DefaultAccessTTL
	}
	refreshTTL := p.RefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = token.DefaultRefreshTTL
	}

	// The kid is derived from the Signer's public key exactly as
	// SessionSigningJWK derives the published JWK's kid, so a verifier
	// selects the published key by the token's kid header (RFC 7515
	// §4.1.4, RFC 7517 §4.5; go-xkms#1724 c181516).
	kid, err := jwk.SPKIKeyID(signer.Public())
	if err != nil {
		return nil, &TokenIssuerBackendError{Backend: p.BackendName, Err: err}
	}

	issuer, err := token.NewIssuer(&token.Config{
		Signer:        signer,
		KeyAttributes: attrs,
		KeyID:         kid,
		Issuer:        p.IssuerName,
		Audience:      p.Audience,
		AccessTTL:     accessTTL,
		RefreshTTL:    refreshTTL,
		RefreshStore:  refreshStore,
		UserResolver:  userResolver,
	})
	if err != nil {
		return nil, &TokenIssuerConfigError{Err: err}
	}
	return issuer, nil
}

// sessionSigningKeyCN resolves the session signing key's CN, which is also
// the kid the issuer stamps on every token: empty selects
// DefaultJWTSigningKeyCN.
func sessionSigningKeyCN(cn string) string {
	if cn == "" {
		return DefaultJWTSigningKeyCN
	}
	return cn
}

// sessionSigningKeyAttributes describes the ES256 (ECDSA P-256, SHA-256)
// session signing key under cn on the named backend. BuildTokenIssuer signs
// with the key these attributes select and SessionSigningJWK publishes its
// public half, so both always address the same key.
func sessionSigningKeyAttributes(cn, backendName string, storeType types.StoreType) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 cn,
		Backend:            backendName,
		StoreType:          storeType,
		KeyType:            types.KeyTypeSigning,
		KeyAlgorithm:       x509.ECDSA,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		Hash:               stdcrypto.SHA256,
		ECCAttributes:      &types.ECCAttributes{Curve: elliptic.P256()},
	}
}

// Compile-time check: pkg/auth's QRDBUserResolver cannot declare this
// interface itself (pkg/auth/token already imports pkg/auth, so the reverse
// import would cycle), so the structural match is asserted where both
// packages are already imported together.
var _ token.UserResolver = (*auth.QRDBUserResolver)(nil)

// ---------------------------------------------------------------------------
// WebAuthn service construction
// ---------------------------------------------------------------------------

// WebAuthnTokenAdapter bridges a token.Issuer into the WebAuthn service: it
// implements webauthn.JWTGenerator and webauthn.TokenPairGenerator, so
// ceremony completion mints real, verifiable access/refresh pairs instead of
// the library's base64 user-ID fallback. Shared by xkmsd's own composition
// (pkg/server) and a host's self-built WebAuthn service
// (BuildWebAuthnService).
type WebAuthnTokenAdapter struct {
	issuer   *token.Issuer
	tenantID string
}

// NewWebAuthnTokenAdapter builds the adapter around issuer, scoping minted
// identities to tenantID (DefaultWebAuthnTenant when empty).
func NewWebAuthnTokenAdapter(issuer *token.Issuer, tenantID string) *WebAuthnTokenAdapter {
	if tenantID == "" {
		tenantID = DefaultWebAuthnTenant
	}
	return &WebAuthnTokenAdapter{issuer: issuer, tenantID: tenantID}
}

// identityFor maps a WebAuthn user onto the auth identity carried in tokens.
// The subject is the base64url user ID -- the same binding the qrdb-backed
// WebAuthn store keys users by. The roles are the bound go-qrdb user's role
// IDs (webauthn.RoleIDHolder), the same set a refresh of the pair re-reads
// (auth.QRDBUserResolver); a user that carries none mints no roles.
func (a *WebAuthnTokenAdapter) identityFor(user webauthn.User) *auth.Identity {
	id := &auth.Identity{
		Subject:  base64.RawURLEncoding.EncodeToString(user.WebAuthnID()),
		TenantID: a.tenantID,
		Metadata: map[string]string{
			"username":     user.WebAuthnName(),
			"display_name": user.WebAuthnDisplayName(),
			// Declares Subject's encoding explicitly for the refresh-time
			// re-check (go-xkms#1297 review): QRDBUserResolver must never
			// guess it from the subject's shape.
			auth.SubjectKindMetadataKey: auth.SubjectKindUserHandle,
		},
	}
	if email := user.Email(); email != "" {
		id.Metadata["email"] = email
	}
	if holder, ok := user.(webauthn.RoleIDHolder); ok {
		if roleIDs := holder.RoleIDs(); len(roleIDs) > 0 {
			id.Roles = roleIDs
		}
	}
	return id
}

// GenerateToken implements webauthn.JWTGenerator.
func (a *WebAuthnTokenAdapter) GenerateToken(ctx context.Context, user webauthn.User) (string, error) {
	pair, err := a.issuer.Mint(ctx, a.identityFor(user))
	if err != nil {
		return "", err
	}
	return pair.AccessToken, nil
}

// GenerateTokenPair implements webauthn.TokenPairGenerator.
func (a *WebAuthnTokenAdapter) GenerateTokenPair(ctx context.Context, user webauthn.User) (string, string, error) {
	pair, err := a.issuer.Mint(ctx, a.identityFor(user))
	if err != nil {
		return "", "", err
	}
	return pair.AccessToken, pair.RefreshToken, nil
}

// WebAuthnCredentialStoreDecorator wraps the qrdb-backed WebAuthn
// credential store BuildWebAuthnService constructs, so a composer can attach
// its own persistence side effects to the relying party xkms builds instead
// of standing up a second one over the same store.
//
// The motivating case is a composed node (go-quicbaas) whose unified login
// ceremony resolves a qrdb auth factor rather than the credential record:
// a credential enrolled through the xkms module's own registration routes
// has to create that factor too, or the two registration surfaces disagree
// about what a registered passkey is.
//
// Contract: the returned store MUST persist and read back credentials with
// the same semantics as the store it wraps, and MUST NOT be nil (a nil
// return fails construction with ErrWebAuthnCredentialStoreDecoratorNil).
// It is a persistence seam, not an authorization one: the relying party has
// already verified attestation, origin, RP ID, challenge, and user handle
// before it calls Save, and a decorator cannot reach or relax any of those
// checks.
type WebAuthnCredentialStoreDecorator func(webauthn.CredentialStore) webauthn.CredentialStore

// WebAuthnServiceParams configures BuildWebAuthnService.
type WebAuthnServiceParams struct {
	// Config is the relying-party configuration. Required.
	Config *webauthn.Config

	// QRDBClient owns WebAuthn users on the qrdb identity plane -- the
	// single source of identity for the stack. Required.
	QRDBClient *qrdbsdk.Client

	// DAOFactory builds the DAO the relying party persists credentials
	// through. Required.
	DAOFactory *qrdbsdk.DAOFactory

	// LegacyDAOFactory, when set, is the deployment-wide credential table
	// a tenant relying party keeps reading credentials stored there before
	// its tenant had its own store. Nil reads DAOFactory only.
	LegacyDAOFactory *qrdbsdk.DAOFactory

	// TenantID scopes qrdb-backed WebAuthn user creation and lookup.
	// Defaults to DefaultWebAuthnTenant.
	TenantID string

	// Users is the user client the relying party reads and updates its
	// accounts through. Nil selects QRDBClient.Users().
	Users qrdbtransport.UserClient

	// CallContext binds the relying party's qrdb user calls; nil uses the request context.
	CallContext webauthn.CallContext

	// TokenIssuer mints verifiable session tokens on ceremony completion.
	// Nil leaves ceremony completion unable to authenticate future requests
	// (logged, not fatal).
	TokenIssuer *token.Issuer

	// CredentialStoreDecorator optionally wraps the qrdb-backed credential
	// store this builder constructs. Nil leaves the qrdb store in place
	// unchanged -- the default composition is unaffected.
	CredentialStoreDecorator WebAuthnCredentialStoreDecorator

	// Logger receives construction diagnostics. Nil selects slog.Default().
	Logger *slog.Logger

	// AuditLogger receives the relying party's security audit events
	// (webauthn.CloneWarningAuditAction). Nil records none.
	AuditLogger qrdbsdk.NodeAuditLogger
}

// WebAuthnServiceBuildError reports a WebAuthn service construction failure
// from BuildWebAuthnService.
type WebAuthnServiceBuildError struct {
	Err error
}

// Error implements the error interface.
func (e *WebAuthnServiceBuildError) Error() string {
	return "rest: webauthn service construction failed: " + e.Err.Error()
}

// Unwrap exposes the underlying error for errors.As/errors.Is.
func (e *WebAuthnServiceBuildError) Unwrap() error { return e.Err }

// BuildWebAuthnService builds the WebAuthn relying-party service backed by
// the qrdb identity plane. It is the construction path shared by xkmsd's
// own composition (pkg/server initializeWebAuthnService's qrdb branch) and a
// host's self-built WebAuthn surface (NewHostServer): both persist WebAuthn
// users and credentials on the same qrdb node identity plane the rest of the
// stack uses, and both wire the token issuer so ceremony completion mints
// real, verifiable session tokens instead of the library's unsigned
// fallback.
func BuildWebAuthnService(p WebAuthnServiceParams) (*webauthn.Service, error) {
	if p.Config == nil {
		return nil, &WebAuthnServiceBuildError{Err: ErrWebAuthnConfigRequired}
	}
	if p.QRDBClient == nil {
		return nil, &WebAuthnServiceBuildError{Err: ErrWebAuthnQRDBClientRequired}
	}
	if p.DAOFactory == nil {
		return nil, &WebAuthnServiceBuildError{Err: ErrWebAuthnDAOFactoryRequired}
	}
	logger := p.Logger
	if logger == nil {
		logger = slog.Default()
	}
	tenantID := p.TenantID
	if tenantID == "" {
		tenantID = DefaultWebAuthnTenant
	}

	users := p.Users
	if users == nil {
		users = p.QRDBClient.Users()
	}
	userStore, credStore, err := webauthn.NewQRDBUserStoreAdapter(webauthn.QRDBUserStoreOptions{
		Users:            users,
		DAOFactory:       p.DAOFactory,
		LegacyDAOFactory: p.LegacyDAOFactory,
		TenantID:         tenantID,
		CallContext:      p.CallContext,
	})
	if err != nil {
		return nil, &WebAuthnServiceBuildError{Err: err}
	}

	credentialStore := credStore
	if p.CredentialStoreDecorator != nil {
		decorated := p.CredentialStoreDecorator(credentialStore)
		if isNilCredentialStore(decorated) {
			return nil, &WebAuthnServiceBuildError{Err: ErrWebAuthnCredentialStoreDecoratorNil}
		}
		credentialStore = decorated
		logger.Info("WebAuthn credential store decorated by the composing host")
	}

	params := webauthn.ServiceParams{
		TenantID:        tenantID,
		Config:          p.Config,
		UserStore:       userStore,
		SessionStore:    webauthn.NewMemorySessionStore(),
		CredentialStore: credentialStore,
		Logger:          logger,
		AuditLogger:     p.AuditLogger,
	}
	if p.TokenIssuer != nil {
		params.JWTGenerator = NewWebAuthnTokenAdapter(p.TokenIssuer, tenantID)
	} else {
		logger.Warn("WebAuthn service has no token issuer: ceremony tokens will not authenticate API requests")
	}

	svc, err := webauthn.NewService(params)
	if err != nil {
		return nil, &WebAuthnServiceBuildError{Err: err}
	}
	return svc, nil
}

// WebAuthnTenantRouterParams configures BuildWebAuthnTenantRouter.
type WebAuthnTenantRouterParams struct {
	// Service builds every tenant's relying party; its TenantID is the
	// system tenant (DefaultWebAuthnTenant when empty).
	Service WebAuthnServiceParams
	// System is the already-built system relying party; nil builds it.
	System *webauthn.Service
	// TenantExists reports whether a tenant exists (the qrdb tenant lookup).
	TenantExists func(ctx context.Context, tenantID string) (bool, error)
	// TenantUsers returns the user client a tenant's relying party uses; nil,
	// or a nil result, keeps Service's.
	TenantUsers func(tenantID string) qrdbtransport.UserClient
	// TenantCredentials returns the DAO factory over a tenant's own store,
	// which its relying party stores credentials in; Service's DAOFactory
	// stays readable for credentials stored there before. Nil keeps
	// Service's DAOFactory; an error refuses to build the tenant.
	TenantCredentials func(tenantID string) (*qrdbsdk.DAOFactory, error)
}

// BuildWebAuthnTenantRouter builds the tenant router of go-xkms#2319: each
// confirmed tenant gets BuildWebAuthnService with its TenantID and the same
// issuer, decorator and logger, so its tokens carry that tenant.
func BuildWebAuthnTenantRouter(p WebAuthnTenantRouterParams) (*webauthn.TenantRouter, error) {
	systemTenant := p.Service.TenantID
	if systemTenant == "" {
		systemTenant = DefaultWebAuthnTenant
	}
	system := p.System
	if system == nil {
		var err error
		if system, err = BuildWebAuthnService(p.Service); err != nil {
			return nil, err
		}
	}
	return webauthn.NewTenantRouter(webauthn.TenantRouterParams{
		SystemTenant: systemTenant,
		System:       system,
		TenantExists: p.TenantExists,
		// A default login tenant other than the deployment's system
		// tenant is an ordinary tenant: its suspension refuses login.
		AdmitSystem: systemTenant != DefaultWebAuthnTenant,
		Build: func(tenantID string) (*webauthn.Service, error) {
			params := p.Service
			params.TenantID = tenantID
			if p.TenantUsers != nil {
				if users := p.TenantUsers(tenantID); users != nil {
					params.Users = users
				}
			}
			if p.TenantCredentials != nil {
				factory, err := p.TenantCredentials(tenantID)
				if err != nil {
					return nil, &WebAuthnServiceBuildError{Err: err}
				}
				params.LegacyDAOFactory = p.Service.DAOFactory
				params.DAOFactory = factory
			}
			return BuildWebAuthnService(params)
		},
	})
}

// hostCeremonyUsers returns the tenant-confined user clients of a host's
// tenant relying parties, or nil when the host supplies no node user
// service.
// systemStoreCallContext binds bind to the system tenant: the refresh
// store is system-owned, and the node refuses the service principal a
// write targeting another tenant. Nil stays nil (the request context).
func systemStoreCallContext(bind webauthn.CallContext) CallContextFunc {
	if bind == nil {
		return nil
	}
	return func(ctx context.Context) (context.Context, error) {
		return bind(qrdbsdk.ContextWithTenant(ctx, qrdbsdk.SystemTenantID))
	}
}

// hostUserCallContext returns a host's refresh user re-check binder:
// HostConfig.UserCallContext, else ServiceCallContext with the token's
// tenant set, else nil (refresh refused; never the caller's context).
func hostUserCallContext(hc *HostConfig) func(context.Context, string) (context.Context, error) {
	if hc.UserCallContext != nil {
		return hc.UserCallContext
	}
	bind := hc.ServiceCallContext
	if bind == nil {
		return nil
	}
	return func(ctx context.Context, tenantID string) (context.Context, error) {
		return bind(qrdbsdk.ContextWithTenant(ctx, tenantID))
	}
}

func hostCeremonyUsers(hc *HostConfig) func(tenantID string) qrdbtransport.UserClient {
	if hc.CeremonyUserService == nil || hc.QRDBClient == nil {
		return nil
	}
	return func(tenantID string) qrdbtransport.UserClient {
		return auth.NewCeremonyUsers(tenantID, hc.CeremonyUserService, hc.QRDBClient.Users())
	}
}

// hostAuthUserStore returns the certificate user store of a host's PIV
// login: the node's own user service when the host supplies it
// (HostConfig.CertUserService), through the store constructor xkmsd uses,
// else the host's qrdb client.
func hostAuthUserStore(hc *HostConfig) auth.UserStore {
	if hc.CertUserService != nil {
		return auth.NewNodeServiceUserStore(hc.CertUserService)
	}
	return auth.NewQRDBUserStore(hc.QRDBClient.Users())
}

// hostTenantCallContext binds a host's tenant relying parties' user calls:
// the confined ceremony users carry their own tenant context, otherwise the
// calls run on the host's service call context, as the system one does.
func hostTenantCallContext(hc *HostConfig) webauthn.CallContext {
	if hostCeremonyUsers(hc) != nil {
		return nil
	}
	return hc.ServiceCallContext
}

// isNilCredentialStore reports whether cs carries no usable store. It
// catches both an untyped nil and a TYPED nil -- a (*T)(nil) a decorator
// returned by mistake compares != nil as an interface and would panic on the
// first Save, i.e. mid-ceremony, long after the wiring error was made.
func isNilCredentialStore(cs webauthn.CredentialStore) bool {
	if cs == nil {
		return true
	}
	v := reflect.ValueOf(cs)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice, reflect.UnsafePointer:
		return v.IsNil()
	default:
		return false
	}
}

// WebAuthnConfigFromXKMS converts the operator-facing WebAuthn configuration
// (pkg/config WebAuthnConfig, xkmsd's own config-file section) into the
// pkg/webauthn Config the relying-party service consumes, applying the same
// defaults xkmsd's own composition does (pkg/server buildAuthenticator): the
// display name defaults to the RP identifier, and a single HTTPS origin is
// derived from the RP identifier when neither is configured. Shared by
// xkmsd's own composition and a host's self-built WebAuthn surface
// (NewHostServer / pkg/apimodule WithWebAuthnConfig), so both configure
// WebAuthn identically from the same YAML-shaped input. Returns nil for a
// nil input.
func WebAuthnConfigFromXKMS(cfg *config.WebAuthnConfig) *webauthn.Config {
	if cfg == nil {
		return nil
	}
	wc := &webauthn.Config{
		RPID:                    cfg.RPID,
		RPOrigins:               cfg.RPOrigins,
		RPDisplayName:           cfg.RPDisplayName,
		AttestationPreference:   cfg.AttestationPreference,
		AuthenticatorAttachment: cfg.AuthenticatorAttachment,
		ResidentKeyRequirement:  cfg.ResidentKey,
		UserVerification:        cfg.UserVerification,
		AllowPublicRegistration: cfg.AllowPublicRegistration,
		TenantHosts:             cfg.TenantHosts,
	}
	if wc.RPDisplayName == "" {
		wc.RPDisplayName = wc.RPID
	}
	if len(wc.RPOrigins) == 0 && wc.RPID != "" {
		wc.RPOrigins = []string{"https://" + wc.RPID}
	}
	wc.SetDefaults()
	return wc
}

// ---------------------------------------------------------------------------
// Session authenticator construction
// ---------------------------------------------------------------------------

// AuthenticatorParams configures BuildAuthenticator.
type AuthenticatorParams struct {
	// TokenIssuer, when set, contributes a JWT authenticator verifying the
	// pairs it mints.
	TokenIssuer *token.Issuer

	// QRDBClient, when set, contributes an mTLS authenticator resolving
	// client certificates against the qrdb identity plane.
	QRDBClient *qrdbsdk.Client
}

// AuthenticatorBuildError reports a session authenticator construction
// failure from BuildAuthenticator.
type AuthenticatorBuildError struct {
	Err error
}

// Error implements the error interface.
func (e *AuthenticatorBuildError) Error() string {
	return "rest: session authenticator construction failed: " + e.Err.Error()
}

// Unwrap exposes the underlying error for errors.As/errors.Is.
func (e *AuthenticatorBuildError) Unwrap() error { return e.Err }

// BuildAuthenticator constructs the composite jwt+mtls session-vehicle
// authenticator a host's self-built REST surface authenticates callers
// with -- the JWT pairs BuildWebAuthnService's ceremonies (and the PIV/mTLS
// login exchange) mint, plus direct mTLS against the qrdb identity plane.
// It mirrors xkmsd's own derived composite chain (pkg/server
// deriveCompositeAuthenticator) without the operator-supplied
// public-key-file or no-qrdb certificate-field-extraction fallback
// branches, which are xkmsd config-file-only surfaces a host has no
// equivalent for. Fails when neither input yields a usable vehicle: a host
// providing nothing to authenticate callers with is a construction error,
// not a silent allow-all.
func BuildAuthenticator(p AuthenticatorParams) (auth.Authenticator, error) {
	var chain []auth.Authenticator

	if p.TokenIssuer != nil {
		jwtAuth, err := auth.NewJWTAuthenticator(&auth.JWTConfig{
			PublicKey:  p.TokenIssuer.PublicKey(),
			Issuer:     p.TokenIssuer.IssuerName(),
			Audience:   p.TokenIssuer.Audience(),
			HeaderName: "Authorization",
		})
		if err != nil {
			return nil, &AuthenticatorBuildError{Err: err}
		}
		chain = append(chain, jwtAuth)
	}
	if p.QRDBClient != nil {
		chain = append(chain, auth.NewMTLSAuthenticator(&auth.MTLSConfig{
			UserStore: auth.NewQRDBUserStore(p.QRDBClient.Users()),
		}))
	}

	switch len(chain) {
	case 0:
		return nil, &AuthenticatorBuildError{Err: ErrAuthenticatorChainEmpty}
	case 1:
		return chain[0], nil
	default:
		composite, err := auth.NewCompositeAuthenticator(chain...)
		if err != nil {
			return nil, &AuthenticatorBuildError{Err: err}
		}
		return composite, nil
	}
}

// ---------------------------------------------------------------------------
// Host server construction
// ---------------------------------------------------------------------------

// SessionOptions tunes the JWT signing key, token claims/TTLs, and login
// rate limiting behind a host's self-built session/login plane. The zero
// value uses the same defaults xkmsd itself derives.
type SessionOptions struct {
	// SigningKeyCN is the reserved backend key CN. Empty selects
	// DefaultJWTSigningKeyCN.
	SigningKeyCN string

	// Issuer is the iss claim. Empty selects the token package default.
	Issuer string

	// Audience is the aud claim. Empty selects the token package default.
	Audience []string

	// AccessTTL is the access token lifetime. Zero selects
	// token.DefaultAccessTTL.
	AccessTTL time.Duration

	// RefreshTTL is the refresh token lifetime. Zero selects
	// token.DefaultRefreshTTL.
	RefreshTTL time.Duration

	// LoginRatePerMin caps per-client login/refresh attempts per minute.
	// Zero uses the default (10), matching xkmsd.
	LoginRatePerMin int
}

// HostConfig configures NewHostServer: a self-sufficient, non-listening
// *Server a host that embeds go-xkms's qrdb ServiceModule (pkg/apimodule)
// builds from its resolved XKMSService and its own qrdb client. The
// store-backed surfaces (Password Manager, SSH, CA, platform store, PCR
// policies, credentials) are composed by pkg/compose — the same path xkmsd
// composes them through — and handed in here or wired into the
// XKMSService. It is the host-composition path behind pkg/apimodule's
// self-built REST surface.
type HostConfig struct {
	// XKMSService is required; a nil service is a construction error.
	XKMSService *xkms.XKMSService

	// QRDBClient is the host's embedded/dialed qrdb node client. Optional:
	// nil disables the WebAuthn and mTLS-login identity plane (those route
	// families' Enabled predicates keep them off), and refresh tokens fall
	// back to an in-memory store.
	QRDBClient *qrdbsdk.Client

	// DAOFactory builds the DAOs the WebAuthn relying party persists
	// credentials through. The composition root supplies it from the host's
	// datastore; nil leaves the WebAuthn routes unmounted.
	DAOFactory *qrdbsdk.DAOFactory

	// WebAuthn enables the WebAuthn ceremony routes when non-nil. Requires
	// QRDBClient and DAOFactory; without them the routes stay unmounted.
	WebAuthn *webauthn.Config

	// WebAuthnTenantID scopes qrdb-backed WebAuthn user creation and
	// lookup. Empty selects DefaultWebAuthnTenant.
	WebAuthnTenantID string

	// ServiceCallContext binds the WebAuthn and token-store qrdb calls; nil uses the request context.
	ServiceCallContext webauthn.CallContext

	// UserCallContext binds a session refresh's re-check of the token's user
	// to tenantID, the tenant on the refresh token (TokenIssuerParams).
	// Nil derives it from ServiceCallContext with the token's tenant set;
	// with neither, every refresh is refused with ErrRefreshUserBinderRequired.
	UserCallContext func(ctx context.Context, tenantID string) (context.Context, error)

	// TenantCredentials returns the DAO factory over a tenant's own store,
	// behind its tenant barrier, which that tenant's relying party writes
	// its passkeys to (go-xkms#2319), as xkmsd's tenantCredentialFactory
	// does. Nil keeps every tenant on DAOFactory.
	TenantCredentials func(tenantID string) (*qrdbsdk.DAOFactory, error)

	// CeremonyUserService returns the embedded qrdb node's user service.
	// Each tenant relying party (go-xkms#2319) reads and updates its
	// accounts through auth.CeremonyUsers over it, confined to that tenant,
	// as pkg/server does: the service principal is a system-tenant identity
	// and may not read another tenant's users. Nil leaves tenant relying
	// parties on QRDBClient.Users() under ServiceCallContext.
	CeremonyUserService func() auth.CeremonyUserService

	// CertUserService returns the embedded qrdb node's own user service
	// (Node.UserService), read at each lookup, which PIV login
	// (POST /api/v1/auth/login/piv) resolves a certificate's user on, as
	// xkmsd does (auth.NewNodeServiceUserStore). The login route has no
	// caller, and a node with authorization required refuses a caller-less
	// client read. Only that certificate lookup uses it: no other module
	// route reaches the user service through it. Requires QRDBClient. Nil
	// keeps the lookup on QRDBClient.Users().
	CertUserService func() auth.CertUserResolver

	// WebAuthnCredentialStoreDecorator wraps the qrdb-backed credential
	// store the WebAuthn relying party persists passkeys through, letting
	// the composing host add its own side effects (an identity-plane auth
	// factor, an audit record) to registrations served by the module's own
	// ceremony routes. Nil leaves the qrdb store in place unchanged.
	WebAuthnCredentialStoreDecorator WebAuthnCredentialStoreDecorator

	// Session tunes the JWT signing key and token TTLs. Nil uses the zero
	// value (SessionOptions' own defaults).
	Session *SessionOptions

	// PIVLogin configures the TLS-client-certificate login exchange.
	PIVLogin *PIVLoginOptions

	// PasswordStore enables the Password Manager routes. Nil leaves them
	// answering "not configured".
	PasswordStore *staticpw.DAOStore

	// SSHClient enables the /xkms/v1/ssh routes. Nil leaves them
	// answering "not configured".
	SSHClient sdkssh.Client

	// Logger receives construction and request diagnostics. Nil selects
	// slog.Default().
	Logger *slog.Logger

	// AuditLogger receives the surface's security audit events: every
	// login allowed or refused, with the refusal reason. Nil records none,
	// as before (go-xkms#1618).
	AuditLogger qrdbsdk.NodeAuditLogger

	// Version is the API version string reported by discovery endpoints.
	Version string

	// CORS is the cross-origin policy. Nil disables CORS.
	CORS *CORSOptions
}

// HostXKMSServiceRequiredError is returned by NewHostServer when hc is nil
// or carries no XKMSService.
type HostXKMSServiceRequiredError struct{}

// Error implements the error interface.
func (e *HostXKMSServiceRequiredError) Error() string {
	return "rest: NewHostServer requires a non-nil XKMSService"
}

// NewHostServer builds a non-listening *Server around the host's
// XKMSService and qrdb client: the crypto-operation surface (keys, certs,
// seal, ...) rides on whatever backends the XKMSService composed, and the
// token issuer, WebAuthn service, and session authenticator are wired
// exactly like xkmsd's own composition (pkg/server buildRESTConfig /
// initializeTokenIssuer / initializeWebAuthnService) via the shared
// Build* functions above. The Password Manager and SSH surfaces serve the
// stores in hc; the CA surface serves when the XKMSService carries a CA.
// The tenant-management surface stays xkmsd-only -- its RouteEnabled
// predicate gates on nil.
//
// A construction failure here means the host gave NewHostServer nothing it
// could authenticate callers with (no signing backend and no qrdb client) or
// the XKMSService itself has no crypto backend at all; the caller (the
// qrdb ServiceModule's self-build path) surfaces this loudly rather than
// serving a broken surface.
func NewHostServer(ctx context.Context, hc *HostConfig) (*Server, error) {
	if hc == nil || hc.XKMSService == nil {
		return nil, &HostXKMSServiceRequiredError{}
	}
	logger := hc.Logger
	if logger == nil {
		logger = slog.Default()
	}

	cfg := &Config{
		Version:     hc.Version,
		Logger:      logger,
		XKMSService: hc.XKMSService,
		CORS:        hc.CORS,
		AuditLogger: hc.AuditLogger,
	}

	if names := hc.XKMSService.BackendNames(); len(names) > 0 {
		backends := make(map[string]xkms.Backend, len(names))
		for _, name := range names {
			if b, err := hc.XKMSService.LookupBackend(name); err == nil {
				backends[name] = b
			}
		}
		cfg.Backends = backends
		cfg.DefaultBackend = hc.XKMSService.DefaultBackendName()
	}

	session := hc.Session
	if session == nil {
		session = &SessionOptions{}
	}

	// Session/login plane: the token issuer needs a signing backend. A host
	// whose XKMSService has no default backend simply gets no session
	// plane -- its keys/certs/etc. routes still serve -- mirroring xkmsd's
	// own lenient "issuer stays nil" behavior.
	if backend, err := hc.XKMSService.LookupDefaultBackend(); err == nil {
		issuer, tiErr := BuildTokenIssuer(ctx, TokenIssuerParams{
			Backend:      backend,
			BackendName:  hc.XKMSService.DefaultBackendName(),
			SigningKeyCN: session.SigningKeyCN,
			IssuerName:   session.Issuer,
			Audience:     session.Audience,
			AccessTTL:    session.AccessTTL,
			RefreshTTL:   session.RefreshTTL,
			QRDBClient:   hc.QRDBClient,
			// Refresh records are system-owned whatever tenant the
			// request targets (a tenant administrator's revocation), as
			// xkmsd binds them (refreshStoreCallContext); the user
			// re-check binds the token's tenant.
			StoreCallContext: systemStoreCallContext(hc.ServiceCallContext),
			UserCallContext:  hostUserCallContext(hc),
			Logger:           logger,
			SystemTenant:     hc.WebAuthnTenantID,
			TenantUsers:      hostCeremonyUsers(hc),
			TenantExists:     hc.XKMSService.WebAuthnTenantExists,
		})
		if tiErr != nil {
			logger.Error("host REST surface: token issuer construction failed; "+
				"WebAuthn and PIV/mTLS logins will not work", "error", tiErr)
		} else {
			cfg.TokenIssuer = issuer
			// So DisableUser/DeleteUser (pkg/xkms) can end every
			// refresh-token session the account holds the moment the
			// lifecycle change lands, rather than only at the account's
			// next refresh attempt (go-xkms#1297).
			hc.XKMSService.SetTokenIssuer(issuer)

			loginRate := 10
			if session.LoginRatePerMin > 0 {
				loginRate = session.LoginRatePerMin
			}
			cfg.AuthRateLimiter = ratelimit.New(&ratelimit.Config{
				Enabled:           true,
				RequestsPerMinute: loginRate,
			})

			if hc.PIVLogin != nil {
				cfg.PIVLogin = hc.PIVLogin
			}
		}
	} else {
		logger.Info("host REST surface: no default signing backend; session/login routes stay unmounted", "error", err)
	}

	cfg.PasswordStore = hc.PasswordStore
	cfg.SSHClient = hc.SSHClient
	// The XKMSService is the CA servicer when it carries a CA -- the same
	// condition xkmsd's buildRESTConfig gates restConfig.CA on.
	if hc.XKMSService.CA() != nil {
		cfg.CA = hc.XKMSService
	}

	if hc.QRDBClient != nil {
		cfg.AuthUserStore = hostAuthUserStore(hc)
		// Invitation lookup and activation of a tenant account run on the
		// tenant-confined ceremony users, as xkmsd wires them (pkg/server).
		if ceremony := hostCeremonyUsers(hc); ceremony != nil {
			hc.XKMSService.SetCeremonyUsers(ceremony)
		}

		if hc.WebAuthn != nil {
			tenantID := hc.WebAuthnTenantID
			if tenantID == "" {
				tenantID = DefaultWebAuthnTenant
			}
			svc, waErr := BuildWebAuthnService(WebAuthnServiceParams{
				Config:                   hc.WebAuthn,
				QRDBClient:               hc.QRDBClient,
				DAOFactory:               hc.DAOFactory,
				TenantID:                 tenantID,
				TokenIssuer:              cfg.TokenIssuer,
				CredentialStoreDecorator: hc.WebAuthnCredentialStoreDecorator,
				Logger:                   logger,
				AuditLogger:              hc.AuditLogger,
				CallContext:              hc.ServiceCallContext,
			})
			if waErr != nil {
				logger.Error("host REST surface: WebAuthn service construction failed; webauthn routes stay unmounted", "error", waErr)
			} else {
				cfg.WebAuthnConfig = hc.WebAuthn
				cfg.WebAuthnService = svc
				// Share the relying-party service into the XKMSService so
				// the SDK ceremony lane (/api/v1/webauthn/sdk/* ->
				// XKMSService.BeginRegistration et al.) resolves the SAME
				// instance as the browser handlers — the one-RP invariant
				// xkmsd establishes with the same SetWebAuthn call.
				// Without this the SDK lane fails ErrNotConfigured on a
				// host while the browser lane works.
				hc.XKMSService.SetWebAuthn(svc)
				router, rErr := BuildWebAuthnTenantRouter(WebAuthnTenantRouterParams{
					Service: WebAuthnServiceParams{
						Config:                   hc.WebAuthn,
						QRDBClient:               hc.QRDBClient,
						DAOFactory:               hc.DAOFactory,
						TenantID:                 tenantID,
						TokenIssuer:              cfg.TokenIssuer,
						CredentialStoreDecorator: hc.WebAuthnCredentialStoreDecorator,
						Logger:                   logger,
						AuditLogger:              hc.AuditLogger,
						CallContext:              hostTenantCallContext(hc),
					},
					System:            svc,
					TenantExists:      hc.XKMSService.WebAuthnTenantExists,
					TenantUsers:       hostCeremonyUsers(hc),
					TenantCredentials: hc.TenantCredentials,
				})
				if rErr != nil {
					// Fatal, as in xkmsd: a host without its tenant router
					// would answer every tenant's login with the system RP.
					return nil, fmt.Errorf("host REST surface: WebAuthn tenant router: %w", rErr)
				}
				cfg.WebAuthnTenants = router
				hc.XKMSService.SetWebAuthnTenants(router)
			}
		}
	}

	authenticator, authErr := BuildAuthenticator(AuthenticatorParams{
		TokenIssuer: cfg.TokenIssuer,
		QRDBClient:  hc.QRDBClient,
	})
	if authErr != nil {
		return nil, authErr
	}
	cfg.Authenticator = authenticator

	return NewServer(cfg)
}
