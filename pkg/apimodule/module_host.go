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

package apimodule

import (
	"context"
	"log/slog"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	webauthnhttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// HostStoragePrefix is the qrdb key namespace a self-built module persists
// its stores under in the host's KV, one sub-namespace per feature
// (xkms/passwords/, xkms/ssh/, xkms/ca/, ...), so they never collide with
// the host's own keys. It is part of the persisted layout.
const HostStoragePrefix = "xkms/"

// HostBuildError reports that the module's self-built REST surface
// (rest.NewHostServer) failed to construct from the host's inputs — e.g.
// the resolved XKMSService has no crypto backend, or neither a signing
// backend nor a qrdb client is available to authenticate callers with.
// Module routes answer 503 with this error's message and AuthenticateHTTP
// fails closed on it: a host that gave the module nothing to build a REST
// surface from must find out loudly, not by every route silently 404ing or
// 401ing as if the surface had never been registered.
type HostBuildError struct {
	Err error
}

// Error implements the error interface.
func (e *HostBuildError) Error() string {
	return "xkms module: host provided no usable REST inputs: " + e.Err.Error()
}

// Unwrap exposes the underlying construction error for errors.As/errors.Is.
func (e *HostBuildError) Unwrap() error { return e.Err }

// newHostServer builds the module's self-built REST surface. It is
// rest.NewHostServer; a test replaces it (before any concurrent call) to
// count the builds restServer runs.
var newHostServer = rest.NewHostServer

// restServer resolves the REST surface backing the module's HTTP routes and
// its AuthenticateHTTP fallback.
//
// A host-supplied resolver (WithRESTServer) always wins: it shares whatever
// REST wiring the host itself runs (xkmsd's own case — pkg/server
// ModuleRESTServer). Absent one, the module lazily self-builds a
// non-listening *rest.Server around the resolved XKMSService
// (rest.NewHostServer) using whatever host inputs were configured
// (WithQRDBClient, WithWebAuthnConfig,
// WithWebAuthnCredentialStoreDecorator, WithSessionOptions, WithPIVLogin)
// and the store-backed features hostStores composed from the host's
// dependencies,
// so a host that merely composes the module via NewServiceModule still gets
// a working REST surface instead of the module's HTTP surface silently not
// existing.
//
// Returns (nil, nil) while composition is still in progress (the resolved
// XKMSService is not yet available) — callers retry on the next request, as
// before. Returns a non-nil error only for a genuine, sticky-until-retried
// construction failure; callers surface it as a loud 503 rather than the
// generic "still composing" message.
func (m *Module) restServer() (*rest.Server, error) {
	m.wirePeerEvidenceCollector()
	if m.resolveREST != nil {
		return m.resolveREST(), nil
	}
	if srv := m.selfREST.Load(); srv != nil {
		return srv, nil
	}

	// Build and publish under one lock: a second first caller waits and
	// then finds the winner's server. A failed or not-yet-composed build
	// publishes nothing, so the next call retries.
	m.selfRESTMu.Lock()
	defer m.selfRESTMu.Unlock()
	if srv := m.selfREST.Load(); srv != nil {
		return srv, nil
	}

	x := m.resolve()
	if x == nil {
		return nil, nil
	}

	hc, err := m.hostConfig(x)
	if err != nil {
		return nil, err
	}

	srv, err := newHostServer(context.Background(), hc)
	if err != nil {
		return nil, &HostBuildError{Err: err}
	}
	m.selfREST.Store(srv)
	return srv, nil
}

// hostConfig assembles the HostConfig restServer builds the module's own
// REST host from.
func (m *Module) hostConfig(x *xkms.XKMSService) (*rest.HostConfig, error) {
	stores := m.hostStores(x)
	hc := &rest.HostConfig{
		XKMSService:   x,
		Session:       m.sessionOptions,
		PIVLogin:      m.pivLogin,
		PasswordStore: stores.PasswordStore,
		SSHClient:     stores.SSH,
		NodeUsers:     m.nodeUsers,
	}
	if m.resolveQRDBClient != nil {
		hc.QRDBClient = m.resolveQRDBClient()
	}
	if hc.QRDBClient != nil {
		// WebAuthn credentials persist through the host datastore's DAO
		// factory; without one the WebAuthn routes stay unmounted.
		ds, err := m.openDatastore(hc.QRDBClient)
		if err != nil {
			return nil, &HostBuildError{Err: err}
		}
		hc.DAOFactory = ds.DAOFactory()
	}
	if m.serviceContext != nil {
		hc.ServiceCallContext = webauthn.CallContext(m.serviceContext)
	}
	if m.webauthnConfig != nil {
		hc.WebAuthn = rest.WebAuthnConfigFromXKMS(m.webauthnConfig)
		hc.WebAuthnCredentialStoreDecorator = m.webauthnCredentialStoreDecorator
	}
	return hc, nil
}

// DaemonCORS maps a go-xkms REST CORS policy onto the go-qrdb node's
// DaemonConfig.CORS. go-qrdb wraps its unified REST handler in that policy
// OUTSIDE its auth middleware, so the 401/403 the auth chain answers for a
// module route still carries Access-Control-Allow-Origin; the per-route
// wrapper RegisterHTTP applies only reaches requests auth admitted. A nil
// policy (CORS off) maps to the zero config, which turns qrdb's CORS off.
// Allow-Credentials has no go-qrdb field; the per-route wrapper keeps
// sending it on the responses auth admits.
func DaemonCORS(o *rest.CORSOptions) qrdbsdk.DaemonCORSConfig {
	if o == nil || len(o.AllowedOrigins) == 0 {
		return qrdbsdk.DaemonCORSConfig{}
	}
	return qrdbsdk.DaemonCORSConfig{
		AllowedOrigins:   append([]string(nil), o.AllowedOrigins...),
		AllowedHeaders:   webauthnhttp.CORSAllowedHeaders(),
		AllowCredentials: o.AllowCredentials,
		MaxAge:           o.MaxAgeSeconds,
	}
}

// NodeCORS returns the module's REST CORS policy as the embedding node's
// DaemonConfig.CORS. The host that builds the node sets cfg.CORS from it
// before NewStandaloneNode / NewClusterNode, so the node's outer CORS layer
// and the module's routes answer with one policy.
//
// It reads configuration only. A host-supplied server reports its own policy;
// a self-built surface carries no CORS policy, so the zero config is returned
// without building the surface. Building it here, before the node client is
// published, would cache stores without persistence and a server without
// WebAuthn or the session store.
func (m *Module) NodeCORS() (qrdbsdk.DaemonCORSConfig, error) {
	// Without a host REST server the module's own WithCORS policy (the SDK's
	// WithServiceModuleCORS) is the policy; it needs no lazy REST surface.
	if m.resolveREST == nil {
		return DaemonCORS(m.cors), nil
	}
	srv := m.resolveREST()
	if srv == nil {
		return DaemonCORS(m.cors), nil
	}
	return DaemonCORS(srv.CORSOptions()), nil
}

// selfBuilds reports whether the module composes its own surfaces from host
// inputs (no WithRESTServer). A module bound to a host-supplied REST server
// (xkmsd) serves what that host composed and never composes stores itself.
func (m *Module) selfBuilds() bool { return m.resolveREST == nil }

// hostStores composes the module's store-backed features from the host's
// inputs through pkg/compose -- the construction path xkmsd uses -- and
// wires them into x, exactly once. Every transport's first use (REST
// self-build, the gRPC keystore) goes through it, so all transports observe
// one set of stores.
//
// A dependency the host did not supply leaves its feature off; compose
// logs each one with a typed reason and records it in Stores.Disabled.
func (m *Module) hostStores(x *xkms.XKMSService) *compose.Stores {
	if st := m.stores.Load(); st != nil {
		return st
	}
	m.composeMu.Lock()
	defer m.composeMu.Unlock()
	if st := m.stores.Load(); st != nil {
		return st
	}

	deps := compose.Deps{
		Service:             x,
		PIN:                 m.pinBackend,
		PlatformSealer:      m.platformSealer,
		CredentialStrategy:  m.credentialStrategy,
		CA:                  m.caConfig,
		TPMBackend:          compose.TPM2Backend(x),
		VTPM:                m.vtpm,
		PasskeyRelyingParty: m.passwordVaultRelyingParty(),
		Logger:              slog.Default().With("module", ModuleName),
	}
	var client *qrdbsdk.Client
	if m.resolveQRDBClient != nil {
		client = m.resolveQRDBClient()
	}
	// The host gates each RPC through go-qrdb's RBAC, but some decisions
	// are made below that gate (users:invite on CreateUser, ssh:service,
	// ...); wire the same plane into the service so they are enforced
	// instead of allowed by a nil authorizer. The host's target-aware
	// authorizer (SetTenantTargetAuthorizer) decides on the caller's full
	// identity, delegated grants included, and is installed whether or not
	// the optional qrdb client was handed over; without it the SDK RBAC
	// client decides on its projection. An authorizer the host set on the
	// service already is its choice and is kept.
	if x.Authorizer() == nil {
		switch {
		case m.authDisabled:
			x.SetAuthorizer(auth.NewAuthorizer(nil))
		case m.tenantTarget != nil:
			var rbac qrdbtransport.RBACClient
			if client != nil {
				rbac = client.RBAC()
			}
			x.SetAuthorizer(auth.NewAuthorizer(hostRBAC{RBACClient: rbac, target: m.tenantTarget}))
			x.SetTenantTargetAuthorizer(m.tenantTarget)
		case client != nil:
			x.SetAuthorizer(auth.NewAuthorizer(client.RBAC()))
		}
	}
	if client != nil {
		// The decisions the service enforces are audited on the host
		// node's own audit plane, under the caller's tenant, whoever
		// set the authorizer; a sink the host set already is kept,
		// and a node built without an audit logger leaves auditing
		// off.
		if x.AuditLogger() == nil {
			x.SetAuditLogger(hostAuditSink(client.Audit()))
		}
		// Without storage compose leaves every store-backed feature
		// off and records why.
		open, daos, err := m.hostStorage(client, compose.Databases(deps))
		if err != nil {
			deps.Logger.Warn("module host storage unavailable", "error", err)
		}
		deps.Storage = open
		deps.DAOs = daos
		// The host node's lease primitive serializes OIDC credential
		// refreshes and elects their scheduler across the host's
		// cluster. A client whose transport carries no coordination
		// leaves the feature off, with its reason recorded.
		if coord, err := client.Coordination(); err == nil {
			deps.Leases = coord
		}
	}
	if m.resolveBarrierRegistry != nil {
		deps.BarrierRegistry = m.resolveBarrierRegistry()
	}
	if m.resolveTenantStores != nil {
		deps.TenantStores = m.resolveTenantStores()
	}

	// Build fails only for a nil Service, which the callers have already
	// excluded; every feature failure is recorded in Stores.Disabled.
	st, err := compose.Build(context.Background(), deps)
	if err != nil {
		st = &compose.Stores{Disabled: []error{err}}
	}
	st.Wire(x)
	// The invite routes read and activate the invited account through the
	// embedded node's user source (WithNodeUsers). Wired here, once under
	// composeMu where the module composes the service, not by each REST
	// host build (pkg/server does the same where xkmsd builds its service).
	if m.nodeUsers != nil {
		x.SetInviteUserClient(auth.NewNodeUserClient(m.nodeUsers))
	}
	// PIV invitation activation reads the certificate's tenant under the
	// service's trust domain and PIV login under WithPIVLogin's pin; a host
	// that set no service trust domain gets the login pin, so an activation
	// binds only certificates the login will find (go-xkms#2296).
	if m.pivLogin != nil && m.pivLogin.TrustDomain != "" && x.SPIFFETrustDomain() == "" {
		x.SetSPIFFETrustDomain(m.pivLogin.TrustDomain)
	}
	m.stores.Store(st)
	return st
}

// HostStores returns the store-backed features the module composed from
// its host's inputs, and the typed reason each missing one is off, or nil
// before the module's first use or when it serves a host-supplied REST
// server (WithRESTServer).
func (m *Module) HostStores() *compose.Stores { return m.stores.Load() }

// hostStorage opens each feature's store as a prefixed view under
// HostStoragePrefix over the DAO factory of a datastore on the host's
// client, and returns that factory serving each of databases. The views
// share one backend and their Close does not close the host's client. A
// database the host's client cannot open leaves the views and returns no
// factory, so only the features persisting DAO entities go off.
func (m *Module) hostStorage(client *qrdbsdk.Client, databases []string) (compose.StorageFactory, *qrdbsdk.DAOFactory, error) {
	ds, err := m.openDatastore(client)
	if err != nil {
		return nil, nil, err
	}
	open, err := compose.FactoryStorage(ds.DAOFactory(), HostStoragePrefix)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range databases {
		if _, err := ds.DatabaseKVStore(context.Background(), name); err != nil {
			return open, nil, err
		}
	}
	return open, ds.DAOFactory(), nil
}
