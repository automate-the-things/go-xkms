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
	"errors"
	"log/slog"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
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
// XKMSService or the host's qrdb client is not yet available) — callers retry on the next request, as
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
	m.selfBuildMu.Lock()
	defer m.selfBuildMu.Unlock()
	if srv := m.selfREST.Load(); srv != nil {
		return srv, nil
	}

	x := m.resolve()
	if x == nil {
		return nil, nil
	}

	stores := m.hostStores(x)
	if stores == nil {
		return nil, nil
	}
	hc := &rest.HostConfig{
		XKMSService:   x,
		Session:       m.sessionOptions,
		PIVLogin:      m.pivLogin,
		PasswordStore: stores.PasswordStore,
		SSHClient:     stores.SSH,
	}
	if m.resolveQRDBClient != nil {
		// The stores composed on an earlier answer, but this server is kept
		// for the life of the process: built without the client it would
		// never serve its login plane.
		if hc.QRDBClient = m.resolveQRDBClient(); hc.QRDBClient == nil {
			return nil, nil
		}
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
	hc.CeremonyUserService = m.ceremonyUserService
	// PIV login's certificate user lookup only (go-xkms#3591).
	hc.CertUserService = m.certUserService
	// Tenant passkeys live in the tenant's own store behind its barrier,
	// resolved through the host's tenant store resolver (WithTenantStores).
	if m.resolveTenantStores != nil {
		hc.TenantCredentials = tenantCredentialFactory(m.resolveTenantStores)
	}
	if m.webauthnConfig != nil {
		hc.WebAuthn = rest.WebAuthnConfigFromXKMS(m.webauthnConfig)
		hc.WebAuthnCredentialStoreDecorator = m.webauthnCredentialStoreDecorator
	}

	srv, err := rest.NewHostServer(context.Background(), hc)
	if err != nil {
		return nil, &HostBuildError{Err: err}
	}
	m.selfREST.Store(srv)
	return srv, nil
}

// selfBuilds reports whether the module composes its own surfaces from host
// inputs (no WithRESTServer). A module bound to a host-supplied REST server
// (xkmsd) serves what that host composed and never composes stores itself.
// ErrNoTenantStores is returned when a tenant relying party is built while
// the host's tenant store resolver yields none: its passkeys have no
// tenant store to live in, so the tenant is not served.
var ErrNoTenantStores = errors.New("apimodule: host supplies no tenant store resolver")

// tenantCredentialFactory returns the DAO factory over a tenant's own
// store, resolved through the host's resolver, as xkmsd's
// tenantCredentialFactory does.
func tenantCredentialFactory(resolve TenantStoresResolver) func(tenantID string) (*qrdbsdk.DAOFactory, error) {
	return func(tenantID string) (*qrdbsdk.DAOFactory, error) {
		stores := resolve()
		if stores == nil {
			return nil, ErrNoTenantStores
		}
		kv, err := stores.Resolve(context.Background(), tenantID)
		if err != nil {
			return nil, err
		}
		return qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv }), nil
	}
}

func (m *Module) selfBuilds() bool { return m.resolveREST == nil }

// errHostDatastoreStarting is why the crypto policies cannot be read while
// the host's qrdb client is not yet available.
var errHostDatastoreStarting = errors.New("the host's datastore is not yet available")

// composeHostStores composes the host stores, and with them the host's
// key-use sink, before a transport serves its first request, and reports
// whether they are composed. Every surface composes first (REST and the gRPC
// keystore, which need the stores themselves, through hostStores), so
// whichever transport a request arrives on first, no key use runs before the
// sink is wired. On false -- the XKMSService or the host's datastore is not
// yet available -- the caller answers "still composing" and serves nothing.
// A module bound to a host-supplied REST server composes no stores itself:
// its host already did, so the answer is true.
func (m *Module) composeHostStores() bool {
	if !m.selfBuilds() {
		return true
	}
	x := m.resolve()
	return x != nil && m.hostStores(x) != nil
}

// hostStores composes the module's store-backed features from the host's
// inputs through pkg/compose -- the construction path xkmsd uses -- and
// wires them into x, exactly once. Every transport's first use (REST
// self-build, the gRPC keystore) goes through it, so all transports observe
// one set of stores.
//
// A dependency the host did not supply leaves its feature off; compose
// logs each one with a typed reason and records it in Stores.Disabled.
//
// It returns nil, composing nothing, while the host's qrdb client resolver
// answers that its node is not yet available: composing then would keep the
// module storeless, and its key verbs outside every crypto policy, for the
// life of the process. Callers answer "still composing" and the next use
// tries again. From the module's first use until one succeeds the service
// refuses every operation a crypto policy could govern. Before that first
// use the module has not resolved the service, so it has recorded no fault:
// an in-process call the host makes on its own service then is not refused.
func (m *Module) hostStores(x *xkms.XKMSService) *compose.Stores {
	if st := m.stores.Load(); st != nil {
		return st
	}
	m.composeMu.Lock()
	defer m.composeMu.Unlock()
	if st := m.stores.Load(); st != nil {
		return st
	}

	var client *qrdbsdk.Client
	if m.resolveQRDBClient != nil {
		if client = m.resolveQRDBClient(); client == nil {
			x.SetCryptoPolicyStoreFailed(errHostDatastoreStarting)
			return nil
		}
	}

	deps := compose.Deps{
		Service:            x,
		PIN:                m.pinBackend,
		PlatformSealer:     m.platformSealer,
		CredentialStrategy: m.credentialStrategy,
		CA:                 m.caConfig,
		// A host that gave WithCAIssuanceLog gets logged issuance. Any
		// other takes the internal opt-out, never set from configuration,
		// and issues without a transparency log entry (#2661); a host that
		// embeds a go-qrdb node passes WithCAIssuanceLog with a
		// pkg/ca/tlog.IssuanceLog over its verifiable log.
		CAIssuanceLog:       m.caIssuanceLog,
		CAUnloggedIssuance:  m.caIssuanceLog == nil,
		TPMBackend:          compose.TPM2Backend(x),
		VTPM:                m.vtpm,
		PasskeyRelyingParty: m.passwordVaultRelyingParty(),
		Logger:              slog.Default().With("module", ModuleName),
	}
	var storageErr error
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
		case client != nil:
			x.SetAuthorizer(auth.NewAuthorizer(client.RBAC()))
		}
	}
	// A request naming another tenant is the host's decision on that
	// tenant whatever decides the caller's own, an authorizer the host
	// set on the service included.
	if m.tenantTarget != nil {
		x.SetTenantTargetAuthorizer(m.tenantTarget)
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
		open, daos, err := hostStorageOpen(m, client, compose.Databases(deps))
		if err != nil {
			deps.Logger.Warn("module host storage unavailable", "error", err)
			storageErr = err
		}
		deps.Storage = open
		deps.DAOs = daos
		// Key-use decisions go to the host node's audit log; the
		// OIDC credential trail (Deps.Audit) is left as it was.
		deps.KeyUseAudit = audit.ClientSink(client)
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
	if client != nil && st.KeyPolicies == nil {
		// The host configured a policy store and it failed to open: a
		// live key-use sink without it would admit every use unchecked,
		// so key use stays unavailable (the gate refuses without a sink).
		deps.Logger.Error("key use unavailable: key-policy store did not open")
		st.KeyUseAudit = nil
		x.SetKeyUseAuditLogger(nil)
	}
	st.Wire(x)
	// A datastore the host configured but could not open is not a
	// storeless embedding: the key verbs refuse instead of running
	// outside the policies it holds.
	if storageErr != nil && st.CryptoPolicies == nil {
		x.SetCryptoPolicyStoreFailed(storageErr)
	}
	m.stores.Store(st)
	return st
}

// HostStores returns the store-backed features the module composed from
// its host's inputs, and the typed reason each missing one is off, or nil
// before the module's first use or when it serves a host-supplied REST
// server (WithRESTServer).
func (m *Module) HostStores() *compose.Stores { return m.stores.Load() }

// hostStorageOpen opens the host's storage for hostStores; tests replace it
// to fail the open.
var hostStorageOpen = (*Module).hostStorage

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
