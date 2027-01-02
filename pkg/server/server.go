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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	noiseproto "github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
	noiseboot "github.com/jeremyhahn/go-truststrap/pkg/noiseproto/bootstrap"
	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/aeadnonce"
	grpcinternal "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/peergate"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/escrow"
	_ "github.com/jeremyhahn/go-xkms/pkg/escrow/kmip" // registers the "kmip" escrow agent factory
	_ "github.com/jeremyhahn/go-xkms/pkg/escrow/xkms" // registers the "xkms" escrow agent factory
	"github.com/jeremyhahn/go-xkms/pkg/factor"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/pinselect"
	"github.com/jeremyhahn/go-xkms/pkg/pkcs11state"
	"github.com/jeremyhahn/go-xkms/pkg/ratelimit"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	credentialspkg "github.com/jeremyhahn/go-xkms/pkg/server/credentials"
	sshrecords "github.com/jeremyhahn/go-xkms/pkg/ssh/records"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
	clustercapkg "github.com/jeremyhahn/go-xkms/pkg/trust/clusterca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// webAuthnSystemTenant is the qrdb tenant scope used to persist WebAuthn users
// and credentials when xkms hosts or dials the qrdb engine. WebAuthn identities
// are system-scoped; per-tenant WebAuthn enrollment is handled through the
// tenant barrier subsystem, not through a separate relying party.
const webAuthnSystemTenant = "system"

// noiseBootstrapStopTimeout bounds how long Shutdown waits for the Noise
// bootstrap server to drain. It also decides the fate of the server's
// protected static key: draining inside this window is the only proof its
// handshake workers have exited, and without that proof the key is retained
// rather than freed.
const noiseBootstrapStopTimeout = 10 * time.Second

// noiseStopDrained reports whether stopping the Noise bootstrap server can be
// read as a completed drain — the only state in which the protected pages
// behind its static key are provably unreferenced.
//
// Since go-truststrap v0.3.0-alpha (go-truststrap#13, pinned here at
// v0.4.0-alpha) noiseboot.Server.Stop's nil is authoritative: it is returned
// only after the run's WaitGroup has genuinely emptied, and every other
// outcome is a non-nil sentinel — ErrShutdownIncomplete when the CALLER's
// deadline expires first, ErrServerNotStarted before Start. Concurrent callers
// each wait under their own context and may see different outcomes, but no
// caller ever receives a nil that is not backed by a real drain, and once
// drained every later Stop returns nil stably.
//
// The error is therefore the whole decision. This function used to also
// require the caller's context to be unexpired, because the previous pin
// returned nil on its own timeout path too and the context was the only
// signal that told the two apart. Against the current contract that conjunct
// is not merely redundant, it is wrong in one case: a server that finished
// draining as the deadline expired reports nil — upstream re-checks its
// drained channel before ever saying ErrShutdownIncomplete, precisely so that
// a finished server is not reported as incomplete — and reading the expired
// context over that nil retained a key that was safe to wipe and reported a
// shutdown incomplete that was not (go-xkms#83).
//
// One function rather than the condition written out at each site: the two
// sites that stop this server once reached different answers, which is
// exactly the failure a shared decision prevents.
func noiseStopDrained(stopErr error) bool {
	return stopErr == nil
}

// Server represents the unified xkms server that runs all protocols
type Server struct {
	config *config.Config
	mu     sync.RWMutex
	// startOnce runs Start's setup once and startErr holds its result: a
	// repeated or concurrent Start waits for that setup and returns the same
	// result, without initialising metrics or starting goroutines again.
	// Running them twice replaced the metrics resource collector and put a
	// second metrics server on the listener that Shutdown never stopped.
	startOnce sync.Once
	startErr  error
	// shutdownCalled is set when Shutdown begins, so a later Start reports
	// ErrServerShutdown instead of the first Start's result.
	shutdownCalled atomic.Bool
	backends       map[string]xkms.Backend
	keyProviders   map[string]types.KeyProvider

	// backendPIN holds the PKCS#11 backend PIN under the resolved
	// backend_pin strategy (#2262); nil when no PKCS#11 backend is enabled.
	backendPIN *pinselect.BackendPIN
	// preNodeBackendPIN is the backend PIN strategy resolved before the
	// pre-node PKCS#11 open (a Raft key on the token); resolveBackendPIN
	// installs it instead of resolving a second time.
	preNodeBackendPIN pinselect.BackendPINStrategy
	// backendPINProbe reports (TPM present, barrier available) for the
	// backend PIN resolution; nil uses the configured backends and barrier.
	backendPINProbe func() (tpmPresent, barrierAvailable bool)
	// tpmDeviceProbe reports a TPM 2.0 device on the host whatever
	// backends.tpm2 says; nil probes the configured and default devices.
	tpmDeviceProbe func() bool
	// pkcs11PINOpener opens the PKCS#11 backend with a released PIN; nil
	// uses the build's PKCS#11 opener.
	pkcs11PINOpener func(pin []byte) (types.KeyProvider, error)
	// backendPINCredentials stores the backend PIN credentials; nil uses
	// the credential service.
	backendPINCredentials backendPINCredentialStore
	// backendPINTPMCustody reports the backend PIN in TPM custody: its
	// credential holds only the TPM-sealed blob.
	backendPINTPMCustody atomic.Bool
	// rngBackendPIN holds an active rng.pkcs11.pin beside the key
	// backend's PIN under the same strategy; nil otherwise.
	rngBackendPIN           *pinselect.BackendPIN
	rngBackendPINTPMCustody atomic.Bool
	logger                  *slog.Logger

	// sshClient is the shared SSH SDK client wired into every transport. It
	// is built once, lazily, via ensureSSHClient.
	sshClient sdkssh.Client
	sshOnce   sync.Once

	// xkmsService is the composed XKMS service injected into every transport
	// constructor. It is the server's own service (ownService), set once at
	// the composition root (New) and threaded through dependency injection from
	// there; transports never call xkms.Get() themselves. It is nil when the
	// service has not been initialized, and transports preserve the
	// ErrNotInitialized contract in that case.
	xkmsService *xkms.XKMSService

	// Protocol servers
	restServer           *rest.Server
	moduleREST           *rest.Server
	moduleRESTMu         sync.Mutex
	moduleMCP            *mcp.Server
	moduleMCPOnce        sync.Once
	unifiedTLS           *unifiedTLSProvider
	noiseBootstrapServer *noiseboot.Server

	// sealedWindowTLS is the unified server TLS configuration, kept for the
	// pre-boot sealed-window listener: it serves on the same transports as
	// the full server, and qrdb's transports are TLS-only. Nil when xkmsd
	// does not serve the network (the window then serves no TLS transport).
	sealedWindowTLS *tls.Config

	// bootCtx, set by WithBootContext, cancels construction (s.ctx) while
	// New runs; nil when the caller passed none.
	bootCtx context.Context

	// noiseBootstrapKey is the protected static key the bootstrap server's
	// handshakes read in place. It lives here, alongside the server it
	// belongs to, because noiseboot.Server.Start does NOT block — it launches
	// an accept loop and returns — so the goroutine that called Start cannot
	// know when the last handshake has finished. Only Shutdown can, and only
	// when Stop drains within its deadline.
	noiseBootstrapKey *noiseproto.StaticKey

	// p256BootstrapKey is the same thing for the FIPS-approved suite,
	// TSBOOT1_P256_AESGCM_SHA256, which the same listener serves on the same
	// port -- the suite is chosen per connection from the client's first
	// frame, not per listener. It has the identical lifetime rule as
	// noiseBootstrapKey and is claimed, destroyed and retained beside it.
	//
	// Either key may be nil: a suite whose key is absent is not offered, and
	// a FIPS build has no Noise key at all.
	p256BootstrapKey *bootstrap.P256StaticKey

	// retainedNoiseKeys holds static keys a shutdown could not prove
	// unreferenced. They are never destroyed: the pages stay locked for the
	// life of the process, which is the deliberate trade against freeing
	// memory a live handshake is reading.
	//
	// They are kept REACHABLE rather than simply dropped. go-enclave already
	// tracks every live enclave for its WipeAll sweep, so an unreferenced
	// StaticKey is not collectable and its pages cannot be reclaimed — but
	// "we are retaining this" and "we dropped the only pointer to it" should
	// not look identical in the source, and holding the owner is what would
	// let a future reclamation path exist at all.
	retainedNoiseKeys []*noiseproto.StaticKey

	// retainedP256Keys is the same retention set for the approved suite's
	// keys, kept separate only because the two are different types.
	retainedP256Keys []*bootstrap.P256StaticKey

	// shutdownOnce/shutdownErr latch the shutdown outcome: concurrent callers
	// must not both close shutdownCh, and must not reach different
	// conclusions about whether components drained.
	shutdownOnce sync.Once
	shutdownErr  error

	// metricsServer is the Prometheus metrics HTTP server. It is stored here so
	// Shutdown can stop it; otherwise its ListenAndServe blocks forever and the
	// startMetrics goroutine never releases its wg slot.
	metricsServer *http.Server

	// extraGatherers holds additional Prometheus gatherers combined with the
	// default registry when /metrics is scraped, registered via
	// RegisterMetricsGatherer. The ACME subsystem's collectors live in their
	// own private registry (pkg/acme/server/metrics.Registry) rather than the
	// default one, so this is how they become part of the same /metrics
	// response xkmsd already serves instead of a second endpoint. Guarded by
	// mu because ACME starts after Start (and therefore after startMetrics'
	// goroutine begins serving).
	extraGatherers []prometheus.Gatherer

	// Authentication
	authenticator auth.Authenticator

	// liveAuthenticator is what every transport actually receives. It is an
	// auth.Authenticator that forwards to whichever authenticator is current,
	// so a listener constructed at startup uses the authenticator installed by
	// a later Reload instead of the one it captured. s.authenticator remains
	// the concrete authenticator in force, which is what reload rollback,
	// logging and the nil check read.
	liveAuthenticator *auth.LiveAuthenticator
	webauthnConfig    *webauthn.Config

	// tokenIssuer mints the access/refresh pairs behind the login flows
	// (WebAuthn passkey login, PIV/mTLS cert login) and the /api/v1/auth
	// session endpoints. Nil when no backends are available.
	tokenIssuer *token.Issuer

	// defaultBackendName is the resolved default backend, recorded by
	// initializeKeyStore so later initialization stages use the same
	// resolution instead of re-deriving (or consulting the singleton).
	defaultBackendName string

	// ownService is the xkms service initializeBackends built over
	// s.backends. Every subsystem is wired into it, and only into it.
	ownService *xkms.XKMSService

	// initializedService is ownService when initializeBackends installed it
	// as the process-wide service, nil when another module's was installed
	// first. closeBackends releases it, so the singleton never outlives the
	// backends it serves.
	initializedService *xkms.XKMSService

	// webauthnService is the single WebAuthn relying-party service shared
	// between the REST browser ceremony and the SDK ceremony (via
	// XKMSService.SetWebAuthn). It is non-nil only when WebAuthn is enabled.
	webauthnService *webauthn.Service

	// webauthnTenants routes passkey login to the relying party of the
	// tenant a request names (go-xkms#2319); its System is webauthnService.
	webauthnTenants *webauthn.TenantRouter

	// Authorization. rbacAuthorizer is the single qrdb-backed authorizer that
	// gates every transport (REST, gRPC, QUIC).
	rbacAuthorizer *auth.Authorizer

	// xkmsModule is the unified server's xkms module. The host hands its
	// target-aware authorizer to the module, and the service composed here
	// decides a request naming another tenant on it (wireServiceAuthorization).
	xkmsModule *apimodule.Module

	// Audit logging
	auditLogger qrdbsdk.NodeAuditLogger
	// ownedAuditLogger is the file sink opened when no node is hosted; nil
	// when auditLogger is the node's sink or the host's logger.
	ownedAuditLogger qrdbsdk.NodeAuditLogger
	// hostAuditLogger is the host's audit logger (WithAuditLogger); nil
	// when the server opens its own sink. The server never closes it.
	hostAuditLogger qrdbsdk.NodeAuditLogger

	// barrier is the qrdb node's system barrier, adopted at node
	// construction (initEmbeddedQRDBNode); nil without a node seal.
	barrier *seal.Barrier

	// barrierRegistry is the node's per-tenant barrier registry; nil without
	// a node seal.
	barrierRegistry *seal.BarrierRegistry

	// tenantStores resolves each tenant's system-database store, behind that
	// tenant's barrier; nil without a node seal.
	tenantStores qrdbsdk.TenantStoreResolver
	// tenantCAKeys is the tenant login CA key factory wired into the node
	// (nil when it is not); the tenant service is wrapped to provision it.
	tenantCAKeys *tenantCAKeyFactory
	// caKeyService is the one tenant CA key service (TenantCAKeys), built
	// once and shared by ACME, the tenant admin service and XKMSService.
	caKeyService     *backendkms.Service
	caKeyServiceOnce sync.Once

	// nodeSealEnabled indicates the qrdb node's barrier is engaged:
	// Datastore.Mode=="standalone" && Barrier.Enabled. When true, the node
	// encrypts its data-plane KV (encfs) and s.barrier/s.barrierRegistry/
	// s.tenantService come from the node. When false there is no barrier in
	// this process (none configured, or a remote datastore's barrier).
	nodeSealEnabled bool

	// nodeSealStrategy is the resolved hardware or cloud SealingStrategy fed
	// to the node barrier (nil for the strategies go-qrdb builds itself).
	nodeSealStrategy seal.SealingStrategy

	// nodeSealTPM is the single open TPM backend produced by the seal autodetect;
	// it is reused by the general tpm2 backend to avoid a second TPM open (a
	// swtpm emulator hangs on reopen). nil when no TPM strategy is resolved.
	nodeSealTPM types.Sealer

	// nodeSealClose releases the autodetect TPM open; deferred to node shutdown
	// since the same open backs both the seal strategy and the tpm2 backend.
	nodeSealClose func() error

	// heldTPM is the TPM connection the reads of the pre-barrier store share.
	heldTPM heldTPM

	// clusterCAKeyStrategy is the cluster CA key custody strategy (barrier / hsm
	// / tpm-kek) built during cluster ACME provisioning. It is stateful (the
	// barrier strategy retains its bootstrap key-storage handle for promotion),
	// so the SAME instance is used for the pre-node BootstrapBackends and the
	// post-node RuntimeBackend that initializeCA signs from. nil except when
	// the TrustedCA (ACME or local-CA mode) provisioned the cluster mTLS.
	clusterCAKeyStrategy clustercapkg.ClusterCAKeyStrategy

	// raftNodeKey names the backend key behind this node's Raft certificate
	// when cluster ACME provisioned it. The key delivery decrypter runs its
	// key agreement there (go-xkms#2083). nil for operator PEM files and for
	// the signing-only IDevID key.
	raftNodeKey *clustercapkg.NodeKey

	// clusterCAKeyProvider is the TrustedCA as go-qrdb's cluster CA (Key A),
	// handed to the node through WithClusterCAKeyProvider and bound in
	// initializeCA once the TrustedCA exists (go-xkms#1381). nil when the
	// TrustedCA is not the cluster CA (see trustedCAIsClusterCA).
	clusterCAKeyProvider *clustercapkg.KeyProvider

	// headSignerProvider signs verifiable-log checkpoints with the key of
	// the CA s.CA() returns; built with the node (tlogHeadSignerOptions),
	// it answers *tlog.CAUnboundError until initializeCA sets the CA.
	headSignerProvider *tlog.HeadSignerProvider

	// tenantService is the node's go-qrdb TenantService, built over the
	// node's barrier registry with the node seal strategy injected. It owns the
	// entitlement-gated isolation modes, system-managed auto-unseal, quotas, and
	// volume/raft tenant lifecycle; the xkms tenant servicer delegates to it.
	tenantService qrdbsdk.ServiceTenantServicer

	// PIN backend
	pinManager qrdbsdk.PINBackend

	// Password store
	passwordStore *staticpw.DAOStore

	// passwordManager routes Password Manager entries to per-tenant stores.
	// One instance serves the XKMSService and the REST surface.
	passwordManager *staticpw.TenantPasswordStoreManager

	// oidcCredentials is the server-side OIDC credential service
	// (pkg/oidc/credential) with its refresh scheduler running, or nil when
	// xkmsd has no barrier registry. Built in composedStores, closed at
	// shutdown.
	oidcCredentials *credential.Service

	// PKCS#11 remote-state store — persists a remote-mode PKCS#11 module's token
	// and object state in the embedded qrdb node. Nil unless enabled.
	pkcs11StateStore *pkcs11state.Store

	// aeadNonceStoreAttached records whether this server attached its
	// aeadnonce.Store to the process-wide AEAD nonce guard
	// (aead.SharedAEADNonceGuard), so shutdown() knows whether to detach it.
	// The guard is process-wide, not per-server, so leaving a store attached
	// past this server's Close would point every future claim -- including
	// one made by an unrelated *Server built later in the same process, a
	// real case in this package's own tests -- at a storage.Backend this
	// server may have already closed.
	aeadNonceStoreAttached bool

	// Platform store
	platformStore seal.PlatformStore

	// platformStoreTPM is the raw TPM2 backend the platform store's tpm2
	// credential strategy seals through -- either s.nodeSealTPM reused, or a
	// standalone open. Nil unless the tpm2 strategy was built. Retained
	// (rather than only the wrapped types.Sealer buried inside the platform
	// store's PlatformSealer) so the underlying TPM is reachable for
	// diagnostics and tests without unwrapping the seal chain.
	platformStoreTPM types.Sealer

	// platformStoreTPMClose releases a TPM open made standalone for the
	// platform store's tpm2 credential seal strategy, when the node-seal
	// flip (s.nodeSealTPM) did not already open one to share. Nil when the
	// platform store reused the flip's open, used a non-tpm2 strategy, or
	// was never built.
	platformStoreTPMClose func() error

	// tpmPolicies is the TPM policy service over the TPM2 key backend; nil
	// without one. See initTPMPolicyService.
	tpmPolicies *tpmpolicy.Service

	// keyVersions is the key-version record store. See
	// initializeKeyVersionStore.
	keyVersions *keyversion.Store

	// tlsServerKey is the backend name of the TLS server key version in use.
	// See useCurrentTLSServerKey.
	tlsServerKey atomic.Pointer[string]

	// trustRoots is the persisted, purpose-classified trust-root store:
	// served as the trust_roots module verbs and appraised over by the
	// attestation verifiers. See initializeTrustRootStore.
	trustRoots *truststore.DAOStore

	// peerTrustRoots publishes trustRoots to the attested-caller gate's
	// anchor source, which runs on the node's goroutines and is built
	// before the store opens.
	peerTrustRoots atomic.Pointer[truststore.DAOStore]

	// keyPolicies is the key-policy record store. See
	// initializeKeyPolicyStore.
	keyPolicies *keypolicy.Store

	// cryptoPolicies is the crypto-agility policy store. See
	// initializeCryptoPolicyStore.
	cryptoPolicies *policystore.Store

	// Health checker
	healthChecker *qrdbsdk.HealthChecker

	// Metrics
	metricsCollector *metrics.ResourceCollector

	// CA for certificate authority operations
	ca ca.TrustedCA

	// grpcCABundler is the CA bundle source computed in Start (from the TLS
	// CA file or the CA instance) and forwarded to the gRPC transports
	// (unix.GRPCConfig.CABundler -> grpcapi.Service.SetCABundler) and to
	// startNoiseBootstrap, which all served it through a package-level
	// grpcinternal.SetCABundler/GetCABundler global before go-xkms#951.
	// Nil until Start computes one; the Noise bootstrap subsystem and the
	// gRPC transports both read this same field rather than each other's
	// package-level state.
	grpcCABundler grpcinternal.CABundler

	// bootstrapBundler is the same bundler, published for the provider go-qrdb
	// serves GET /v1/ca/bootstrap from (bootstrapCABundle). Atomic because the
	// node's REST server reads it from request goroutines.
	bootstrapBundler atomic.Pointer[tlsCABundler]

	// Credential service for managing backend credentials
	credentialService *credentialspkg.Service

	// escrowRegistry holds the configured external key-escrow agents
	// (pkg/escrow). Nil when config.Escrow is nil or disabled.
	escrowRegistry *escrow.Registry

	// Factor registry for hardware auth factors (PIV, PKCS#11, FIDO2, mTLS)
	factorRegistry *qrdbsdk.AuthFactorRegistry

	// datastore is the shared datastore: the go-qrdb client every subsystem
	// stores through and the DAO factory features persist through. In remote
	// mode it owns the dialed client; in standalone mode it borrows the
	// embedded node's client, whose lifecycle stopQRDBNode owns.
	//
	// It and qrdbStorage are atomic because a request handler still running
	// when Shutdown begins reads them (the module REST binding is built on
	// first use) while closeQRDBStorage retracts them. Nil before
	// initializeQRDBStorage and after closeQRDBStorage.
	datastore atomic.Pointer[datastore.Datastore]

	// qrdbStorage is the storage backend over the datastore's client. All
	// per-subdir storage views are key-prefixed views over this one backend
	// (see createStorage). Only the server closes it, during Shutdown. The
	// interface value is boxed: read and set it through sharedStorage and
	// setSharedStorage.
	qrdbStorage atomic.Pointer[storage.Backend]

	// qrdbNode is the in-process qrdb engine that xkms hosts as its single
	// core: storage, barrier, bootstrap, and clustering all come from this
	// node. xkms contributes hardware seal strategies and auth factors on
	// top via the node builder. It is non-nil only for the embedded qrdb
	// transport (standalone/clustered hosting); remote deployments dial an
	// external cluster instead. The server owns its lifecycle and closes it
	// during Shutdown.
	qrdbNode *qrdbnode.Node

	// caIssuanceLogOverride, when set, is the CA's issuance log in place of
	// the node's verifiable log: tests of a server without a go-qrdb node
	// set it. Production code never sets it.
	caIssuanceLogOverride ca.IssuanceLog

	// raftClusterAdvertiser holds the running Noise NK bootstrap advertiser
	// started by the first node of a clustered deployment when Raft mTLS is
	// auto-provisioned (raft builds only), so Shutdown can stop it. It is nil
	// when this node is not the cluster bootstrapper or when clustering/raft is
	// off. The minimal interface avoids importing the qrdb clusterenroll package
	// into non-raft builds.
	raftClusterAdvertiser interface{ Stop() }

	// qrdbClient is the SDK client exposing the node's services (KV, Users,
	// Roles, factors, barrier). For embedded hosting it is node.Client(); for
	// remote deployments it is the dialed cluster client.
	qrdbClient *qrdbsdk.Client

	// keyWrap is the KEK go-xkms registers on the embedded qrdb node
	// (keyWrapServerOption); nil without one. New binds it to the key
	// service.
	keyWrap *xkms.KeyWrapProvider

	// qrdbAuditSink is the compliance-grade audit sink supplied to the
	// embedded qrdb node at construction (sdk.WithAuditLogger). It is the
	// HMAC-chained file logger when file audit is configured, otherwise an
	// in-memory ring buffer so audit emission and querying always function.
	// It backs Client().Audit(); the server owns its lifecycle and closes it
	// during Shutdown. It is nil for non-embedded (remote) qrdb deployments.
	qrdbAuditSink qrdbsdk.NodeAuditLogger

	// uiAssets is the compiled web UI filesystem (rooted at the vite dist
	// output) served by the REST transport. It is installed by the
	// composition root via SetUIAssets before Start; nil (or a config-level
	// disable) leaves the UI unmounted.
	uiAssets fs.FS

	// authDecorator optionally wraps the built authenticator before it is
	// published (desktop loopback-token composite). Set via
	// WithAuthenticatorDecorator.
	authDecorator func(auth.Authenticator, DecoratorUsers) auth.Authenticator

	// extraModules holds additional qrdb ServiceModules to register on the
	// embedded node's unified server alongside xkms's own module (the "xkms"
	// ModuleName in pkg/apimodule). Set via WithExtraModules; consumed by
	// initEmbeddedQRDBNode, which appends them into the same qrdbserver.WithModule
	// option list as xkmsModule. A composing binary (e.g. cmd/xkmsd mounting
	// the admin surface) supplies its own ServiceModule this way instead of
	// xkms hosting a second embedded node.
	extraModules []qrdbserver.ServiceModule

	// nodeOptionsObserver, when set, receives the go-qrdb server and node
	// options the bring-up passes to the node constructor. Only tests set
	// it (host_node_test.go: the options xkmsd passes may not shrink).
	nodeOptionsObserver func([]qrdbserver.ServerOption, []qrdbnode.NodeOption)

	// attestedCallerPolicy is the embedder's attested-caller gate policy, set
	// via WithAttestedCallerPolicy. attestation.peer_gate decides whether a
	// gate is built from it; its Mode is overridden by that key.
	attestedCallerPolicy *peergate.GatePolicy

	// peerGate is the attested-caller gate installed on the embedded node,
	// nil when attestation.peer_gate is off. Its evidence store binds to
	// peerEvidenceDAOs, published once the datastore opens.
	peerGate         *peergate.Gate
	peerEvidenceDAOs atomic.Pointer[qrdbsdk.DAOFactory]

	// deviceRegistry is the paired-device registry: the service's device:*
	// verbs act on it and RegisterPhoneBackend verifies a phone against it.
	// Built at startup (initializeDeviceRegistry); a server assembled without
	// New opens it on the datastore at first use. Guarded by mu.
	deviceRegistry *devicereg.Registry

	// restListener, when non-nil, is handed to the REST transport so it
	// serves a pre-bound listener (loopback launcher: 127.0.0.1:0) instead of
	// binding the configured port. Set via SetRESTListener.
	restListener net.Listener

	// metricsListener, when non-nil, is handed to the metrics HTTP server so
	// it serves a pre-bound listener instead of binding the configured port.
	// Set via SetMetricsListener; read back via MetricsAddr. Mirrors
	// restListener/SetRESTListener for the metrics endpoint, which has no
	// transport-level Config.Listener field to set the way rest.Config does
	// -- the metrics server is a bare *http.Server built directly in
	// startMetrics -- so the listener is injected here instead.
	metricsListener net.Listener

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// caAwaitRetryInterval is how often a CA waiting for its offline-signed
	// certificates retries the TLS server certificate (#3405); zero is
	// defaultCAAwaitRetryInterval.
	caAwaitRetryInterval time.Duration
	// revocationLogRetryInterval is the first wait before revocation entries
	// the transparency log did not take at start are retried; zero is
	// defaultRevocationLogRetryInterval.
	revocationLogRetryInterval time.Duration
	// ensureTLSCertFn and upgradeTLSCertFn, when a test sets them, replace
	// ensureTLSServerCert and upgradeUnifiedTLSCert in the post-import worker
	// (awaitIssuedTLSServerCert).
	ensureTLSCertFn  func(tlsBootstrapCA, types.StoreType) error
	upgradeTLSCertFn func(caBundleSource) error
	// caReadyMu orders Start's CA-bundle publication against the post-import
	// worker's: caBundlePending is set by Start when the CA was still waiting
	// for its offline import, and noiseDeferred when the Noise bootstrap
	// listener was held back for lack of a bundle (#3426).
	caReadyMu       sync.Mutex
	caBundlePending bool
	noiseDeferred   bool
	// keyRotationEvery, when a test sets it, replaces keyRotationInterval.
	keyRotationEvery time.Duration
	// keyPurgeEvery, when a test sets it, replaces keyPurgeInterval.
	keyPurgeEvery time.Duration
	shutdownCh    chan struct{}
}

// SetUIAssets installs the compiled web UI filesystem (rooted at the vite
// dist output) served by the REST transport. Call before Start; a nil
// assets value leaves the UI unmounted.
func (s *Server) SetUIAssets(assets fs.FS) {
	s.uiAssets = assets
}

// SetRESTListener hands the REST transport a pre-bound listener to serve
// instead of binding the configured port. The loopback launcher uses this
// with a 127.0.0.1:0 listener so the embedded desktop engine is off-box
// unreachable. Call before Start.
func (s *Server) SetRESTListener(l net.Listener) {
	s.restListener = l
}

// SetMetricsListener hands the metrics HTTP server a pre-bound listener to
// serve instead of binding the configured Metrics.Port. A caller that must
// not name a literal port -- most commonly a test avoiding a fixed-port bind
// race -- binds 127.0.0.1:0 itself, passes the listener here, and reads the
// actual bound address back afterward via MetricsAddr. Call before Start.
func (s *Server) SetMetricsListener(l net.Listener) {
	s.metricsListener = l
}

// ensureSSHClient lazily builds the shared SSH SDK client used by every
// transport (REST/gRPC/QUIC/MCP/unix). It is the tenant-binding SSH service
// (pkg/ssh/tenancy): each request's scope and owner are bound to the
// authenticated caller and served from that caller's tenant partition of the
// "ssh" database, so no request can address another tenant's or another
// user's SSH assets (go-xkms#1230). Key generation and signing are delegated
// to the server's configured crypto backends through an unscoped resolver
// that the service narrows to each partition's tenant, so a remote
// "Backend: tpm2" request mints the key in the TPM, in the caller's tenant
// namespace, and the private key never leaves the device. Returns nil when
// the XKMSService is unavailable (SSH routes are then not mounted).
func (s *Server) ensureSSHClient() sdkssh.Client {
	s.sshOnce.Do(func() {
		if s.xkmsService == nil {
			return
		}
		daos, err := s.daoFactory(sshrecords.DatabaseName)
		if err != nil {
			s.logger.Error("Failed to open the SSH database", slog.Any("error", err))
			return
		}
		client, err := compose.BuildSSHClient(daos, s.xkmsService.LookupBackend, s.xkmsService)
		if err != nil {
			s.logger.Error("Failed to build SSH client", slog.Any("error", err))
			return
		}
		s.sshClient = client
		s.logger.Info("SSH subsystem initialized")
	})
	return s.sshClient
}

// Option customizes server construction. Options are additive and applied
// before subsystem initialization; they can only add capabilities (e.g.
// compose an extra authenticator), never bypass the fail-closed defaults.
type Option func(*Server)

// WithAuthenticatorDecorator wraps the configured authenticator once it has
// been built, before it is published to the transports. The decorator
// receives the resolved authenticator and returns the one to use — typically
// a composite that also accepts a loopback per-launch token (desktop
// standalone). It can only add acceptance paths on top of the configured
// chain; it cannot disable the underlying authenticator.
func WithAuthenticatorDecorator(fn func(auth.Authenticator, DecoratorUsers) auth.Authenticator) Option {
	return func(s *Server) { s.authDecorator = fn }
}

// DecoratorUsers is the go-qrdb user plane an authenticator decorator binds
// its identities to (row authz-claim-roles, #2605): a decorator takes roles
// from the go-qrdb user its token binds to, never from the token itself.
type DecoratorUsers struct {
	// Users is the go-qrdb user client; nil when the server has none.
	Users qrdbtransport.UserClient
	// CallContext derives the context a go-qrdb call runs on from the
	// caller's; nil runs the call on the caller's context.
	CallContext func(context.Context) (context.Context, error)
}

// decoratorUsers returns the go-qrdb user plane handed to the decorator.
func (s *Server) decoratorUsers() DecoratorUsers {
	if s.qrdbClient == nil {
		return DecoratorUsers{}
	}
	return DecoratorUsers{Users: s.qrdbClient.Users(), CallContext: s.serviceCallContext()}
}

// WithExtraModules registers additional qrdb ServiceModules on the embedded
// node's unified server, alongside xkms's own "xkms" module. It is additive:
// the composing binary supplies modules built against its own resolvers (for
// example an admin-surface module mounted on the unified mTLS listener), and
// initEmbeddedQRDBNode appends them into the same qrdbserver.WithModule option
// list it builds for the xkms module. New refuses a nil module, one without a
// name and a name already mounted with a *HostModuleError, before it builds
// the node.
func WithExtraModules(mods ...qrdbserver.ServiceModule) Option {
	return func(s *Server) { s.extraModules = append(s.extraModules, mods...) }
}

// WithAuditLogger makes the host's audit logger the server's one audit sink:
// the embedded node's, the CA's and every service's. The host keeps ownership:
// Shutdown leaves the logger open, and the host closes it afterwards;
// HostNodeConfig.AuditLogger says when after a failed start. A nil logger
// leaves the sink the configuration names.
func WithAuditLogger(logger qrdbsdk.NodeAuditLogger) Option {
	return func(s *Server) { s.hostAuditLogger = logger }
}

// WithBootContext ties server construction to ctx: when ctx is cancelled
// while New is still running (for example while a sealed node waits for an
// operator unseal behind the sealed-window listener), construction stops and
// New returns an error. Once New has returned, ctx no longer affects the
// server; Shutdown stops it as before.
func WithBootContext(ctx context.Context) Option {
	return func(s *Server) { s.bootCtx = ctx }
}

// ErrBootCancelled reports that the boot context set by WithBootContext
// ended server construction during the sealed wait (a shutdown signal
// before an unseal). errors.Is finds it in the error New returns whether or
// not the release that follows succeeded; BootCancelledCleanly tells the
// two apart.
var ErrBootCancelled = errors.New("server: boot cancelled during the sealed wait")

// bootCancelledError is New's error for a construction the boot context
// ended. It wraps ErrBootCancelled and the construction step's own error.
type bootCancelledError struct {
	err error
}

func (e *bootCancelledError) Error() string {
	return fmt.Sprintf("%v: %v", ErrBootCancelled, e.err)
}

func (e *bootCancelledError) Unwrap() []error {
	return []error{ErrBootCancelled, e.err}
}

// BootCancelledCleanly reports whether err is New's error for a
// construction the boot context ended and whose release succeeded: the
// cancelled-boot error itself, with no release (close or flush) error
// joined to it. A caller may treat only that case as a clean shutdown.
func BootCancelledCleanly(err error) bool {
	var cancelled *bootCancelledError
	return errors.As(err, &cancelled) && err == error(cancelled)
}

// releaseOnBootCancel releases what construction built after the boot
// context ended the sealed wait. A clean release returns the cancelled-boot
// error alone; a release error is joined to it, so the caller sees a
// failure and not a clean shutdown.
func releaseOnBootCancel(err error, closeFn func() error) error {
	cancelled := &bootCancelledError{err: err}
	if closeErr := closeFn(); closeErr != nil {
		return errors.Join(cancelled, fmt.Errorf("server: close storage after a cancelled boot: %w", closeErr))
	}
	return cancelled
}

// New creates a new unified server instance from cfg.
//
// New validates cfg before touching the filesystem or any storage backend:
// cfg.Validate() runs first and its failure is returned wrapped in
// ErrServiceInit{Service: "configuration"}. Validate also normalizes cfg in
// place -- defaulting Datastore.Engine to "pebble", Datastore.Mode to
// "standalone", and Cluster.ShardID to 1 when they are unset -- so every
// subsystem New initializes afterward observes the normalized values, not
// the caller's original zero values. An embedded caller that constructs its
// own *config.Config (rather than going through config.Load, which already
// validates) gets exactly the same fail-closed check a YAML-driven daemon
// does; there is no path through New that skips it.
func New(cfg *config.Config, opts ...Option) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, &ErrServiceInit{Service: "configuration", Err: err}
	}

	// Setup logging
	logger := setupLogger(cfg.Logging)

	// Create context with cancellation
	ctx, cancel := context.WithCancel(context.Background())

	s := &Server{
		config:       cfg,
		keyProviders: make(map[string]types.KeyProvider),
		backends:     make(map[string]xkms.Backend),
		logger:       logger,
		ctx:          ctx,
		cancel:       cancel,
		shutdownCh:   make(chan struct{}),
	}

	// Apply construction options before any subsystem initializes.
	for _, opt := range opts {
		opt(s)
	}

	// The host's modules, whichever option brought them, are checked before
	// anything is started.
	if err := checkHostModules(s.extraModules); err != nil {
		cancel()
		return nil, err
	}

	// A boot context cancelled during construction cancels s.ctx, which
	// ends the sealed-window wait; the watch stops when New returns.
	if s.bootCtx != nil {
		stopBootWatch := context.AfterFunc(s.bootCtx, cancel)
		defer stopBootWatch()
	}

	// From here a failed step's cancel also waits for the goroutines
	// construction started (the waits for an offline CA's certificates), so
	// none uses the storage or the audit logger after New has returned.
	cancelCtx := cancel
	cancel = func() {
		cancelCtx()
		s.wg.Wait()
	}

	// A PKCS#11 backend this binary was built without is refused first: the
	// refusal needs only the validated configuration and the build tags, so
	// it comes before node seal resolution and storage initialization (which
	// can wait on an operator's unseal) and before the backend-PIN step
	// (which would ask for a PIN it could not use).
	if err := s.refusePKCS11NotCompiledIn(); err != nil {
		cancel()
		return nil, &ErrServiceInit{Service: "backends", Err: err}
	}
	// So is any other backend the configuration uses that is not compiled in,
	// whichever key names it.
	if err := refuseBackendsNotCompiledIn(cfg); err != nil {
		cancel()
		return nil, &ErrServiceInit{Service: "backends", Err: err}
	}

	// Apply the configured weak-hash policy to pkg/types, after the refusals
	// above: the policy is process-wide, so a refused configuration must not
	// change it for a service already running in this process. This is the
	// composition root: pkg/types refuses the collision-broken digests until
	// something applies a configuration, so a deployment that needs SHA-1/MD5
	// for legacy interop or PKCS#11 conformance gets them only by setting
	// crypto.allow_weak_hashes, and a deployment that says nothing keeps the
	// secure default. In FIPS mode SetAllowWeakHashes ignores the request: the
	// approved-algorithm boundary belongs to the validated module, which the Go
	// toolchain selects (GOFIPS140 at build time, GODEBUG=fips140 at run time),
	// and no configuration file can widen it.
	types.SetAllowWeakHashes(cfg.Crypto.AllowWeakHashes)

	// Same shape for the key-wrap constructions that authenticate nothing.
	// pkg/types refuses RSA_PKCS1_V1_5, AES_CBC_PAD and AES_CBC until this
	// applies a configuration, because C_UnwrapKey takes a caller-supplied
	// blob over every transport and each of them turns it into a decryption
	// oracle. FIPS mode ignores the request on the same terms.
	types.SetAllowLegacyKeyWrap(cfg.Crypto.AllowLegacyKeyWrap)

	// The metrics package collects unless it is told not to. The embedded node
	// serves requests before Start, so the switch goes off here;
	// initializeMetrics turns it on for a server with metrics.enabled.
	if !cfg.Metrics.Enabled {
		metrics.Disable()
	}

	// Log the resulting posture so which algorithms this process will perform is
	// unambiguous in the operator's logs, and name the digests when the operator
	// has opted into the forgeable ones.
	switch {
	case types.FIPSMode():
		logger.Info("FIPS 140-3 mode active; non-approved algorithms are refused",
			slog.Any("refused_hashes", types.WeakHashNames()),
			slog.Any("refused_key_wrap", types.LegacyKeyWrapNames()))
	case types.AllowWeakHashes():
		logger.Warn("crypto.allow_weak_hashes is enabled; collision-broken digests will be used "+
			"for signing, certificates and attestation. Signatures produced over them are forgeable; "+
			"enable this only for legacy interop or PKCS#11 conformance",
			slog.Any("admitted_hashes", types.WeakHashNames()))
	default:
		logger.Info("collision-broken digests are refused (crypto.allow_weak_hashes=false)",
			slog.Any("refused_hashes", types.WeakHashNames()),
			slog.Bool("legacy_key_wrap_available", types.AllowLegacyKeyWrap()))
	}

	// The unauthenticated key-wrap constructions get their own warning: an
	// operator who enabled them has opened a decryption oracle on C_UnwrapKey,
	// which is a different exposure from a forgeable signature.
	if !types.FIPSMode() && types.AllowLegacyKeyWrap() {
		logger.Warn("crypto.allow_legacy_key_wrap is enabled; C_UnwrapKey accepts a caller-supplied "+
			"blob under these mechanisms, so an unwrap success is not evidence the blob came from "+
			"this service",
			slog.Any("admitted_key_wrap", types.LegacyKeyWrapNames()))
	}

	// Decide whether the qrdb node's own barrier encrypts the data plane (the
	// flip), and resolve the auto-unseal material — BEFORE the node is built so
	// the seal strategy can be injected as a node option and a single TPM open
	// is shared with the tpm2 backend. A no-op unless Datastore.Mode=="standalone",
	// the barrier is enabled, and auto-unseal credentials are available.
	if err := s.resolveNodeSeal(); err != nil {
		cancel()
		return nil, &ErrServiceInit{Service: "node seal", Err: err}
	}

	// A Raft transport key on the PKCS#11 token needs the token open before
	// initializeQRDBStorage provisions Raft mTLS; initializeBackends later
	// registers this same open.
	if err := s.openPreNodePKCS11Backend(); err != nil {
		cancel()
		return nil, err
	}

	// Initialize the shared qrdb storage backend (when configured). This must
	// happen before initializeBackends, because per-subdir storage views are
	// key-prefixed views over this single shared backend. With the barrier
	// enabled this is also where Server.New blocks: initEmbeddedQRDBNode
	// builds the node's own seal subsystem and, when it
	// cannot auto-unseal unattended ("passphrase"/"shamir"), serves the
	// sealed-window listener and waits for an operator to complete
	// `qrdb barrier unseal`/`quorum` — go-qrdb's own
	// cmd/qrdbd pattern (initSealSubsystem -> awaitUnseal), driven here
	// entirely through go-qrdb/sdk/go. By the time this call returns, the
	// node's barrier (s.barrier) is unsealed and adopted.
	if err := s.initializeQRDBStorage(); err != nil {
		cancel()
		initErr := &ErrServiceInit{Service: "qrdb storage", Err: err}
		// A boot context that ended the sealed wait is a shutdown, not a
		// boot failure: release what was built and report it distinctly.
		// A boot-completion failure keeps its own path (the node is adopted
		// for the failed-boot listener).
		if _, completion := BootCompletionFailure(initErr); !completion && s.bootCtx != nil && s.bootCtx.Err() != nil {
			return nil, releaseOnBootCancel(initErr, s.closeFailedStart)
		}
		return nil, releaseOnBootFailure(initErr, s.closeFailedStart)
	}

	// abortAfterStorage undoes initializeQRDBStorage and the PKCS#11 open
	// before it when a later start-up step fails. A close error is logged,
	// since the step's own error is the one returned.
	abortAfterStorage := func(step string) {
		cancel()
		s.closePlatformStoreTPM()
		if closeErr := s.closeFailedStart(); closeErr != nil {
			s.logger.Error("failed to close qrdb storage after start-up failure", "step", step, "error", closeErr)
		}
	}

	// Initialize platform store. Runs after the node's barrier is unsealed
	// and adopted above. Builds a sealer from credentials.seal_strategy and skips
	// only for "manual" (nothing stored) and "barrier" (the credential
	// service stores directly in s.barrier instead) -- see initializePlatformStore.
	if err := s.initializePlatformStore(); err != nil {
		abortAfterStorage("platform store")
		return nil, &ErrServiceInit{Service: "platform store", Err: err}
	}

	// Initialize credential service. Moved here (before initializeBackends)
	// so the PKCS#11/RNG-PKCS#11/AWS/Azure/Vault backend credentials below
	// can resolve through it via credential:// references, the same way
	// go-qrdb's own daemon resolves credentials only after its seal
	// subsystem is unsealed.
	if err := s.initializeCredentialService(); err != nil {
		abortAfterStorage("credential service")
		return nil, &ErrServiceInit{Service: "credential service", Err: err}
	}

	// Resolve every secret-bearing config field's credential:// (and future
	// scheme) reference in one pass, now that the credential service exists
	// to back it -- including the five backend-credential fields
	// initializeBackends is about to read (PKCS#11 PIN, RNG PKCS#11 PIN, AWS
	// KMS secret key, Azure Key Vault client secret, Vault token), which
	// could not resolve here before this reorder. See resolveConfigSecrets
	// for what this does and does not cover.
	// The backend PIN policy checks that need no secret run first (#2262):
	// a refused strategy never waits on a PIN reference resolution cannot
	// serve. An interrupted TPM custody migration of the PIN is completed
	// before, so resolution finds credential://name.
	if err := s.recoverBackendPINCustody(s.ctx); err != nil {
		abortAfterStorage("backend PIN custody recovery")
		return nil, &ErrServiceInit{Service: "backend PIN custody recovery", Err: err}
	}
	if err := s.backendPINPolicyPreflight(); err != nil {
		abortAfterStorage("backend PIN strategy")
		return nil, &ErrServiceInit{Service: "backend PIN strategy", Err: err}
	}
	if err := s.resolveConfigSecrets(); err != nil {
		abortAfterStorage("config secret resolution")
		return nil, &ErrServiceInit{Service: "config secret resolution", Err: err}
	}

	// Resolve the backend PIN strategy (#2262) beside the secret registry:
	// a refused resolution stops start-up (fail closed).
	if err := s.resolveBackendPIN(); err != nil {
		abortAfterStorage("backend PIN strategy")
		return nil, &ErrServiceInit{Service: "backend PIN strategy", Err: err}
	}

	// Initialize backends
	if err := s.initializeBackends(); err != nil {
		abortAfterStorage("backends")
		return nil, &ErrServiceInit{Service: "backends", Err: err}
	}

	// Initialize keystore with default backend
	if err := s.initializeKeyStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "keystore", Err: err}
	}

	// Initialize the session-token issuer (JWT signing key in the default
	// backend + refresh-token store). Must precede authentication so the JWT
	// authenticator can fall back to the issuer's public key, and precede the
	// WebAuthn service so ceremony completion mints real tokens.
	if err := s.initializeTokenIssuer(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "token issuer", Err: err}
	}

	// Initialize authentication
	if err := s.initializeAuthentication(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "authentication", Err: err}
	}

	// Initialize audit logger. Must precede the WebAuthn service, which
	// audits logins with a possibly cloned credential.
	if err := s.initializeAuditLogger(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "audit logger", Err: err}
	}

	// Initialize the shared WebAuthn relying-party service (when enabled). This
	// single instance is wired into both the XKMSService (SDK ceremony) and the
	// REST server (browser ceremony) so sessions and credentials live in one
	// place.
	if err := s.initializeWebAuthnService(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "webauthn service", Err: err}
	}

	// Initialize authorization
	if err := s.initializeAuthorization(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "authorization", Err: err}
	}

	// Initialize PIN manager
	if err := s.initializePINManager(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "PIN manager", Err: err}
	}

	// Initialize password store
	if err := s.initializePasswordStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "password store", Err: err}
	}

	// Initialize the PKCS#11 remote-state store
	if err := s.initializePKCS11StateStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "pkcs11 state store", Err: err}
	}

	// Initialize the AEAD nonce guard's persistent backing, so a caller
	// claim survives a restart (go-xkms#1201).
	if err := s.initializeAEADNonceStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "AEAD nonce guard store", Err: err}
	}

	// Initialize the key-version record store
	if err := s.initializeKeyVersionStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "key version store", Err: err}
	}

	// Initialize the persisted trust-root store
	if err := s.initializeTrustRootStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "trust root store", Err: err}
	}

	// Initialize the paired-device registry behind the device:* verbs
	if err := s.initializeDeviceRegistry(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "device registry", Err: err}
	}

	// Initialize the key-policy record store
	if err := s.initializeKeyPolicyStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "key policy store", Err: err}
	}

	// Initialize the crypto-agility policy store
	if err := s.initializeCryptoPolicyStore(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "crypto policy store", Err: err}
	}

	// Build the attestation Verifier's tenant-scoped store and Appraiser;
	// the XKMSService composition below wires it.
	attestationAppraiser, err := s.buildAttestationAppraiser(s.ownService)
	if err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "attestation appraiser", Err: err}
	}

	// Initialize the TPM policy service
	if err := s.initTPMPolicyService(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "tpm policy service", Err: err}
	}

	// Initialize external key escrow agents (optional)
	if err := s.initializeEscrow(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "escrow", Err: err, Sentinel: ErrEscrowRegistryFailed}
	}

	// Initialize health checker
	if err := s.initializeHealth(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "health checker", Err: err}
	}

	// Initialize CA from config (optional)
	if err := s.initializeCA(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "CA", Err: err}
	}
	// The CA's TPM endorsement intermediate, once the CA is loaded, is the
	// one the attestation appraiser classes EKs under as platform-rooted.
	if err := s.setEndorsementIntermediate(attestationAppraiser); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "attestation appraiser", Err: err}
	}

	// Initialize hardware auth-factor registry (PIV, PKCS#11, FIDO2, mTLS)
	if err := s.initializeFactorRegistry(); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "factor registry", Err: err}
	}

	// Run qrdb's canonical first-boot: the system tenant, the built-in roles,
	// the administrator and the administrator's certificate, exactly as qrdbd
	// and quicbaasd create them.
	//
	// It runs HERE, after initializeCA, because the administrator's certificate
	// is issued by the CA. Bootstrapping earlier — while the embedded node was
	// being built — created the administrator before any CA existed, leaving an
	// identity with no bound certificate that nobody could authenticate as.
	//
	// It is idempotent, so every start and every node of a cluster runs it, and
	// it is fatal: a daemon whose bootstrap did not happen surfaces later as an
	// unexplained authentication failure rather than as the missing bootstrap.
	if err := s.provisionTenantCAKeysThenFirstBoot(ctx); err != nil {
		cancel()
		s.closeBackends()
		return nil, &ErrServiceInit{Service: "first-boot", Err: err}
	}

	// Wire all subsystems into the server's own XKMSService so it implements
	// the full embedded.XKMSServicer interface for in-process SDK access
	// (through the singleton, when the server installed it there). The
	// service is also captured on the server so the transport constructors
	// receive it via dependency injection.
	if svc := s.ownService; svc != nil {
		// The store-backed features publish through the same compose path an
		// embedding host's module uses. The tenant password manager is built
		// before the service is published so the REST surface (which reads
		// s.passwordManager) never observes it half-composed.
		stores := s.composedStores()

		s.wireServiceAuthorization(svc)
		// Those decisions are audited on the transports' sink.
		svc.SetAuditLogger(s.auditLogger)
		// Tenant-scoped client certificates the CA signs carry their
		// tenant as a SPIFFE SAN in the deployment's trust domain, the
		// form qrdb's certificate-to-tenant rule reads (go-xkms#1240).
		svc.SetSPIFFETrustDomain(s.TrustDomain())
		stores.Wire(svc)
		// Published under the lock, and only once the stores, the key-use
		// policy store and audit sink among them, are wired: with the
		// unified API server enabled the embedded node serves module RPCs
		// concurrently with this composition, and the module resolver reads
		// the reference through XKMSService. A request that reached the
		// service before its key policies were wired could be admitted
		// unchecked.
		s.mu.Lock()
		s.xkmsService = svc
		s.mu.Unlock()
		if s.tokenIssuer != nil {
			// So DisableUser/DeleteUser can revoke every refresh-token
			// session an affected account holds the moment the lifecycle
			// change lands, rather than only at its next refresh attempt
			// (go-xkms#1297).
			svc.SetTokenIssuer(s.tokenIssuer)
		}
		if s.webauthnService != nil {
			svc.SetWebAuthn(s.webauthnService)
		}
		if s.webauthnTenants != nil {
			svc.SetWebAuthnTenants(s.webauthnTenants)
		}
		if s.passwordStore != nil && s.qrdbClient != nil {
			svc.SetUserClients(s.qrdbClient.Users(), s.qrdbClient.Roles())
			svc.SetCeremonyUsers(s.ceremonyUsers())
			if node := s.qrdbNode; node != nil {
				svc.SetFirstAdminUsers(nodeFirstAdminUsers(node))
			}
		}
		if s.pkcs11StateStore != nil {
			svc.SetPKCS11StateStore(s.pkcs11StateStore)
		}
		if s.escrowRegistry != nil {
			svc.SetEscrowRegistry(s.escrowRegistry)
		}
		s.wirePeerEvidenceCollector(svc)
		s.wireDEKStatus(svc)
		svc.SetTenantCAKeys(s.TenantCAKeys())
		s.bindKeyWrap(svc)
		// Wire leader-endpoint resolution for not-leader redirects. Only
		// attach the live qrdb cluster client when clustering is enabled; a
		// standalone node leaves it nil and has no redirect target. The shard
		// comes from operator cluster config.
		if s.qrdbClient != nil && s.config.Cluster.Enabled {
			svc.SetClusterClient(&clusterClientAdapter{
				cluster:     s.qrdbClient.Cluster(),
				callContext: s.systemServiceContext(),
			}, s.config.Cluster.ShardID)
		} else {
			svc.SetClusterClient(nil, s.config.Cluster.ShardID)
		}
		if s.tenantService != nil {
			svc.SetTenantService(s.tenantService)
		}
		// The credential strategy status reports the backend PIN strategy
		// (#2262).
		svc.SetBackendPINStrategy(s.BackendPINStrategy)
		// The enrollment-invitation store (go-xkms#1294 part B) is built and
		// wired through composedStores()/compose.Stores.Wire above, the same
		// one construction path (pkg/compose.BuildInviteStore) an embedding
		// host takes — see composedStores' doc comment. Only the operator
		// TTL/link config, which is not a store, is wired here.
		if s.config.Invite != nil {
			inviteCfg, inviteErr := xkmsInviteConfigFromOperator(s.config.Invite)
			if inviteErr != nil {
				cancel()
				s.closeBackends()
				return nil, inviteErr
			}
			svc.SetInviteConfig(inviteCfg)
		}
		// The attestation Verifier (endorsements, reference values,
		// appraise), built with the other record stores above, so a
		// normally started xkmsd serves it.
		svc.SetAttestationAppraiser(attestationAppraiser)
		// Wire the hardware-attestation trust anchors. Without them,
		// attestation-gated CSR signing fails closed, so a broken anchor
		// configuration is fatal at startup rather than silently permissive.
		if s.config.Attestation != nil {
			var roots truststore.PurposeLister
			if s.trustRoots != nil {
				roots = s.trustRoots
			}
			verifiers, attErr := s.config.Attestation.Verifiers(roots)
			if attErr != nil {
				cancel()
				s.closeBackends()
				return nil, attErr
			}
			if s.trustRoots != nil {
				// A store-backed format with no roots stays registered and refuses attestations until a root is imported.
				for format, verifier := range verifiers {
					if verifier != nil && verifier.TrustAnchorCount() == 0 {
						s.logger.Warn("Attestation format has no trusted roots; its attestations are refused", "format", format)
					}
				}
			}
			if attErr := svc.SetAttestationVerifiers(verifiers); attErr != nil {
				cancel()
				s.closeBackends()
				return nil, attErr
			}
			s.logger.Info("Hardware attestation trust anchors wired",
				"formats", svc.AttestationFormats())
		}
	}

	return s, nil
}

// passkeyRelyingParty is the WebAuthn relying party ID the password vault's
// passkey factors are created for: the configured webauthn.rp_id, the
// domain the web console is served from. Without one, passkey factors are
// unavailable (staticpw.ErrVaultPasskeyUnavailable).
func (s *Server) passkeyRelyingParty() string {
	if s.config == nil || s.config.WebAuthn == nil {
		return ""
	}
	return s.config.WebAuthn.RPID
}

// composedStores assembles xkmsd's store-backed features for
// compose.Stores.Wire -- the publish step an embedding host's module runs
// too. xkmsd builds each store at its own point of the start-up sequence;
// the per-tenant password manager, which needs both the password store and
// the node's tenant store resolver, is built here, once both exist, and kept
// on the server so the REST surface routes through the same instance. The
// enrollment-invitation store (go-xkms#1294 part B) needs only storage, so
// it is built here too, through compose.BuildInviteStore(s.createStorage)
// — the one construction path an embedding host's module also takes, never
// a separate block wiring a server-local type.
func (s *Server) composedStores() *compose.Stores {
	if s.passwordStore != nil && s.tenantStores != nil {
		manager, err := compose.BuildTenantPasswordManager(s.tenantStores, s.passwordStore, s.passkeyRelyingParty())
		if err != nil {
			s.logger.Warn("Per-tenant password routing is off", "error", err)
		} else {
			s.passwordManager = manager
		}
	}
	s.buildOIDCCredentials()
	s.mu.RLock()
	devices := s.deviceRegistry
	s.mu.RUnlock()
	stores := &compose.Stores{
		PasswordStore:   s.passwordStore,
		PasswordManager: s.passwordManager,
		PIN:             s.pinManager,
		PlatformStore:   s.platformStore,
		Credentials:     s.credentialService,
		CA:              s.ca,
		TPMPolicies:     s.tpmPolicies,
		KeyVersions:     s.keyVersions,
		TrustRoots:      s.trustRoots,
		Devices:         devices,
		KeyPolicies:     s.keyPolicies,
		KeyUseAudit:     s.auditLogger,
		CryptoPolicies:  s.cryptoPolicies,
		OIDCCredentials: s.oidcCredentials,
	}
	if invite, err := compose.BuildInviteStore(s.createStorage); err != nil {
		s.logger.Warn("Invite store is off", "error", err)
	} else {
		stores.Invite = invite
	}
	return stores
}

// setupLogger configures the logger based on config
func setupLogger(cfg config.LoggingConfig) *slog.Logger {
	// Parse log level
	var level slog.Level
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	// Create handler options
	opts := &slog.HandlerOptions{
		Level: level,
	}

	// Create handler based on format
	var handler slog.Handler
	switch cfg.Format {
	case "json":
		handler = slog.NewJSONHandler(os.Stdout, opts)
	case "text", "console":
		handler = slog.NewTextHandler(os.Stdout, opts)
	default:
		handler = slog.NewJSONHandler(os.Stdout, opts)
	}

	return slog.New(handler)
}

// getBuildVersion retrieves the version from build information
func getBuildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}

	// Try to get version from VCS (git tag)
	for _, setting := range info.Settings {
		if setting.Key == "vcs.version" {
			if setting.Value != "" && setting.Value != "devel" {
				return setting.Value
			}
		}
		if setting.Key == "vcs.revision" {
			// Get short commit hash (first 7 chars)
			if len(setting.Value) >= 7 {
				return setting.Value[:7]
			}
			return setting.Value
		}
	}

	// Try module version
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}

	return "dev"
}

// initializeBackends creates and initializes all enabled backends
func (s *Server) initializeBackends() error {
	s.logger.Info("Initializing backends...")

	// Initialize Software backend (unified asymmetric + symmetric with import/export support)
	if s.config.Backends.Software != nil && s.config.Backends.Software.Enabled {
		keyStorage, err := s.createStorageAt(s.config.Backends.Software.Path)
		if err != nil {
			return &ErrStorageCreate{Resource: "software key storage", Err: err}
		}

		softwareBackend, err := software.NewBackend(&software.Config{
			KeyStorage: keyStorage,
		})
		if err != nil {
			return &ErrBackendCreate{Backend: "software", Err: err}
		}

		s.keyProviders["software"] = softwareBackend
		s.logger.Info("Software backend initialized", "backend", "software", "path", s.config.Backends.Software.Path)
	}

	// Initialize PKCS8 backend (software keys)
	if s.config.Backends.PKCS8 != nil && s.config.Backends.PKCS8.Enabled {
		keyStorage, err := s.createStorageAt(s.config.Backends.PKCS8.Path)
		if err != nil {
			return &ErrStorageCreate{Resource: "PKCS8 key storage", Err: err}
		}

		pkcs8Backend, err := pkcs8.NewBackend(&pkcs8.Config{
			KeyStorage: keyStorage,
			// Encryption-at-rest is provided by the storage layer (the node
			// barrier's sealed KV), not a per-key password; permit plaintext DER
			// exactly when the node seal is engaged or the operator runs
			// insecure. See allowNodeLocalPlaintextKeys.
			AllowPlaintextKeys: s.allowNodeLocalPlaintextKeys(),
		})
		if err != nil {
			return &ErrBackendCreate{Backend: "PKCS8", Err: err}
		}

		s.keyProviders["pkcs8"] = pkcs8Backend
		s.logger.Info("PKCS8 backend initialized",
			"backend", "pkcs8",
			"path", s.config.Backends.PKCS8.Path,
			"allow_plaintext_keys", s.allowNodeLocalPlaintextKeys(),
			"node_seal", s.nodeSealEnabled)
	}

	// Initialize other backends based on build tags
	// Each backend has separate files with build tags that automatically
	// compile the real implementation or a stub based on build flags

	if err := s.initTPM2Backend(); err != nil {
		return &ErrBackendInit{Backend: "TPM2", Err: err}
	}

	// With a backend PIN strategy (#2262) the PKCS#11 backend starts here,
	// after unseal, with the held PIN (manual waits for UnsealBackendPIN).
	if s.backendPIN != nil {
		if err := s.startPKCS11AfterUnseal(); err != nil {
			return err
		}
	} else if err := s.initPKCS11Backend(); err != nil {
		return &ErrBackendInit{Backend: "PKCS#11", Err: err}
	}

	if err := s.initAWSKMSBackend(); err != nil {
		return &ErrBackendInit{Backend: "AWS KMS", Err: err}
	}

	if err := s.initGCPKMSBackend(); err != nil {
		return &ErrBackendInit{Backend: "GCP KMS", Err: err}
	}

	if err := s.initAzureKVBackend(); err != nil {
		return &ErrBackendInit{Backend: "Azure Key Vault", Err: err}
	}

	if err := s.initVaultBackend(); err != nil {
		return &ErrBackendInit{Backend: "Vault", Err: err}
	}

	if err := s.initPhoneBackend(); err != nil {
		return &ErrBackendInit{Backend: "phone", Err: err}
	}

	if err := s.initIMXEdgeLockBackend(); err != nil {
		return &ErrBackendInit{Backend: "i.MX EdgeLock", Err: err}
	}

	// FROST initializes last: backends.frost.secret_backend names one of the
	// backends initialized above, and that types.KeyProvider must already be
	// registered in s.keyProviders for the FrostBackend to hold each
	// participant's secret share through it.
	if err := s.initFrostBackend(); err != nil {
		return &ErrBackendInit{Backend: "FROST", Err: err}
	}

	if len(s.keyProviders) == 0 {
		return ErrNoBackendsInitialized
	}

	return nil
}

// initializeKeyStore creates keystores for all backends
func (s *Server) initializeKeyStore() error {
	// Create certificate storage (shared across all keystores)
	certStorage, err := s.createStorage("certs")
	if err != nil {
		return &ErrStorageCreate{Resource: "certificate storage", Err: err}
	}

	// Create a keystore for each backend
	for name, backend := range s.keyProviders {
		keystore, err := xkms.New(&xkms.BackendConfig{
			Backend:     backend,
			CertStorage: certStorage,
		})
		if err != nil {
			return &ErrKeystoreCreate{Backend: name, Err: err}
		}

		s.backends[name] = keystore
		s.logger.Info("KeyStore initialized", "backend", name)
	}

	if len(s.backends) == 0 {
		return ErrNoKeystoresInitialized
	}

	// A configured default that did not load (its hardware is absent or its
	// keystore failed) stops startup: substituting another backend would put
	// every key created without an explicit backend in that store, such as
	// software.
	configuredDefault := string(s.config.Default)
	if configuredDefault != "" {
		if _, ok := s.backends[configuredDefault]; !ok {
			return fmt.Errorf("%w: %s", xkms.ErrDefaultBackendNotFound, configuredDefault)
		}
	}

	// With no default configured, pick one by the one shared rule, so the
	// same configuration resolves to the same store on every start. Ranging
	// s.backends to take "the first" entry read Go's randomized map iteration
	// order, so a config with no default_backend selected a different store
	// on each start, and nothing said so (#171).
	defaultBackend := xkms.ResolveDefaultBackend(configuredDefault, s.backends)
	s.defaultBackendName = defaultBackend

	// Build the server's own xkms service over its keystores. New() wires
	// every subsystem into it and injects it into every transport
	// constructor. It becomes the process-wide service (for embedded SDK
	// access) only when no other module installed one first; when one is
	// installed the server serves its own beside it and never wires into,
	// releases or closes the other module's.
	serviceConfig := &xkms.ServiceConfig{
		Backends:       s.backends,
		DefaultBackend: defaultBackend,
	}
	svc, err := xkms.NewService(serviceConfig)
	if err != nil {
		return &ErrServiceInit{Service: "xkms service", Err: err}
	}
	s.ownService = svc
	if xkms.Install(svc) {
		s.initializedService = svc
	}

	s.logger.Info("xKMS service initialized",
		"default_backend", defaultBackend,
		"backends", len(s.backends))

	return nil
}

// initializeAuthentication sets up the authentication subsystem.
//
// Authenticator selection is fail-closed and has no unauthenticated mode:
// auth.enabled=false and auth.type "none"/"noop"/"" are refused with
// ErrAuthenticationDisabled. Every other outcome that cannot produce a real
// authenticator (an unrecognized auth.type, a broken JWT key, a composite
// chain with nothing to derive) is likewise a fatal startup error.
func (s *Server) initializeAuthentication() error {
	if err := s.buildAuthenticator(); err != nil {
		return err
	}
	// Apply an authenticator decorator (e.g. desktop loopback-token composite)
	// before publishing. Decorators add acceptance paths on top of the
	// configured authenticator; they never replace it with a weaker one.
	if s.authDecorator != nil {
		s.authenticator = s.authDecorator(s.authenticator, s.decoratorUsers())
		s.logger.Info("Authenticator decorated", slog.String("name", s.authenticator.Name()))
	}
	// Publish on every success path. buildAuthenticator assigns s.authenticator
	// from several branches, so publishing here rather than at each assignment
	// keeps the holder and the concrete authenticator from drifting apart.
	s.publishAuthenticator()
	return nil
}

// publishAuthenticator makes the authenticator now in force the one every
// transport uses, including listeners that were constructed earlier. The
// holder is created on first use so it exists before any transport is built,
// whatever order a caller initializes the server in.
func (s *Server) publishAuthenticator() {
	if s.liveAuthenticator == nil {
		s.liveAuthenticator = auth.NewLiveAuthenticator(s.authenticator)
		return
	}
	s.liveAuthenticator.Store(s.authenticator)
}

// buildAuthenticator resolves the configured authenticator into
// s.authenticator. Callers go through initializeAuthentication, which also
// publishes the result to the running transports.
func (s *Server) buildAuthenticator() error {
	s.logger.Info("Initializing authentication...")

	// Build WebAuthn config if enabled (do this first as WebAuthn can work
	// independently of the general auth system - it IS a form of
	// authentication). rest.WebAuthnConfigFromXKMS is the conversion path
	// shared with a host's self-built WebAuthn surface (pkg/apimodule
	// WithWebAuthnConfig), so xkmsd and a host apply the identical defaults
	// (display name falls back to the RP identifier; a single HTTPS origin
	// is derived from the RP identifier when neither is configured).
	if s.config.WebAuthn != nil && s.config.WebAuthn.Enabled {
		s.webauthnConfig = rest.WebAuthnConfigFromXKMS(s.config.WebAuthn)
		s.logger.Info("WebAuthn configured",
			"rp_id", s.config.WebAuthn.RPID,
			"rp_display_name", s.webauthnConfig.RPDisplayName)
	}

	// There is no unauthenticated mode: the qrdb authentication chain and
	// every transport verify through this authenticator, so a configuration
	// that disables authentication is refused rather than served anonymously.
	if !s.config.Auth.Enabled {
		return &ErrAuthenticationDisabled{Type: s.config.Auth.Type}
	}

	// Determine the required authenticator based on config type
	var requiredAuth auth.Authenticator
	switch strings.ToLower(strings.TrimSpace(s.config.Auth.Type)) {
	case "none", "noop", "":
		return &ErrAuthenticationDisabled{Type: s.config.Auth.Type}

	case "jwt":
		// JWT authenticator requires a public key
		if s.config.Auth.JWT == nil || s.config.Auth.JWT.PublicKeyFile == "" {
			return ErrJWTPublicKeyRequired
		}
		jwtAuth, err := s.createJWTAuthenticator()
		if err != nil {
			return &ErrServiceInit{Service: "JWT authenticator", Err: err}
		}
		requiredAuth = jwtAuth
		s.logger.Info("JWT authentication configured",
			"issuer", s.config.Auth.JWT.Issuer)

	case "mtls":
		// mTLS authentication uses client certificates
		if !s.config.TLS.Enabled {
			return ErrMTLSRequiresTLS
		}
		mtlsConfig := &auth.MTLSConfig{TrustDomain: s.TrustDomain()}
		if us := s.mtlsUserStore(); us != nil {
			mtlsConfig.UserStore = us
		}
		mtlsAuth := auth.NewMTLSAuthenticator(mtlsConfig)
		requiredAuth = mtlsAuth
		s.logger.Info("mTLS authentication configured")

	case "composite":
		compositeAuth, err := s.createCompositeAuthenticator()
		if err != nil {
			return err
		}
		requiredAuth = compositeAuth

	case "adaptive":
		// Adaptive mode (anonymous until the first user exists) was removed:
		// first boot provisions the administrator and their mTLS credential
		// at startup, so there is no pre-credential window for it to bridge
		// and no reason to ever serve anonymously. Fail with the replacement
		// spelled out rather than silently mapping to a different behavior.
		return &ErrAdaptiveRemoved{}

	default:
		// Fail closed: an unrecognized auth.type is almost always a typo, and
		// admitting every request because of one would be the worst possible
		// outcome.
		return &ErrUnknownAuthType{Type: s.config.Auth.Type}
	}

	// Every branch above either assigns requiredAuth or returns an
	// error, so a nil authenticator here would be a programming error rather
	// than a configuration one. Fail closed instead of admitting all requests.
	if requiredAuth == nil {
		return &ErrUnknownAuthType{Type: s.config.Auth.Type}
	}
	s.authenticator = requiredAuth

	return nil
}

// createCompositeAuthenticator builds a CompositeAuthenticator from the
// configured composite authentication methods.
//
// When no methods are configured, the chain is DERIVED from the deployment's
// session vehicles — the exact set every login ceremony resolves to:
//
//   - jwt: the JWT pairs the WebAuthn (FIDO2) and PIV login ceremonies mint;
//     included when a verification key exists (operator public-key file or
//     the built-in token issuer's signing key).
//   - mtls: cert-based enrollment is the stack's bootstrap plane — the
//     first-boot administrator's ONLY credential is the SPKI-bound
//     certificate; included whenever TLS is enabled.
//
// An empty derivation (no TLS, no JWT key) fails closed: there is nothing a
// caller could authenticate with, and the server has no unauthenticated
// mode to fall back to.
func (s *Server) createCompositeAuthenticator() (auth.Authenticator, error) {
	if s.config.Auth.Composite == nil || len(s.config.Auth.Composite.Methods) == 0 {
		return s.deriveCompositeAuthenticator()
	}

	authenticators := make([]auth.Authenticator, 0, len(s.config.Auth.Composite.Methods))

	// compositeMethodFactory maps method names to factory functions for O(1) dispatch.
	type methodFactory func() (auth.Authenticator, error)
	compositeMethodFactory := map[string]methodFactory{
		"jwt": func() (auth.Authenticator, error) {
			if s.config.Auth.JWT == nil || s.config.Auth.JWT.PublicKeyFile == "" {
				return nil, ErrCompositeJWTRequired
			}
			return s.createJWTAuthenticator()
		},
		"mtls": func() (auth.Authenticator, error) {
			if !s.config.TLS.Enabled {
				return nil, ErrCompositeMTLSRequiresTLS
			}
			mtlsConfig := &auth.MTLSConfig{TrustDomain: s.TrustDomain()}
			if us := s.mtlsUserStore(); us != nil {
				mtlsConfig.UserStore = us
			}
			return auth.NewMTLSAuthenticator(mtlsConfig), nil
		},
	}

	for _, method := range s.config.Auth.Composite.Methods {
		factory, ok := compositeMethodFactory[method]
		if !ok {
			return nil, &ErrCompositeMethodCreate{Method: method, Err: ErrUnknownCompositeMethod}
		}
		authenticator, err := factory()
		if err != nil {
			return nil, &ErrCompositeMethodCreate{Method: method, Err: err}
		}
		authenticators = append(authenticators, authenticator)
	}

	compositeAuth, err := auth.NewCompositeAuthenticator(authenticators...)
	if err != nil {
		return nil, &ErrServiceInit{Service: "composite authenticator", Err: err}
	}

	s.logger.Info("Composite authentication configured", "methods", s.config.Auth.Composite.Methods)
	return compositeAuth, nil
}

// deriveCompositeAuthenticator builds the session-vehicle chain (jwt + mtls)
// from what the deployment actually provides. See
// createCompositeAuthenticator for the derivation contract.
func (s *Server) deriveCompositeAuthenticator() (auth.Authenticator, error) {
	var chain []auth.Authenticator
	derived := make([]string, 0, 2)

	hasKeyFile := s.config.Auth.JWT != nil && s.config.Auth.JWT.PublicKeyFile != ""
	if hasKeyFile || s.tokenIssuer != nil {
		jwtAuth, err := s.createJWTAuthenticator()
		if err != nil {
			return nil, &ErrServiceInit{Service: "JWT authenticator for composite chain", Err: err}
		}
		chain = append(chain, jwtAuth)
		derived = append(derived, "jwt")
	}
	if s.config.TLS.Enabled {
		mtlsConfig := &auth.MTLSConfig{TrustDomain: s.TrustDomain()}
		if us := s.mtlsUserStore(); us != nil {
			mtlsConfig.UserStore = us
		}
		chain = append(chain, auth.NewMTLSAuthenticator(mtlsConfig))
		derived = append(derived, "mtls")
	}
	if len(chain) == 0 {
		return nil, ErrCompositeMethodsRequired
	}
	if len(chain) == 1 {
		// A single-vehicle deployment keeps the concrete authenticator (and
		// its informative Name) rather than a one-element composite wrapper.
		s.logger.Info("Composite authentication configured", "methods", derived, "derived", true)
		return chain[0], nil
	}

	compositeAuth, err := auth.NewCompositeAuthenticator(chain...)
	if err != nil {
		return nil, &ErrServiceInit{Service: "composite authenticator", Err: err}
	}
	s.logger.Info("Composite authentication configured", "methods", derived, "derived", true)
	return compositeAuth, nil
}

// initializeWebAuthnService builds the single WebAuthn relying-party service
// shared between the REST browser ceremony and the SDK ceremony. It is a no-op
// when WebAuthn is not enabled (webauthnConfig is nil).
//
// Users live on the qrdb identity plane and credentials are DAO entities
// built from the datastore's DAO factory, in every datastore mode, through
// rest.BuildWebAuthnService -- the construction path shared with a host's
// self-built WebAuthn surface (pkg/api/rest NewHostServer / pkg/apimodule),
// so xkmsd and a host configure WebAuthn identically. Sessions are always
// ephemeral and live in memory.
func (s *Server) initializeWebAuthnService() error {
	if s.webauthnConfig == nil {
		return nil
	}
	ds := s.datastore.Load()
	if ds == nil {
		return &ErrServiceInit{Service: "webauthn service", Err: ErrWebAuthnNoDatastore}
	}

	s.logger.Info("Initializing WebAuthn service...")

	svc, err := rest.BuildWebAuthnService(rest.WebAuthnServiceParams{
		Config:      s.webauthnConfig,
		QRDBClient:  ds.Client(),
		DAOFactory:  ds.DAOFactory(),
		TenantID:    webAuthnSystemTenant,
		CallContext: s.serviceCallContext(),
		TokenIssuer: s.tokenIssuer,
		Logger:      s.logger,
		AuditLogger: s.auditLogger,
	})
	if err != nil {
		return &ErrServiceInit{Service: "webauthn service", Err: err}
	}
	s.webauthnService = svc
	// Tenant-aware login (go-xkms#2319): every known tenant gets its own
	// relying party, built on first use; the tenant lookup reads the
	// composed XKMSService, so a login before composition (or with no
	// tenant directory, as in remote datastore mode) fails closed.
	router, err := rest.BuildWebAuthnTenantRouter(rest.WebAuthnTenantRouterParams{
		Service: rest.WebAuthnServiceParams{
			Config:      s.webauthnConfig,
			QRDBClient:  ds.Client(),
			DAOFactory:  ds.DAOFactory(),
			TenantID:    webAuthnSystemTenant,
			TokenIssuer: s.tokenIssuer,
			Logger:      s.logger,
			AuditLogger: s.auditLogger,
		},
		System: svc,
		TenantExists: func(ctx context.Context, tenantID string) (bool, error) {
			x := s.XKMSService()
			if x == nil {
				return false, xkms.ErrTenantServiceNotConfigured
			}
			return x.WebAuthnTenantExists(ctx, tenantID)
		},
		TenantUsers:       s.ceremonyUsers(),
		TenantCredentials: s.tenantCredentialFactory,
	})
	if err != nil {
		return &ErrServiceInit{Service: "webauthn tenant router", Err: err}
	}
	s.webauthnTenants = router
	s.logger.Info("WebAuthn service initialized", "rp_id", s.webauthnConfig.RPID)
	return nil
}

// serviceCallContext binds WebAuthn and token-store calls to the embedded node's service principal.
func (s *Server) serviceCallContext() webauthn.CallContext {
	if s.qrdbNode == nil {
		return nil
	}
	return s.qrdbNode.ServiceContext
}

// refreshStoreCallContext binds refresh-record calls to the system storage
// context, whatever tenant the request targets; nil without an embedded node.
func (s *Server) refreshStoreCallContext() rest.CallContextFunc {
	if s.qrdbNode == nil {
		return nil
	}
	return rest.CallContextFunc(s.systemServiceContext())
}

// refreshUserCallContext binds a refresh's user re-check to the refresh
// token's tenant, never the request's, on the embedded node's service
// context. Without an embedded node there is no binder and nil is returned:
// on a remote go-qrdb refresh is refused (initializeTokenIssuer).
func (s *Server) refreshUserCallContext() func(context.Context, string) (context.Context, error) {
	if s.qrdbNode == nil {
		return nil
	}
	bind := s.qrdbNode.ServiceContext
	return func(ctx context.Context, tenantID string) (context.Context, error) {
		return bind(qrdbsdk.ContextWithTenant(ctx, tenantID))
	}
}

// tenantCredentialFactory returns the DAO factory over a tenant's own store
// behind its tenant barrier, which the tenant's relying party stores its
// credentials in (go-xkms#2319). Without a tenant store resolver no tenant
// relying party is built.
func (s *Server) tenantCredentialFactory(tenantID string) (*qrdbsdk.DAOFactory, error) {
	stores := s.tenantStores
	if stores == nil {
		return nil, ErrWebAuthnNoTenantStores
	}
	kv, err := stores.Resolve(context.Background(), tenantID)
	if err != nil {
		return nil, err
	}
	return qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv }), nil
}

// initializeAuthorization sets up the authorization subsystem. All transports
// (REST, gRPC, QUIC, MCP) authorize through the single qrdb-backed Authorizer —
// the canonical role/permission engine. When RBAC is disabled the Authorizer is
// left nil and the gate stays open, which is the configured intent.
//
// RBAC enabled without a hosted qrdb identity plane (a non-qrdb storage backend)
// also leaves the Authorizer nil, which would silently degrade every transport
// to allow-all. That combination is refused before startup reaches here:
// Config.ComplianceGaps reports it and cmd/xkmsd aborts, with no override. The
// warning below therefore only fires for an embedded or test caller that
// constructs this package directly.
func (s *Server) initializeAuthorization() error {
	s.logger.Info("Initializing authorization...")

	if s.config.Auth.EnableRBAC && s.qrdbClient != nil {
		// The node's composed authorizer decides on the caller's full
		// go-qrdb identity (ScopePermissions, RoleBindings); the SDK RBAC
		// client's projection drops them. It stays the permission lister.
		var node qrdbsdk.Authorizer
		if s.qrdbNode != nil {
			if na := s.qrdbNode.Authorizer(); na != nil {
				node = na
			}
		}
		s.rbacAuthorizer = newNodeAuthorizer(s.qrdbClient.RBAC(), node)
		s.logger.Info("RBAC authorization enabled (qrdb-backed)")
	} else {
		s.rbacAuthorizer = nil
		if s.config.Auth.EnableRBAC {
			s.logger.Warn("RBAC enabled but no qrdb identity plane; authorization is permissive")
		} else {
			s.logger.Info("Authorization disabled (allow all)")
		}
	}

	return nil
}

// initializeAuditLogger selects the audit emission Logger. xkms owns no audit
// storage: emits are routed to the hosted qrdb node's HMAC-chained audit
// subsystem through Client().Audit() (QRDBLogger). The node's audit sink — the
// HMAC-chained file logger or in-memory ring buffer — was wired in at node
// construction by initEmbeddedQRDBNode (see newQRDBAuditSink), so this runs
// after the node is up and a live client exists.
//
// When no qrdb client is present (non-qrdb storage backends with no identity
// plane), a NoOpLogger discards events.
func (s *Server) initializeAuditLogger() error {
	s.logger.Info("Initializing audit logger...")

	// The hosted node's audit sink is go-qrdb's own logger; the node owns
	// its lifecycle (stopQRDBNode).
	if s.qrdbAuditSink != nil {
		s.auditLogger = s.qrdbAuditSink
		s.logger.Info("Audit logging routed to qrdb chained subsystem")
		return nil
	}

	// No hosted node, but the host brought its logger; the host closes it.
	if s.hostAuditLogger != nil {
		s.auditLogger = s.hostAuditLogger
		s.logger.Info("Audit logging routed to the host's audit logger")
		return nil
	}

	// No hosted node (non-qrdb storage backend): audit still lands on a
	// tamper-evident chain — go-qrdb's file logger, the same record shape —
	// never a silent no-op. A deployment with no storage path at all has
	// nowhere durable to write; that is a configuration with no audit story
	// and the file sink is rooted in the CWD as a last resort. The server
	// owns this sink and closes it in shutdown.
	auditPath := "audit-events.ndjson"
	if s.config.Datastore.Path != "" {
		auditPath = filepath.Join(s.config.Datastore.Path, "audit-events.ndjson")
	}
	chained, err := qrdbsdk.NewAuditFileLogger(auditPath)
	if err != nil {
		return &ErrServiceInit{Service: "chained file audit logger", Err: err}
	}
	s.auditLogger = chained
	s.ownedAuditLogger = chained
	s.logger.Info("Audit logging routed to local chained file", "path", auditPath)

	return nil
}

// mtlsUserStore returns the UserStore the mTLS authenticator uses to resolve a
// client certificate's SPKI thumbprint to a user. When xkms hosts (or dials)
// the qrdb engine, identity is resolved against qrdb's user store — the single
// source of identity for the stack — via the GetUserByCertThumbprint index,
// carrying the user's qrdb role IDs verbatim for the RBAC authorizer. Absent a qrdb
// client (non-qrdb storage backends), the mTLS authenticator falls back to
// certificate-field extraction (handled in buildIdentity when the store is
// nil).
func (s *Server) mtlsUserStore() auth.UserStore {
	if qs := s.QRDBUserStore(); qs != nil {
		return qs
	}
	return nil
}

// QRDBUserStore builds the qrdb-backed identity store (cert-thumbprint
// resolution + user existence checks) when xkms hosts or dials the qrdb
// engine. It returns nil when no qrdb client is configured, so callers can
// distinguish "no identity plane" from a usable store.
//
// Over the embedded node its lookups go to the node's user service rather than
// its client: a certificate is resolved before its holder is authenticated,
// the node's auth chain refuses an anonymous client call, and the user service
// resolves the certificate in the tenant the caller's certificate names.
func (s *Server) QRDBUserStore() *auth.QRDBUserStore {
	if s.qrdbClient == nil {
		return nil
	}
	if s.qrdbNode == nil {
		return auth.NewQRDBUserStore(s.qrdbClient.Users())
	}
	return auth.NewNodeServiceUserStore(nodeCertUsers(s.qrdbNode))
}

// nodeCertUsers returns the embedded node's user service, read at each
// lookup: the node publishes the service only once it has completed boot,
// which a sealed node does after it is unsealed. A lookup before then fails
// with ErrQRDBNodeNotServing. A module host passes the same function as
// rest.HostConfig.CertUserService.
func nodeCertUsers(node *qrdbnode.Node) func() auth.CertUserResolver {
	return func() auth.CertUserResolver {
		users := node.UserService()
		if users == nil {
			return nil
		}
		return users
	}
}

// ceremonyUsers returns the function giving the tenant-confined user
// client the login and invitation ceremonies of a tenant use; nil without
// an embedded node. The node and client are captured here, when the
// callback is wired, as the storage-context binder captures its node:
// the callback runs while requests are served, and stopQRDBNode clears
// s.qrdbNode and s.qrdbClient before the node drains its listener, so
// reading those fields per call would race with shutdown.
func (s *Server) ceremonyUsers() func(tenantID string) qrdbtransport.UserClient {
	node, client := s.qrdbNode, s.qrdbClient
	if node == nil || client == nil {
		return nil
	}
	return ceremonyUsersOf(node, client.Users())
}

// ceremonyUsersOf builds the ceremony user clients over a captured node
// and fallback user client.
func ceremonyUsersOf(node *qrdbnode.Node, fallback qrdbtransport.UserClient) func(tenantID string) qrdbtransport.UserClient {
	return func(tenantID string) qrdbtransport.UserClient {
		return auth.NewCeremonyUsers(tenantID, func() auth.CeremonyUserService {
			users := node.UserService()
			if users == nil {
				return nil
			}
			return users
		}, fallback)
	}
}

// nodeFirstAdminUsers returns the embedded node's user service, read at each
// tenant create, as the one a new tenant's first admin is created through;
// it gives nil while the node has not published the service. The node is
// captured at wiring, as ceremonyUsers captures it.
func nodeFirstAdminUsers(node *qrdbnode.Node) func() xkms.FirstAdminUserService {
	return func() xkms.FirstAdminUserService {
		users := node.UserService()
		if users == nil {
			return nil
		}
		return users
	}
}

// initializeKeyVersionStore builds the key-version record store through
// compose.BuildKeyVersionStore -- the path an embedding host's module takes
// -- over its database on the server's datastore, whose calls run as the
// embedded node's service principal. Every key's rotations are recorded in
// it, so it is always built.
func (s *Server) initializeKeyVersionStore() error {
	daos, err := s.daoFactory(keyversion.DatabaseName)
	if err != nil {
		return err
	}
	store, err := compose.BuildKeyVersionStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "key version storage", Err: err}
	}
	s.keyVersions = store
	s.logger.Info("xkms feature on", "feature", compose.FeatureKeyVersions)
	return nil
}

// initializeTrustRootStore builds the persisted trust-root store
// (compose.BuildTrustRootStore, the path an embedding host's module takes)
// over the truststore.DatabaseName database.
func (s *Server) initializeTrustRootStore() error {
	daos, err := s.daoFactory(truststore.DatabaseName)
	if err != nil {
		return err
	}
	store, err := compose.BuildTrustRootStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "trust root storage", Err: err}
	}
	s.trustRoots = store
	s.peerTrustRoots.Store(store)
	s.logger.Info("xkms feature on", "feature", compose.FeatureTrustRoots)
	return nil
}

// initializeDeviceRegistry builds the paired-device registry
// (compose.BuildDeviceRegistry, the path an embedding host's module takes)
// over the devicereg.DatabaseName database. The service's device:* verbs and
// the phone backend's per-request device check share this one registry.
func (s *Server) initializeDeviceRegistry() error {
	daos, err := s.daoFactory(devicereg.DatabaseName)
	if err != nil {
		return err
	}
	reg, err := compose.BuildDeviceRegistry(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "device registry storage", Err: err}
	}
	s.mu.Lock()
	s.deviceRegistry = reg
	s.mu.Unlock()
	s.logger.Info("xkms feature on", "feature", compose.FeatureDevices)
	return nil
}

// initializeKeyPolicyStore builds the key-policy record store through
// compose.BuildKeyPolicyStore over its database on the server's datastore.
// The key-management RPCs and the policy check on every key use need it, so
// it is always built.
func (s *Server) initializeKeyPolicyStore() error {
	daos, err := s.daoFactory(keypolicy.DatabaseName)
	if err != nil {
		return err
	}
	store, err := compose.BuildKeyPolicyStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "key policy storage", Err: err}
	}
	s.keyPolicies = store
	s.logger.Info("xkms feature on", "feature", compose.FeatureKeyPolicies)
	return nil
}

// initializeCryptoPolicyStore builds the crypto-agility policy store over
// the embedded node's service principal. Every key verb checks its policies
// (SPEC crypto-agility), so it is always built: a daemon that cannot open
// it does not start, rather than serve every key unrestricted.
func (s *Server) initializeCryptoPolicyStore() error {
	daos, err := s.daoFactory(policystore.DatabaseName)
	if err != nil {
		return err
	}
	store, err := compose.BuildCryptoPolicyStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "crypto policy storage", Err: err}
	}
	s.cryptoPolicies = store
	s.logger.Info("xkms feature on", "feature", compose.FeatureCryptoPolicies)
	return nil
}

// initializePasswordStore builds the system password store through
// compose.BuildPasswordStore -- the path an embedding host's module takes --
// over its database on the server's datastore.
func (s *Server) initializePasswordStore() error {
	daos, err := s.daoFactory(staticpw.DatabaseName)
	if err != nil {
		return err
	}
	store, err := compose.BuildPasswordStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "password storage", Err: err}
	}
	s.passwordStore = store
	s.logger.Info("Password store initialized", "database", staticpw.DatabaseName)
	return nil
}

// initializePKCS11StateStore builds the store that persists a remote-mode
// PKCS#11 module's token and object state, in the pkcs11state database of the
// configured datastore, ensured and written as the embedded node's service
// principal. It is ONE store shared by every tenant: it is not behind any
// tenant's barrier, and records are separated only by their
// <tenant>/<token>/<key> name, whose tenant segment the service derives from
// the authenticated identity (XKMSService.pkcs11StateScope), never from the
// request.
func (s *Server) initializePKCS11StateStore() error {
	daos, err := s.daoFactory(pkcs11state.DatabaseName)
	if err != nil {
		return &ErrStorageCreate{Resource: "pkcs11 state storage", Err: err}
	}
	store, err := pkcs11state.NewStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "pkcs11 state storage", Err: err}
	}
	s.pkcs11StateStore = store
	s.logger.Info("PKCS#11 remote-state store initialized")
	return nil
}

// initializeAEADNonceStore builds the durable backing for the process-wide
// AEAD (key, nonce) guard (pkg/crypto/aead.KeyNonceGuard) and attaches it to
// the shared instance every backend's AEAD Encrypt path claims through --
// software symmetric, Azure Key Vault, PKCS#11, TPM2, and the quantum KEM
// hybrid encrypter alike (pkg/backend/aead_nonce.go's
// ClaimAEADNonce/ClaimGeneratedAEADNonce), reached equally by a request that
// arrives through XKMSService and one that holds a Backend directly
// (sdk/go, xkey). Without it a claim is in-memory only and a restart
// forgets every one it made, which is the gap go-xkms#1201 reported. The
// claims live in the aeadnonce database of the configured datastore, ensured
// and written as the embedded node's service principal, so every node sharing
// the datastore sees every claim.
func (s *Server) initializeAEADNonceStore() error {
	daos, err := s.daoFactory(aeadnonce.DatabaseName)
	if err != nil {
		return &ErrStorageCreate{Resource: "AEAD nonce guard storage", Err: err}
	}
	store, err := aeadnonce.NewStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "AEAD nonce guard storage", Err: err}
	}
	guard, err := aead.SharedAEADNonceGuard()
	if err != nil {
		return &ErrStorageCreate{Resource: "AEAD nonce guard storage", Err: err}
	}
	guard.SetPersistentStore(store)
	s.aeadNonceStoreAttached = true
	s.logger.Info("AEAD nonce guard persistence initialized")
	return nil
}

// detachAEADNonceStore removes this server's aeadnonce.Store from the
// process-wide AEAD nonce guard, when initializeAEADNonceStore attached one.
// It is idempotent, so shutdown() may call it on any path without
// double-detach concerns.
//
// The guard is a package singleton shared with any other *Server in this
// process -- this package's own tests build several sequentially -- so a
// server that closed its storage without detaching would leave the guard
// pointed at storage the NEXT server built in this process never owned,
// turning every one of its claims into a storage error instead of the
// refusal or success a genuine reuse check produces.
func (s *Server) detachAEADNonceStore() {
	if !s.aeadNonceStoreAttached {
		return
	}
	if guard, err := aead.SharedAEADNonceGuard(); err == nil {
		guard.SetPersistentStore(nil)
	}
	s.aeadNonceStoreAttached = false
}

// nodeCredentialService returns the embedded go-qrdb node's credential
// service, or nil when no node is hosted in-process.
func (s *Server) nodeCredentialService() qrdbsdk.ServiceCredentialServicer {
	if s.qrdbNode == nil {
		return nil
	}
	svcs := s.qrdbNode.Services()
	if svcs == nil || svcs.Credential == nil {
		return nil
	}
	return svcs.Credential
}

// initializeCredentialService initializes the credential management service
// for sealing/unsealing backend credentials (PKCS#11 User PIN, TPM2 auth, etc.)
func (s *Server) initializeCredentialService() error {
	var (
		svc *credentialspkg.Service
		err error
	)
	if nodeCreds := s.nodeCredentialService(); nodeCreds != nil && s.config.Credentials.SealStrategy == credentialspkg.StrategyBarrier {
		// The embedded node owns the barrier-strategy records (see
		// credentialspkg.NewNodeBacked): writing them to s.barrier directly
		// loses them at the node's next boot.
		svc, err = credentialspkg.NewNodeBacked(context.Background(), nodeCreds)
	} else {
		svc, err = compose.BuildCredentialService(s.logger, s.config.Credentials.SealStrategy, s.platformStore, s.barrier)
	}
	if err != nil {
		return &ErrServiceInit{Service: "credential service", Err: err, Sentinel: ErrCredentialServiceFailed}
	}

	s.credentialService = svc
	s.logger.Info("Credential service initialized", "strategy", svc.Strategy())
	return nil
}

// initializeEscrow builds the external key-escrow agent registry
// (pkg/escrow) from config.Escrow. Escrow is optional: when the section is
// nil or Enabled is false, NewRegistryFromConfig returns a nil registry and
// this is a no-op, leaving the escrow servicer methods returning
// xkms.ErrNotConfigured.
func (s *Server) initializeEscrow() error {
	registry, err := escrow.NewRegistryFromConfig(s.config.Escrow)
	if err != nil {
		return err
	}
	if registry == nil {
		s.logger.Info("Escrow disabled: no agents configured")
		return nil
	}

	s.escrowRegistry = registry
	s.logger.Info("Escrow registry initialized", "agents", registry.Agents())
	return nil
}

// EscrowRegistry returns the external key-escrow agent registry, or nil if
// escrow is not configured.
func (s *Server) EscrowRegistry() *escrow.Registry {
	return s.escrowRegistry
}

// initializeFactorRegistry composes the canonical go-xkms hardware auth
// factors (PIV, PKCS#11, FIDO2) into a qrdb AuthFactorRegistry. The registry is
// injected into the embedded qrdb node via WithFactorRegistry (in
// initEmbeddedQRDBNode) so the node's unified AuthFactorService can verify
// hardware factor challenges during custodian enrollment and Shamir unseal
// ceremonies. It is also exposed via FactorRegistry() for downstream embedders.
// The function is idempotent: a second call returns nil immediately, preserving
// the registry instance already injected into the qrdb node.
func (s *Server) initializeFactorRegistry() error {
	if s.factorRegistry != nil {
		return nil
	}
	registry, err := NewNodeFactorRegistry()
	if err != nil {
		return &ErrServiceInit{Service: "factor registry", Err: err}
	}
	s.factorRegistry = registry
	s.logger.Info("Auth-factor registry initialized", "factors", registry.List())
	return nil
}

// NewNodeFactorRegistry builds the plain hardware auth-factor registry the
// embedded qrdb node uses to verify hardware factor challenges (custodian
// enrollment, Shamir unseal). It carries no PIV/FIDO2 hardware handlers --
// those belong to the CLI-driven admin-enrollment ceremony
// (pkg/init.NewAdminFactorRegistry) -- this is the always-available baseline
// the node itself is constructed with. Kept in pkg/server (rather than
// pkg/embeddednode) because pkg/factor imports pkg/xkms, and pkg/embeddednode
// must stay free of that dependency so pkg/datastore (imported by pkg/xkms)
// can use it without an import cycle; a caller of embeddednode.OpenEmbeddedNode
// that wants a factor registry (xkmsd init, xkmsd run) builds one explicitly
// with this function and passes it via EmbeddedNodeOptions.FactorRegistry.
// It carries no mtls factor: go-qrdb's own serves the node's mtls share
// holders (see factor.NewNodeRegistry).
func NewNodeFactorRegistry() (*qrdbsdk.AuthFactorRegistry, error) {
	return factor.NewNodeRegistry(factor.Config{})
}

// FactorRegistry returns the hardware auth-factor registry.
func (s *Server) FactorRegistry() *qrdbsdk.AuthFactorRegistry {
	return s.factorRegistry
}

// Barrier returns the barrier instance.
func (s *Server) Barrier() *seal.Barrier {
	return s.barrier
}

// BarrierRegistry returns the barrier registry instance.
func (s *Server) BarrierRegistry() *seal.BarrierRegistry {
	return s.barrierRegistry
}

// PINBackend returns the PIN backend instance.
func (s *Server) PINBackend() qrdbsdk.PINBackend {
	return s.pinManager
}

// PasswordStore returns the password store instance.
func (s *Server) PasswordStore() *staticpw.DAOStore {
	return s.passwordStore
}

// PlatformStore returns the platform store instance.
func (s *Server) PlatformStore() seal.PlatformStore {
	return s.platformStore
}

// SetCA sets the Certificate Authority for CA-backed TLS and certificate operations.
func (s *Server) SetCA(trustedCA ca.TrustedCA) {
	s.ca = trustedCA
}

// SetCredentialService sets the credential management service.
func (s *Server) SetCredentialService(svc *credentialspkg.Service) {
	s.credentialService = svc
}

// CredentialService returns the credential management service.
func (s *Server) CredentialService() *credentialspkg.Service {
	return s.credentialService
}

// createJWTAuthenticator creates a JWT authenticator from configuration.
func (s *Server) createJWTAuthenticator() (*auth.JWTAuthenticator, error) {
	// An operator-supplied public key file always wins (external IdP tokens).
	// Without one, fall back to the built-in token issuer's public key so the
	// login flows (WebAuthn passkey, PIV/mTLS cert login) verify without any
	// extra key management.
	var (
		pubKey   interface{}
		issuer   string
		audience []string
		external bool
	)

	switch {
	case s.config.Auth.JWT != nil && s.config.Auth.JWT.PublicKeyFile != "":
		pubKeyData, err := os.ReadFile(s.config.Auth.JWT.PublicKeyFile)
		if err != nil {
			return nil, &ErrFileRead{Path: "public key file", Err: err}
		}
		parsed, err := parsePublicKey(pubKeyData)
		if err != nil {
			return nil, &ErrTLSCertOp{Operation: "parse public key", Err: err}
		}
		if s.config.Auth.JWT.Issuer == "" || len(s.config.Auth.JWT.Audience) == 0 {
			return nil, ErrJWTKeyFileIssuerAudienceRequired
		}
		pubKey = parsed
		issuer = s.config.Auth.JWT.Issuer
		audience = s.config.Auth.JWT.Audience
		external = true

	case s.tokenIssuer != nil:
		pubKey = s.tokenIssuer.PublicKey()
		issuer = s.tokenIssuer.IssuerName()
		audience = s.tokenIssuer.Audience()

	default:
		return nil, ErrJWTConfigRequired
	}

	return auth.NewJWTAuthenticator(&auth.JWTConfig{
		PublicKey:      pubKey,
		Issuer:         issuer,
		Audience:       audience,
		HeaderName:     "Authorization",
		ExternalIssuer: external,
	})
}

// parsePublicKey parses a PEM-encoded public key.
func parsePublicKey(data []byte) (interface{}, error) {
	// Try parsing as PEM first
	block, _ := pemDecode(data)
	if block != nil {
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err == nil {
			return key, nil
		}
		// Try parsing as certificate
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			return cert.PublicKey, nil
		}
	}

	// Try parsing as raw DER
	key, err := x509.ParsePKIXPublicKey(data)
	if err == nil {
		return key, nil
	}

	return nil, ErrParsePublicKey
}

// pemDecode decodes a PEM block.
func pemDecode(data []byte) (*pemBlock, []byte) {
	// Simple PEM decoder
	const pemHeader = "-----BEGIN "
	const pemFooter = "-----END "

	start := bytes.Index(data, []byte(pemHeader))
	if start < 0 {
		return nil, data
	}

	rest := data[start+len(pemHeader):]
	endOfType := bytes.IndexByte(rest, '-')
	if endOfType < 0 {
		return nil, data
	}

	blockType := string(rest[:endOfType])
	rest = rest[endOfType:]

	// Find end of header line
	headerEnd := bytes.IndexByte(rest, '\n')
	if headerEnd < 0 {
		return nil, data
	}
	rest = rest[headerEnd+1:]

	// Find footer
	footer := []byte(pemFooter + blockType)
	footerStart := bytes.Index(rest, footer)
	if footerStart < 0 {
		return nil, data
	}

	base64Data := rest[:footerStart]
	// Remove newlines and decode base64
	base64Data = bytes.ReplaceAll(base64Data, []byte("\n"), nil)
	base64Data = bytes.ReplaceAll(base64Data, []byte("\r"), nil)

	decoded := make([]byte, base64Encoding.DecodedLen(len(base64Data)))
	n, err := base64Encoding.Decode(decoded, base64Data)
	if err != nil {
		return nil, data
	}

	// Find end of footer line
	rest = rest[footerStart+len(footer):]
	if len(rest) > 0 && rest[0] == '\n' {
		rest = rest[1:]
	}

	return &pemBlock{
		Type:  blockType,
		Bytes: decoded[:n],
	}, rest
}

type pemBlock struct {
	Type  string
	Bytes []byte
}

// base64Encoding is the standard base64 encoding for PEM data
var base64Encoding = base64.StdEncoding

// initializeHealth creates and configures the health checker.
func (s *Server) initializeHealth() error {
	s.logger.Info("Initializing health checker...")

	s.healthChecker = qrdbsdk.NewHealthChecker()

	// Register backend health checks
	for name, keystore := range s.backends {
		backendName := name // Capture for closure
		ks := keystore      // Capture for closure

		s.healthChecker.RegisterCheck(fmt.Sprintf("backend-%s", backendName), func(ctx context.Context) qrdbsdk.HealthCheckResult {
			start := time.Now()

			// Check if backend is responsive by listing keys with a timeout
			checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()

			// Run the check in a goroutine to respect the timeout
			done := make(chan error, 1)
			go func() {
				_, err := ks.ListKeys(checkCtx)
				done <- err
			}()

			select {
			case err := <-done:
				latency := time.Since(start)
				if err != nil {
					return qrdbsdk.HealthCheckResult{
						Name:    fmt.Sprintf("backend-%s", backendName),
						Status:  qrdbsdk.HealthCheckStatusUnhealthy,
						Message: fmt.Sprintf("Backend %s is not responding", backendName),
						Error:   err.Error(),
						Latency: latency,
					}
				}
				return qrdbsdk.HealthCheckResult{
					Name:    fmt.Sprintf("backend-%s", backendName),
					Status:  qrdbsdk.HealthCheckStatusHealthy,
					Message: fmt.Sprintf("Backend %s is responding", backendName),
					Latency: latency,
				}
			case <-checkCtx.Done():
				return qrdbsdk.HealthCheckResult{
					Name:    fmt.Sprintf("backend-%s", backendName),
					Status:  qrdbsdk.HealthCheckStatusUnhealthy,
					Message: fmt.Sprintf("Backend %s check timed out", backendName),
					Error:   "timeout",
					Latency: time.Since(start),
				}
			}
		})
	}

	s.logger.Info("Health checker initialized", "checks", len(s.healthChecker.GetAllChecks()))
	return nil
}

// transparencyLog returns the appender the CA writes its transparency-log
// entries through: the node's verifiable logs of the system tenant, signed
// by the CA key headSignerProvider resolves. It is nil, and the CA appends
// nothing, when the node has no verifiable-log service (built without
// qrdb_vlog) or no head signer.
func (s *Server) transparencyLog() tlog.Appender {
	if s.qrdbClient == nil || s.qrdbNode == nil || s.headSignerProvider == nil {
		return nil
	}
	if svcs := s.qrdbNode.Services(); svcs == nil || svcs.Log == nil {
		return nil
	}
	return tlog.NewNodeAppender(s.qrdbClient, tlog.NodeAppenderConfig{
		Tenant: qrdbsdk.SystemTenantID,
		Keys:   s.headSignerProvider,
		// The CA's log writes are xkms's own, as its storage is: they run
		// as the node's service principal.
		Context: s.qrdbNode.ServiceContext,
	})
}

// initializeCA creates and initializes a Certificate Authority from config.
// If config.CA is nil, the CA is not configured and initialization is skipped.
// On first startup (no existing CA data), Init() creates new root/intermediate certificates.
// On subsequent startups, Load() restores the CA from stored certificates and keys.
func (s *Server) initializeCA() error {
	if s.config.CA == nil {
		return nil
	}

	s.logger.Info("Initializing CA...")

	// Resolve the keystore backend for the CA's root identity
	if len(s.config.CA.Identity) == 0 {
		return ErrCANoIdentities
	}
	// The TLS server certificate lives in the issuing identity's backend
	// under an offline root, which has no key here (#3403, #3405):
	// buildTLSConfig reads it from the selected issuing identity, so the
	// bootstrap writes it there too.
	keystoreType := s.config.CA.Identity[0].GetStoreType()
	if s.config.CA.Identity[0].IsOfflineRoot() {
		if issuing := s.config.CA.IssuingIdentity(); issuing != nil {
			keystoreType = issuing.GetStoreType()
		}
	}
	var clusterBackend xkms.Backend
	if s.clusterCAKeyStrategy != nil {
		// Cluster-ACME mode: the cluster CA key custody strategy resolves this
		// node's runtime keystore. For the barrier strategy the first node's
		// bootstrap key is promoted into the replicated barrier-encrypted store
		// and every node loads it, so any node can issue (IssuerForIdentity
		// resolves the cluster intermediate signing key). hsm/tpm-kek resolve
		// their respective durable stores.
		b, err := s.resolveClusterCARuntimeBackend()
		if err != nil {
			return &ErrCAInit{Operation: "resolve cluster CA keystore", Err: err}
		}
		clusterBackend = b
	}

	// backendForStore routes every CA signing key to its backend by
	// StoreType (pkg/ca requires this; there is no single-keystore
	// fallback). In cluster-ACME mode the cluster CA key custody strategy
	// resolves a single runtime keystore for every StoreType; outside
	// cluster mode each StoreType resolves to its own registered backend.
	backendForStore := func(cn string, st types.StoreType) (xkms.Backend, error) {
		if clusterBackend != nil {
			return clusterBackend, nil
		}
		b, ok := s.backends[string(st)]
		if !ok {
			return nil, &ErrBackendNotAvailable{Backend: string(st), Purpose: "CA keystore"}
		}
		return b, nil
	}

	// CA identity and software-keystore key passwords (id.Keys[j].Password,
	// id.Keystores.Software.Password) already carry their resolved plaintext
	// here: resolveConfigSecrets walked the whole loaded configuration,
	// s.config included, right after the credential service came up, well
	// before initializeCA runs. The CA's own ToKeyAttributes path reads them
	// through types.SecretValueBytes / types.NewPasswordFromSecretValue,
	// which prefers that resolved enclave over Raw -- see
	// Server.resolveConfigSecrets.
	//
	// compose.BuildCA is the construction path an embedding host's CA takes
	// too: it keeps the certificates as DAO entities in the CA's database
	// (certstore.DatabaseName), opens the serial and revocation stores, loads
	// the persisted hierarchy, and initializes one only when no root was ever
	// persisted. The cluster ACME first-node provisioner may have pre-staged
	// CA certificates (pkg/trust/clusterca); adopting them before the load
	// keeps it from initializing a second root.
	daos, err := s.daoFactory(certstore.DatabaseName)
	if err != nil {
		return &ErrCAInit{Operation: "open CA database", Err: err}
	}
	issuanceLog, unlogged, err := s.caIssuanceLog()
	if err != nil {
		return &ErrCAInit{Operation: "open CA issuance log", Err: err}
	}
	trustedCA, err := compose.BuildCA(s.ctx, compose.CAParams{
		Config:          s.config.CA,
		DAOs:            daos,
		Storage:         s.caStorage,
		BackendForStore: backendForStore,
		AuditLogger:     s.auditLogger,
		TransparencyLog: s.transparencyLog(),
		AdoptCertStore:  s.adoptStagedClusterCACerts,
		Logger:          s.logger,
		// Every certificate the node's CA issues has its cert-issued
		// entry in the CA database's verifiable log (#2661); a build
		// without the qrdb_vlog tag has none and issues through the
		// internal opt-out, which BuildCA warns of.
		IssuanceLog:      issuanceLog,
		UnloggedIssuance: unlogged,
	})
	if err != nil {
		return &ErrCAInit{Operation: "build CA", Err: err}
	}

	s.ca = trustedCA

	// The node was built before the CA, whose stores live in it: bind the
	// TrustedCA as go-qrdb's cluster CA (Key A) now.
	if err := s.bindCAProviders(trustedCA); err != nil {
		return err
	}
	// The CA's own certificates issued before the log could sign are
	// logged now that the head signer is bound, not at the next issuance.
	if flusher, ok := trustedCA.(interface{ FlushDeferredIssuance(context.Context) error }); ok {
		if err := flusher.FlushDeferredIssuance(s.ctx); err != nil {
			s.logger.Warn("Transparency log: deferred CA issuance entries not appended yet; the next issuance retries", "error", err)
		}
	}
	s.flushPendingRevocations(trustedCA)

	cn := s.config.CA.Identity[0].Subject.CommonName
	s.logger.Info("CA initialized", "identity", cn)

	// If TLS is enabled with a server_cn, auto-issue a TLS server certificate
	// so that buildTLSConfig() can retrieve it for HTTPS/gRPC/QUIC.
	if s.config.TLS.Enabled && s.config.TLS.ServerCN != "" {
		// Boot-time issuance writes the key + certificate into the
		// replicated store; on a cluster this races the initial leader
		// election, so not-leader failures are retried (leader_retry.go).
		err := retryNotLeader(s.ctx, s.logger, "tls server certificate", func() error {
			return s.ensureTLSServerCert(trustedCA, keystoreType)
		})
		if errors.Is(err, ca.ErrAwaitingIssuedCA) {
			// An offline root's hierarchy waits for its signed certificates
			// (#3405): the daemon keeps running on the unified listener's
			// bootstrap certificate so the operator can reach `ca requests`
			// and `ca import`, and the CA-issued server certificate is
			// issued and swapped in once the import completes.
			s.logger.Warn("CA awaits its offline-signed certificates; serving the bootstrap TLS certificate until they are imported",
				slog.String("server_cn", s.config.TLS.ServerCN))
			s.awaitIssuedTLSServerCert(trustedCA, keystoreType)
			return nil
		}
		if err != nil {
			return &ErrTLSCertOp{Operation: "ensure TLS server certificate", Err: err}
		}
		// Swap the CA-issued certificate into the unified API server's
		// rotating provider; until now it served the bootstrap material.
		if err := s.upgradeUnifiedTLSCert(trustedCA); err != nil {
			// A transient failure must not leave the bootstrap certificate
			// serving until restart (#3426): the worker retries.
			s.logger.Warn("unified API server keeps serving the bootstrap TLS certificate; retrying",
				slog.Any("error", err))
			s.awaitIssuedTLSServerCert(trustedCA, keystoreType)
		}
	}

	return nil
}

// flushPendingRevocations retries first after defaultRevocationLogRetryInterval
// and then after twice the last wait, up to maxRevocationLogRetryInterval: a log
// that stays unreachable is not asked forever at the first rate.
const (
	defaultRevocationLogRetryInterval = time.Minute
	maxRevocationLogRetryInterval     = 15 * time.Minute
)

// nextRevocationLogRetry returns the wait that follows a failed try made after
// wait.
func nextRevocationLogRetry(wait time.Duration) time.Duration {
	return min(2*wait, maxRevocationLogRetryInterval)
}

// flushPendingRevocations logs the revocations an earlier run recorded and did
// not log. What the log does not take now is retried, ever less often, until
// every entry is in it or the server shuts down: a claim a stopped run left
// on a record lapses only minutes later, and the log may not be up yet.
func (s *Server) flushPendingRevocations(trustedCA any) {
	flusher, ok := trustedCA.(interface{ FlushPendingRevocations(context.Context) error })
	if !ok {
		return
	}
	err := flusher.FlushPendingRevocations(s.ctx)
	if err == nil {
		return
	}
	s.logger.Warn("Transparency log: revocation entries not appended yet; retrying", "error", err)
	interval := s.revocationLogRetryInterval
	if interval <= 0 {
		interval = defaultRevocationLogRetryInterval
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-timer.C:
			}
			if err := flusher.FlushPendingRevocations(s.ctx); err != nil {
				if s.ctx.Err() != nil {
					return
				}
				interval = nextRevocationLogRetry(interval)
				s.logger.Warn("Transparency log: revocation entries not appended yet; retrying", "retry_in", interval, "error", err)
				timer.Reset(interval)
				continue
			}
			s.logger.Info("Transparency log: pending revocation entries appended")
			return
		}
	}()
}

// defaultCAAwaitRetryInterval is the retry interval of awaitIssuedTLSServerCert.
const defaultCAAwaitRetryInterval = 5 * time.Second

// awaitIssuedTLSServerCert issues the CA-backed TLS server certificate once an
// offline root's hierarchy is imported (#3405), then swaps it into the unified
// listener, which serves its bootstrap certificate until then. It retries on
// an interval until the provider has accepted the CA-issued certificate or the
// server shuts down: a failed issuance and a failed installation are both
// retried (#3426). The import itself, on this node or another, is what makes
// the issuance succeed. Once installed, the CA bundle is published to its
// consumers (GET /v1/ca/bootstrap, the Noise bootstrap listener).
func (s *Server) awaitIssuedTLSServerCert(trustedCA ca.TrustedCA, keystoreType types.StoreType) {
	interval := s.caAwaitRetryInterval
	if interval <= 0 {
		interval = defaultCAAwaitRetryInterval
	}
	ensure := s.ensureTLSCertFn
	if ensure == nil {
		ensure = s.ensureTLSServerCert
	}
	upgrade := s.upgradeTLSCertFn
	if upgrade == nil {
		upgrade = s.upgradeUnifiedTLSCert
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		issued := false
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
			if !issued {
				err := ensure(trustedCA, keystoreType)
				if errors.Is(err, ca.ErrAwaitingIssuedCA) {
					continue
				}
				if err != nil {
					s.logger.Warn("TLS server certificate not issued after the CA import; retrying",
						slog.Any("error", err))
					continue
				}
				issued = true
			}
			var bundle caBundleSource
			if trustedCA != nil {
				bundle = trustedCA
			}
			if err := upgrade(bundle); err != nil {
				s.logger.Warn("unified API server keeps serving the bootstrap TLS certificate; retrying",
					slog.Any("error", err))
				continue
			}
			if !s.publishPendingCABundle() {
				s.logger.Warn("CA bundle not yet published after the CA import; retrying")
				continue
			}
			s.logger.Info("CA import complete: TLS server certificate issued",
				slog.String("server_cn", s.config.TLS.ServerCN))
			return
		}
	}()
}

// publishCAInstanceBundler publishes the CA's bundle to the REST bootstrap
// route, the gRPC/Noise bundler and GET /v1/ca/bootstrap. It reports whether
// a bundler was published.
func (s *Server) publishCAInstanceBundler() bool {
	bundler, err := newCAInstanceBundler(s.ca)
	if err != nil {
		s.logger.Warn("Failed to initialize CA bundler from CA instance", slog.Any("error", err))
		return false
	}
	rest.SetCABundler(bundler)
	s.grpcCABundler = bundler
	s.bootstrapBundler.Store(bundler)
	s.logger.Info("CA bundler initialized from CA instance")
	return true
}

// publishPendingCABundle completes what Start deferred while the CA waited
// for its offline import (#3426): it publishes the CA bundle and starts the
// Noise bootstrap listener Start held back. Nothing is pending when Start
// found the CA ready, or has not run yet (Start then publishes itself). It
// reports false while the publication is still pending.
func (s *Server) publishPendingCABundle() bool {
	s.caReadyMu.Lock()
	defer s.caReadyMu.Unlock()
	if !s.caBundlePending {
		return true
	}
	if s.ca == nil || !s.ca.IsInitialized() || !s.publishCAInstanceBundler() {
		return false
	}
	s.caBundlePending = false
	if s.noiseDeferred && s.ctx.Err() == nil {
		s.noiseDeferred = false
		s.wg.Add(1)
		go s.startNoiseBootstrap()
	}
	return true
}

// caStorage opens the CA's named store (serials, revocations) for
// compose.BuildCA, reporting a failure as the storage error it is.
func (s *Server) caStorage(name string) (storage.Backend, error) {
	backend, err := s.createStorage(name)
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "CA storage " + name, Err: err}
	}
	return backend, nil
}

// tlsBootstrapCA is the subset of ca.TrustedCA the TLS-server-certificate
// bootstrap path (ensureTLSServerCert / syncExistingTLSCert /
// storeTLSCertInBackend) depends on: reading/issuing TLS material
// (ca.CATLSConfig, ca.CAIssuer), the CA's own certificate (ca.CATrustChain),
// and its certificate store (ca.CAStores). Declaring this instead of the
// full ca.TrustedCA keeps the bootstrap path's dependency honest — it never
// touches attestation, cross-signing, revocation, or TCG enrollment.
type tlsBootstrapCA interface {
	ca.CATLSConfig
	ca.CAIssuer
	ca.CATrustChain
	ca.CAStores
}

// ensureTLSServerCert checks if a TLS server certificate exists for the configured
// server CN and issues one from the CA if it doesn't. This enables CA-backed TLS
// without requiring pre-generated cert/key files.
func (s *Server) ensureTLSServerCert(xkmsCA tlsBootstrapCA, keystoreType types.StoreType) error {
	serverCN := s.config.TLS.ServerCN
	if err := s.useCurrentTLSServerKey(xkmsCA, serverCN, keystoreType); err != nil {
		return err
	}

	// Build key attributes for the TLS server cert using the CA identity's store type
	identity := s.config.CA.Identity[s.config.CA.SelectedCA]
	attrs := &types.KeyAttributes{
		CN:        s.tlsServerKeyName(serverCN),
		StoreType: keystoreType,
		KeyType:   types.KeyTypeTLS,
	}

	// Build SANs from configuration alone (serverCertSANs): the server CN,
	// the loopback names when tls.include_localhost_sans says so, the machine
	// hostname, server.host and tls.extra_sans, so remote clients that dial
	// the node by name pass hostname verification. The certificate used to
	// carry an unconditional 0.0.0.0 IP SAN as well; no client ever dials
	// that address, and a wildcard is not a name a certificate should
	// present (#140).
	dnsNames, ipAddrs := s.serverCertSANs(serverCN, false)

	// An existing certificate is reused only while it is within its validity
	// period and presents exactly the configured SANs. One issued before a
	// configuration change -- or before the SANs became configuration at all
	// -- is retired and reissued, or the new setting would never reach an
	// upgraded node. So is an expired one, which every client rejects.
	stale := false
	if existing, err := xkmsCA.TLSCertificate(s.ctx, attrs); err == nil {
		leaf := tlsLeaf(existing)
		sansMatch := leaf != nil && presentsSANs(leaf, dnsNames, ipAddrs)
		inPeriod := leaf != nil && withinValidity(leaf, time.Now())
		if inPeriod && sansMatch && tlsKeyMatchesLeaf(existing) {
			s.logger.Info("TLS server certificate already exists", "cn", serverCN)
			return nil
		}
		switch {
		case leaf == nil:
			s.logger.Warn("TLS server certificate exists but carries no leaf to inspect; reissuing", "cn", serverCN)
		case !inPeriod:
			s.logger.Warn("TLS server certificate is outside its validity period; reissuing",
				"cn", serverCN, "not_before", leaf.NotBefore, "not_after", leaf.NotAfter)
		case sansMatch:
			s.logger.Warn("TLS server certificate exists but its key is another one; reissuing", "cn", serverCN)
		default:
			s.logger.Info("TLS server certificate no longer presents the configured SANs; reissuing",
				"cn", serverCN, "have_dns", leaf.DNSNames, "want_dns", dnsNames)
		}
		stale = true
	}

	sanIPs := make([]string, 0, len(ipAddrs))
	for _, ip := range ipAddrs {
		sanIPs = append(sanIPs, ip.String())
	}
	request := &ca.CertificateRequest{
		Subject: ca.Subject{
			CommonName:   serverCN,
			Organization: identity.Subject.Organization,
			Country:      identity.Subject.Country,
		},
		SANS:     &ca.SubjectAlternativeNames{DNS: dnsNames, IPs: sanIPs},
		Valid:    s.config.CA.DefaultValidityDays,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		// The server's own certificate belongs to the system tenant.
		TenantID: qrdbsdk.SystemTenantID,
	}

	// The key comes after everything that can be refused without one: a
	// deployment that waits for its issuer certificate gets that answer, not
	// the key service's about a key it cannot use yet.
	if err := s.checkTLSIssuance(xkmsCA, request); err != nil {
		return &ErrTLSCertOp{Operation: "issue TLS server certificate", Err: err}
	}
	// The CA issues for the attributes the key was found under: without any it
	// asks for an ECDSA P-256 key, which an operator's RSA key is not. An old
	// certificate stays until there is a key to replace it with.
	keyAttrs, err := s.claimTLSServerKey(xkmsCA, serverCN, keystoreType)
	if err != nil {
		return err
	}
	request.KeyAttributes = keyAttrs
	retired := false
	if stale {
		if err := s.retireTLSServerCert(xkmsCA, serverCN, keystoreType); err != nil {
			return err
		}
		retired = true
	}

	s.logger.Info("Issuing TLS server certificate from CA", "cn", serverCN)

	issued, err := xkmsCA.IssueCertificateWithProfile(s.ctx, request, "server")
	if errors.Is(err, ca.ErrCertificateAlreadyExists) {
		// Stale state: the CA's certStore has a certificate the backend lacks
		// (volumes partially cleaned between runs). It is synced to the
		// backend only while it is within its validity period and presents
		// the configured SANs; otherwise it is as stale as any other and is
		// retired and reissued, or an upgraded node would keep the old names
		// through this path too.
		existing, gerr := xkmsCA.CertStore().GetCertificate(serverCN)
		if gerr != nil {
			return &ErrTLSCertOp{Operation: "retrieve existing TLS cert from CA certStore", Err: gerr}
		}
		switch {
		case !withinValidity(existing, time.Now()):
			s.logger.Warn("TLS server certificate in the CA certStore is outside its validity period; reissuing",
				"cn", serverCN, "not_before", existing.NotBefore, "not_after", existing.NotAfter)
		case presentsSANs(existing, dnsNames, ipAddrs):
			if err := s.syncExistingTLSCert(xkmsCA, serverCN, keystoreType); err != nil {
				return err
			}
			// The certificate is of use only with its key: a start that
			// ended between issuance and adoption, or a wipe that spared
			// the certificate alone, leaves it without one.
			if loads, err := s.tlsServerCertLoads(xkmsCA, serverCN, keystoreType); err != nil || loads {
				return err
			}
			s.logger.Warn("TLS server certificate in the CA certStore has no key or another one; reissuing", "cn", serverCN)
		default:
			s.logger.Info("TLS server certificate in the CA certStore no longer presents the configured SANs; reissuing",
				"cn", serverCN, "have_dns", existing.DNSNames, "want_dns", dnsNames)
		}
		if err := s.retireTLSServerCert(xkmsCA, serverCN, keystoreType); err != nil {
			return err
		}
		retired = true
		issued, err = xkmsCA.IssueCertificateWithProfile(s.ctx, request, "server")
	}
	if err != nil {
		return &ErrTLSCertOp{Operation: "issue TLS server certificate", Err: err}
	}
	if err := s.checkTLSServerKey(xkmsCA, request.KeyAttributes, keystoreType, issued.Certificate); err != nil {
		return err
	}

	// Store the issued cert in the backend's cert storage so that
	// ca.TLSCertificate() → keyStore.GetTLSCertificate() can find it.
	// The CA stores certs in its own certStore, but GetTLSCertificate
	// looks in the compositeBackend's certStorage (separate storage).
	// After a reissue the chain must land too: GetTLSCertificate prefers
	// the stored chain, and a stale chain would pair the old leaf with the
	// new key.
	if err := s.storeTLSCertInBackend(s.ctx, xkmsCA, serverCN, keystoreType, issued.Certificate, retired); err != nil {
		return err
	}

	s.logger.Info("TLS server certificate issued", "cn", serverCN)
	return nil
}

// withinValidity reports whether cert is valid at now, both ends of its
// validity period included (RFC 5280 section 4.1.2.5).
func withinValidity(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && !now.After(cert.NotAfter)
}

// tlsServerBackend returns the backend that holds the TLS server certificate
// and its key: the CA's own keystore, out of which the CA serves them. On a
// cluster that is the replicated keystore of the cluster CA and not the node's
// backend of the same store type, where a certificate would never be found
// again.
func (s *Server) tlsServerBackend(xkmsCA tlsBootstrapCA, keystoreType types.StoreType) (xkms.Backend, error) {
	if backend := xkmsCA.KeyStore(); backend != nil {
		return backend, nil
	}
	if backend := s.backends[string(keystoreType)]; backend != nil {
		return backend, nil
	}
	return nil, &ErrBackendNotAvailable{Backend: string(keystoreType), Purpose: "TLS cert storage"}
}

// useCurrentTLSServerKey makes the server use the version of its TLS key that
// is current in the key-version record. XKMSService.RotateKey leaves the key
// tls.server_cn names as it is, makes another backend key and records that one
// as current. A record is about a backend the service rotates keys in, so the
// replicated keystore of a cluster CA, which is none, holds version 1 alone.
//
// The version is looked up here once, and the certificate is stored and loaded
// for that one: a rotation in between would leave the listener without a
// certificate until the next issuance.
func (s *Server) useCurrentTLSServerKey(xkmsCA tlsBootstrapCA, serverCN string, keystoreType types.StoreType) error {
	name := serverCN
	if s.keyVersions != nil {
		backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
		if err != nil {
			return err
		}
		for backendName, registered := range s.backends {
			if registered != backend {
				continue
			}
			record, _, err := s.keyVersions.Load(s.ctx, "", backendName, serverCN)
			var unholdable *keyversion.InvalidRecordKeyError
			if errors.As(err, &unholdable) && unholdable.Value == serverCN {
				// The store can hold no record of such a name, one with a
				// slash for example, so its key was never rotated.
				break
			}
			if err != nil {
				return &ErrTLSCertOp{Operation: "read the current version of TLS server key " + strconv.Quote(serverCN), Err: err}
			}
			name = keyversion.Name(serverCN, record.Current)
			break
		}
	}
	s.tlsServerKey.Store(&name)
	return nil
}

// tlsServerKeyName returns the backend name of the key the TLS server
// certificate is for, under which the backend holds the certificate too. The
// subject of the certificate, and its name in the CA's certStore, stay
// serverCN.
func (s *Server) tlsServerKeyName(serverCN string) string {
	if name := s.tlsServerKey.Load(); name != nil {
		return *name
	}
	return serverCN
}

// adoptTLSServerKey writes back the lost metadata record of the key attrs
// names. A remote key service keeps that key through a wipe of the data
// directory and issuance would find it there by name, but the TLS certificate
// is loaded through the record: without it the server would present its bootstrap certificate for
// good (go-xkms#3061). It reports whether the key has a record now: it was
// not adopted when the CA's key is not in external custody, the backend
// cannot adopt keys or the key service holds no such key, and none of these
// is an error.
func (s *Server) adoptTLSServerKey(xkmsCA tlsBootstrapCA, attrs *types.KeyAttributes, keystoreType types.StoreType) (bool, error) {
	backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
	if err != nil {
		return false, err
	}
	adopter, ok := backend.(types.KeyAdopter)
	if !ok || attrs == nil || !s.takesOverKeys() {
		return false, nil
	}
	err = adopter.AdoptKey(s.ctx, attrs)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, backendpkg.ErrNotSupported), errors.Is(err, backendpkg.ErrKeyNotFound):
		return false, nil
	default:
		return false, &ErrTLSCertOp{Operation: "adopt TLS server key", Err: err}
	}
}

// takesOverKeys reports whether the selected CA identity keeps its key in
// external custody. Only then does the server take over a key it has no
// record of: two deployments in one cloud account would share it otherwise.
func (s *Server) takesOverKeys() bool {
	keys := s.config.CA.Identity[s.config.CA.SelectedCA].Keys
	return len(keys) > 0 && keys[0] != nil && keys[0].Custody.IsExternal()
}

// checkTLSIssuance reports why xkmsCA cannot issue for request, as far as
// that can be told before there is a key: the CA waits for its issuer
// certificate, or the request is not valid.
func (s *Server) checkTLSIssuance(xkmsCA tlsBootstrapCA, request *ca.CertificateRequest) error {
	_, err := xkmsCA.CACertificate()
	if errors.Is(err, ca.ErrAwaitingIssuedCA) {
		// Reading the certificate only looks at the state. The issuer may
		// have been imported since, with CAs under it still to be made, and
		// only an issuing call makes them. This one names no public key, so
		// it ends there: it asks for one before it does anything else.
		_, err = xkmsCA.IssueCertificateForKey(s.ctx, request, nil)
		if errors.Is(err, ca.ErrPublicKeyRequired) {
			err = nil
		}
	}
	if err != nil {
		return err
	}
	return request.Validate()
}

// claimTLSServerKey makes sure, unless the server takes over keys, that the
// key issuance finds under the TLS server's name is this deployment's own. A
// missing key is made here and not left to issuance, which would take a key
// that another deployment makes in the meantime and does not insist on the
// name. Whoever made the key, the record says whose it is, so it is asked for
// once more: a key service may refuse a second key of the name or answer with
// the one it has, and another node of this cluster may have been first. A
// server that takes over keys adopts one that is there, and fails when it
// cannot. It returns the attributes to issue with. They are nil for a backend
// that cannot tell whose a key is, unless the key was rotated: without any,
// issuance uses the key that has the server's name.
func (s *Server) claimTLSServerKey(xkmsCA tlsBootstrapCA, serverCN string, keystoreType types.StoreType) (*types.KeyAttributes, error) {
	backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
	if err != nil {
		return nil, err
	}
	keyName := s.tlsServerKeyName(serverCN)
	_, adopts := backend.(types.KeyAdopter)
	if !adopts && keyName == serverCN {
		return nil, nil
	}
	var owned *types.KeyAttributes
	candidates, err := s.tlsServerKeyCandidates(serverCN)
	if err == nil {
		owned, err = s.ownedTLSServerKey(backend, candidates)
	}
	switch {
	case !adopts && err == nil && owned == nil:
		return tlsServerKeyAttributes(keyName), nil
	case err != nil && adopts && s.takesOverKeys():
		// The record says which version of the key the server signs with, so
		// nothing is issued before there is one: a certificate for another
		// version would be kept and never load. A key service that does not
		// answer stops the start here, and the next one tries again.
		failed := []error{err}
		for _, attrs := range candidates {
			adopted, err := s.adoptTLSServerKey(xkmsCA, attrs, keystoreType)
			if adopted {
				return s.ownedTLSServerKey(backend, candidates)
			}
			failed = append(failed, err)
		}
		return nil, errors.Join(failed...)
	case err != nil || owned != nil:
		return owned, err
	}
	// External custody is what the providers call a key that has to be found
	// by its name after its record is lost: where the name is one apart from
	// the key, as an AWS KMS alias is, the create fails when it cannot have
	// it and removes the key it made.
	create := tlsServerKeyAttributes(keyName)
	create.Custody = types.KeyCustodyModeExternal
	_, createErr := backend.GenerateECDSA(s.ctx, create)
	owned, err = s.ownedTLSServerKey(backend, candidates)
	switch {
	case owned != nil:
		return owned, nil
	case err != nil && (createErr == nil || !s.takesOverKeys()):
		return nil, errors.Join(err, createErr)
	case createErr == nil:
		createErr = backendpkg.ErrKeyNotFound
	}
	return nil, &ErrTLSCertOp{Operation: "create TLS server key " + strconv.Quote(keyName), Err: createErr}
}

// errTLSServerKeyChanged reports a TLS server certificate that was issued for
// another key, or key version, than the one this deployment loads.
var errTLSServerKeyChanged = errors.New("server: the certificate is for another key than the TLS server key")

// checkTLSServerKey requires cert, which was just issued, to be for the key
// that is loaded under attrs from now on. The key service finds a key by its
// name, and another deployment may have put its own under that name since. The
// next start issues again for a certificate that is refused here.
func (s *Server) checkTLSServerKey(xkmsCA tlsBootstrapCA, attrs *types.KeyAttributes, keystoreType types.StoreType, cert *x509.Certificate) error {
	backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
	if err != nil {
		return err
	}
	if _, ok := backend.(types.KeyAdopter); !ok || attrs == nil {
		return nil
	}
	signer, err := backend.Signer(s.ctx, attrs)
	switch {
	case errors.Is(err, backendpkg.ErrNotSupported), errors.Is(err, backendpkg.ErrOperationNotSupported),
		errors.Is(err, xkms.ErrNotSupported):
		return nil
	case err != nil:
		return &ErrTLSCertOp{Operation: "load TLS server key " + strconv.Quote(attrs.CN), Err: err}
	}
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return &ErrTLSCertOp{Operation: "check TLS server key " + strconv.Quote(attrs.CN), Err: errTLSServerKeyChanged}
	}
	return nil
}

// ownedTLSServerKey returns the one of candidates under which this deployment
// has a record of a TLS server key; nil means that there is no such key. It
// fails when the key service holds one without a record here: a certificate
// for it could never be loaded. A key service finds a key by its name alone
// and signs with the algorithm of the attributes, so the candidate has to have
// the algorithm of the key, and its curve where one of them has.
func (s *Server) ownedTLSServerKey(backend xkms.Backend, candidates []*types.KeyAttributes) (*types.KeyAttributes, error) {
	var sameAlgorithm *types.KeyAttributes
	var other error
	for _, attrs := range candidates {
		if owned, err := s.ownsKey(backend, attrs); err != nil {
			return nil, err
		} else if !owned {
			continue
		}
		signer, err := backend.Signer(s.ctx, attrs)
		switch {
		case errors.Is(err, backendpkg.ErrNotSupported), errors.Is(err, backendpkg.ErrOperationNotSupported),
			errors.Is(err, xkms.ErrNotSupported):
			return attrs, nil
		case err != nil:
			return nil, &ErrTLSCertOp{Operation: "load TLS server key " + strconv.Quote(attrs.CN), Err: err}
		}
		algorithm := x509.UnknownPublicKeyAlgorithm
		sameCurve := true
		switch pub := signer.Public().(type) {
		case *rsa.PublicKey:
			algorithm = x509.RSA
		case ed25519.PublicKey:
			algorithm = x509.Ed25519
		case *ecdsa.PublicKey:
			algorithm = x509.ECDSA
			sameCurve = attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve == pub.Curve
		}
		switch {
		case algorithm != attrs.KeyAlgorithm:
			other = &ErrTLSCertOp{
				Operation: "use TLS server key " + strconv.Quote(attrs.CN),
				Err: &errs.Detail{
					Err:    backendpkg.ErrInvalidKeyType,
					Detail: fmt.Sprintf("the key is %s, which is neither ECDSA nor the algorithm of the CA's key", algorithm),
				},
			}
		case sameCurve:
			return attrs, nil
		default:
			sameAlgorithm = attrs
		}
	}
	if sameAlgorithm != nil {
		return sameAlgorithm, nil
	}
	return nil, other
}

// ownsKey reports whether this deployment has a record of the key attrs names,
// and fails where ownedTLSServerKey does. A lookup that fails for another
// reason than a missing key is an error, but a backend that cannot look a key
// up counts as having it. For a server that takes over keys a destroyed key is
// none, so that a new one is made.
func (s *Server) ownsKey(backend xkms.Backend, attrs *types.KeyAttributes) (bool, error) {
	_, lookupErr := backend.GetKey(s.ctx, attrs)
	noRecord := errors.Is(lookupErr, backendpkg.ErrKeyNotFound)
	switch {
	case lookupErr == nil, errors.Is(lookupErr, backendpkg.ErrNotSupported),
		errors.Is(lookupErr, backendpkg.ErrOperationNotSupported), errors.Is(lookupErr, xkms.ErrNotSupported):
		return true, nil
	case !noRecord && !s.takesOverKeys():
		return false, &ErrTLSCertOp{Operation: "look up TLS server key " + strconv.Quote(attrs.CN), Err: lookupErr}
	}
	// The signer asks where the key is held, and says what the lookup may hide
	// about why it cannot read the key.
	_, err := backend.Signer(s.ctx, attrs)
	switch {
	case noRecord && errors.Is(err, backendpkg.ErrKeyNotFound),
		s.takesOverKeys() && errors.Is(err, backenderr.ErrKeyDestroyed):
		return false, nil
	case !noRecord:
		return false, &ErrTLSCertOp{Operation: "look up TLS server key " + strconv.Quote(attrs.CN), Err: errors.Join(lookupErr, err)}
	case err != nil:
		return false, &ErrTLSCertOp{Operation: "look up TLS server key " + strconv.Quote(attrs.CN), Err: err}
	}
	detail := "the key service holds this key but this deployment has no record of it"
	if !s.takesOverKeys() {
		detail += "; set custody: external on the key of the selected CA identity to take it over, or set another tls.server_cn"
	}
	return false, &ErrTLSCertOp{
		Operation: "use TLS server key " + strconv.Quote(attrs.CN),
		Err:       &errs.Detail{Err: backendpkg.ErrKeyAlreadyExists, Detail: detail},
	}
}

// tlsServerCertLoads reports whether the stored TLS server certificate loads
// together with its own key, and adopts a key whose record is lost. False
// means that the key or the certificate is gone, or that the key belongs to
// another certificate, so only a new certificate helps. Every other failure
// is an error: the key service may only be out of reach, and a certificate
// whose key is intact must not be thrown away for that. The key may be any of
// tlsServerKeyCandidates, so all of them have to fail.
func (s *Server) tlsServerCertLoads(xkmsCA tlsBootstrapCA, serverCN string, keystoreType types.StoreType) (bool, error) {
	candidates, err := s.tlsServerKeyCandidates(serverCN)
	if err != nil {
		return false, err
	}
	var failed []error
	for _, attrs := range candidates {
		loads, err := s.tlsServerCertLoadsWith(xkmsCA, attrs, keystoreType)
		if loads {
			return true, nil
		}
		failed = append(failed, err)
	}
	return false, errors.Join(failed...)
}

// tlsServerCertLoadsWith is tlsServerCertLoads for the key attrs names.
func (s *Server) tlsServerCertLoadsWith(xkmsCA tlsBootstrapCA, attrs *types.KeyAttributes, keystoreType types.StoreType) (bool, error) {
	cert, err := xkmsCA.TLSCertificate(s.ctx, attrs)
	if err != nil {
		adopted, adoptErr := s.adoptTLSServerKey(xkmsCA, attrs, keystoreType)
		if adoptErr != nil {
			return false, adoptErr
		}
		if !adopted {
			return false, s.tlsServerCertGone(xkmsCA, attrs, keystoreType, err)
		}
		if cert, err = xkmsCA.TLSCertificate(s.ctx, attrs); err != nil {
			return false, &ErrTLSCertOp{Operation: "load TLS server certificate with its key", Err: err}
		}
	}
	return tlsKeyMatchesLeaf(cert), nil
}

// tlsServerCertGone returns nil when the backend proves that the TLS server
// key attrs names or its certificate is gone, and otherwise loadErr, with which the
// certificate failed to load, as an error. The CA reports a missing key and
// an unreachable key service alike, so the backend itself is asked. Its key
// lookup alone proves no loss: a backend over a remote key service reports a
// missing local record as a missing key, before it asks the service.
func (s *Server) tlsServerCertGone(xkmsCA tlsBootstrapCA, attrs *types.KeyAttributes, keystoreType types.StoreType, loadErr error) error {
	backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
	if err != nil {
		return err
	}
	_, cause := backend.GetKey(s.ctx, attrs)
	if cause != nil {
		// The signer asks where the key is held, and says what a backend may
		// hide about why it cannot read the key.
		_, signErr := backend.Signer(s.ctx, attrs)
		switch {
		case errors.Is(signErr, backendpkg.ErrKeyNotFound), errors.Is(signErr, backenderr.ErrKeyDestroyed):
			return nil
		case signErr == nil && errors.Is(cause, backendpkg.ErrKeyNotFound):
			cause = &errs.Detail{Err: cause, Detail: "the key exists but this deployment has no record of it"}
		}
		cause = errors.Join(cause, signErr)
	} else if _, cause = backend.GetCert(s.ctx, attrs.CN); errors.Is(cause, xkms.ErrCertNotFound) ||
		errors.Is(cause, certstore.ErrCertNotFound) || errors.Is(cause, storage.ErrNotFound) || errors.Is(cause, os.ErrNotExist) {
		return nil
	}
	return &ErrTLSCertOp{Operation: "load TLS server certificate with its key", Err: errors.Join(loadErr, cause)}
}

// tlsServerKeyCandidates returns the attributes the key of the TLS server
// certificate may be held under, in the order loadCATLSServerCert tries them:
// those the server issues with and, for a key an operator made, those of the
// CA's key. An identity without a key configuration names no second one.
func (s *Server) tlsServerKeyCandidates(serverCN string) ([]*types.KeyAttributes, error) {
	keyName := s.tlsServerKeyName(serverCN)
	candidates := []*types.KeyAttributes{tlsServerKeyAttributes(keyName)}
	keys := s.config.CA.Identity[s.config.CA.SelectedCA].Keys
	if len(keys) == 0 || keys[0] == nil {
		return candidates, nil
	}
	attrs, err := s.operatorTLSServerKeyAttributes(keyName)
	if err != nil {
		return nil, &ErrTLSCertOp{Operation: "build TLS key attributes from CA config", Err: err}
	}
	return append(candidates, attrs), nil
}

// operatorTLSServerKeyAttributes names a TLS server key an operator made: it
// has the attributes of the CA's key under the server's name.
func (s *Server) operatorTLSServerKeyAttributes(serverCN string) (*types.KeyAttributes, error) {
	identity := s.config.CA.Identity[s.config.CA.SelectedCA]
	attrs, err := types.KeyAttributesFromConfig(s.ctx, identity.Keys[0])
	if err != nil {
		return nil, err
	}
	attrs.CN = serverCN
	attrs.StoreType = identity.GetStoreType()
	attrs.KeyType = types.KeyTypeTLS
	// The handle is where the CA's own key is kept: a lookup that carried it
	// would sign the handshake with the CA key.
	attrs.TPMAttributes = nil
	return attrs, nil
}

// tlsServerKeyAttributes names the key the server makes for its TLS
// certificate, the way the CA does when it issues for a request without key
// attributes. A software key is stored under all of them, so a
// lookup by name alone does not find it.
func tlsServerKeyAttributes(serverCN string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            serverCN,
		KeyAlgorithm:  x509.ECDSA,
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		Hash:          crypto.SHA256,
	}
}

// tlsKeyMatchesLeaf reports whether the private key of cert is the one its
// presented certificate was issued for.
func tlsKeyMatchesLeaf(cert tls.Certificate) bool {
	leaf := tlsLeaf(cert)
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if leaf == nil || !ok {
		return false
	}
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(signer.Public())
}

// tlsLeaf returns the certificate a TLS server would actually present: the
// first entry of the Certificate slice, which the backend assembles from a
// stored chain when it has one. The pre-parsed Leaf is only a fallback,
// because the backend sets it from the standalone certificate, and judging
// health by it would let a stale chain pass unnoticed.
func tlsLeaf(cert tls.Certificate) *x509.Certificate {
	if len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			return leaf
		}
	}
	return cert.Leaf
}

// presentsSANs reports whether a certificate the CA issued presents exactly
// the names and addresses dns and ips ask for. The CA writes each of them
// twice, once from the request and once from the signing options, and
// certSANsMatch counts: a certificate with one repeated name would pass for
// stale and be issued anew at every start.
func presentsSANs(cert *x509.Certificate, dns []string, ips []net.IP) bool {
	return certSANsMatch(&x509.Certificate{
		DNSNames:    distinctNames(cert.DNSNames),
		IPAddresses: distinctIPs(cert.IPAddresses),
	}, distinctNames(dns), distinctIPs(ips))
}

// distinctNames returns names sorted, each of them once.
func distinctNames(names []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(names)))
}

// distinctIPs returns ips sorted, each of them once whether it is written in
// four bytes or in sixteen.
func distinctIPs(ips []net.IP) []net.IP {
	return slices.CompactFunc(slices.SortedFunc(slices.Values(ips), func(a, b net.IP) int {
		return bytes.Compare(a.To16(), b.To16())
	}), net.IP.Equal)
}

// retireTLSServerCert removes a server certificate whose SANs no longer match
// configuration from both places it lives -- the CA's certStore, which is
// what makes IssueCertificateWithProfile refuse a second certificate for the
// CN, and the backend's cert storage, which is what TLSCertificate serves --
// so the reissue that follows starts clean.
func (s *Server) retireTLSServerCert(xkmsCA tlsBootstrapCA, serverCN string, keystoreType types.StoreType) error {
	// Either store may already lack the certificate -- the split-store
	// states this path recovers from -- and absence is exactly what
	// retirement wants.
	if store := xkmsCA.CertStore(); store != nil {
		if err := store.DeleteCertificate(serverCN); err != nil && !errors.Is(err, certstore.ErrCertNotFound) {
			return &ErrTLSCertOp{Operation: "retire stale TLS cert from CA certStore", Err: err}
		}
	}
	backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
	if err != nil {
		return err
	}
	if err := backend.DeleteCert(s.ctx, s.tlsServerKeyName(serverCN)); err != nil &&
		!errors.Is(err, xkms.ErrCertNotFound) && !errors.Is(err, storage.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
		return &ErrTLSCertOp{Operation: "retire stale TLS cert from backend", Err: err}
	}
	return nil
}

// syncExistingTLSCert handles the case where the CA's certStore already has a TLS
// certificate (from a previous run) but the backend's certStorage doesn't. This
// happens when Docker volumes are partially cleaned between runs. The function
// retrieves the existing cert from the CA's certStore and stores it in the backend.
func (s *Server) syncExistingTLSCert(xkmsCA tlsBootstrapCA, serverCN string, keystoreType types.StoreType) error {
	s.logger.Info("TLS cert exists in CA but not in backend, syncing", "cn", serverCN)

	cert, err := xkmsCA.CertStore().GetCertificate(serverCN)
	if err != nil {
		return &ErrTLSCertOp{Operation: "retrieve existing TLS cert from CA certStore", Err: err}
	}

	// A sync repairs a split state; the chain the backend will prefer has to
	// land with the leaf, or a stale chain could outlive this repair.
	if err := s.storeTLSCertInBackend(s.ctx, xkmsCA, serverCN, keystoreType, cert, true); err != nil {
		return err
	}

	s.logger.Info("TLS server certificate synced from CA to backend", "cn", serverCN)
	return nil
}

// storeTLSCertInBackend stores a TLS certificate and its chain in the backend's
// cert storage so that ca.TLSCertificate() → keyStore.GetTLSCertificate() can
// find it. The CA stores certs in its own certStore, but GetTLSCertificate looks
// in the compositeBackend's certStorage (separate storage).
//
// chainRequired makes a chain persistence failure fatal. It is set after a
// stale certificate was retired: GetTLSCertificate prefers the stored chain,
// so a chain that failed to update would pair the old leaf with the new key
// and break every handshake. On a first issuance a missing chain only
// degrades to serving the leaf alone.
func (s *Server) storeTLSCertInBackend(ctx context.Context, xkmsCA tlsBootstrapCA, serverCN string, keystoreType types.StoreType, cert *x509.Certificate, chainRequired bool) error {
	backend, err := s.tlsServerBackend(xkmsCA, keystoreType)
	if err != nil {
		return err
	}

	keyName := s.tlsServerKeyName(serverCN)

	// Everything the chain needs is loaded before the backend is touched, so
	// a required chain that cannot be built leaves the backend exactly as it
	// was: no half-replaced state for the next start to read as healthy.
	caCert, caErr := xkmsCA.CACertificate()
	if caErr != nil || caCert == nil {
		if chainRequired {
			cause := caErr
			if cause == nil {
				cause = ErrTLSCertChainCAUnavailable
			}
			return &ErrTLSCertOp{Operation: "load CA certificate for the reissued TLS cert chain", Err: cause}
		}
		// First issuance without a CA certificate: the leaf alone is served.
		if err := backend.SaveCert(ctx, keyName, cert); err != nil {
			return &ErrTLSCertOp{Operation: "store TLS cert in backend", Err: err}
		}
		s.logger.Warn("TLS cert chain not stored: CA certificate unavailable", "error", caErr)
		return nil
	}
	chain := []*x509.Certificate{cert, caCert}

	if chainRequired {
		// The backend prefers a stored chain over the standalone leaf when
		// it assembles the served certificate, so after a retirement the
		// chain is replaced FIRST: if that fails nothing has changed, and
		// the stale chain can never be paired with a new leaf.
		if err := backend.SaveCertChain(ctx, keyName, chain); err != nil {
			return &ErrTLSCertOp{Operation: "store reissued TLS cert chain in backend", Err: err}
		}
		if err := backend.SaveCert(ctx, keyName, cert); err != nil {
			return &ErrTLSCertOp{Operation: "store reissued TLS cert in backend", Err: err}
		}
		return nil
	}

	if err := backend.SaveCert(ctx, keyName, cert); err != nil {
		return &ErrTLSCertOp{Operation: "store TLS cert in backend", Err: err}
	}
	if chainErr := backend.SaveCertChain(ctx, keyName, chain); chainErr != nil {
		s.logger.Warn("Failed to store TLS cert chain in backend", "error", chainErr)
	}
	return nil
}

// ErrServerShutdown is returned by Start once Shutdown has been called: a
// server is not restarted after Shutdown.
var ErrServerShutdown = errors.New("server: start after shutdown")

// Start starts all enabled protocol servers. The setup runs once: a repeated
// or concurrent call waits until the first call's setup has finished and
// returns that call's result. A failed first Start is final: later calls
// return the same error and never retry the setup; build a new Server to try
// again. A panic during the setup is recovered and returned as the error.
// Start after Shutdown returns ErrServerShutdown.
func (s *Server) Start() error {
	if s.shutdownCalled.Load() {
		return ErrServerShutdown
	}
	s.startOnce.Do(func() {
		defer func() {
			if r := recover(); r != nil {
				s.startErr = fmt.Errorf("server: start panicked: %v", r)
			}
		}()
		s.startErr = s.start()
	})
	return s.startErr
}

// start is Start's setup, run once per server by Start.
func (s *Server) start() error {
	s.logger.Info("Starting xkms server...")

	// Initialize CA bundler from TLS configuration so REST, gRPC, and Noise
	// subsystems can serve the CA certificate bundle for trust bootstrap.
	if s.config.TLS.Enabled && s.config.TLS.CAFile != "" {
		bundler, err := newTLSCABundler(s.config.TLS.CAFile)
		if err != nil {
			s.logger.Warn("Failed to initialize CA bundler", slog.Any("error", err))
		} else {
			rest.SetCABundler(bundler)
			s.grpcCABundler = bundler
			s.bootstrapBundler.Store(bundler)
			s.logger.Info("CA bundler initialized from TLS CA file", "ca_file", s.config.TLS.CAFile)
		}
	} else if s.config.TLS.Enabled && s.ca != nil {
		// When using CA-backed TLS (no CAFile), create bundler from the CA
		// instance. A CA still waiting for its offline import publishes its
		// bundle, and starts a held-back Noise listener, once the import
		// completes (publishPendingCABundle, #3426).
		s.caReadyMu.Lock()
		if s.ca.IsInitialized() {
			s.publishCAInstanceBundler()
		} else {
			s.caBundlePending = true
		}
		s.caReadyMu.Unlock()
	}

	// Initialize metrics if enabled
	if s.config.Metrics.Enabled {
		if err := s.initializeMetrics(); err != nil {
			s.logger.Error("Failed to initialize metrics", slog.Any("error", err))
			return &ErrServiceInit{Service: "metrics", Err: err}
		}
	}

	// Serving runs exclusively on the unified API server: the embedded
	// qrdb node's multi-protocol server took xkmsd's REST/gRPC/MCP ports
	// and the Unix socket during node construction (buildXKMSQRDBConfig;
	// config.Validate guarantees datastore.mode "standalone" + TLS) and
	// serves the xkms capability plane through the registered
	// ServiceModule, behind one authentication chain on every transport.
	// HTTP/3 on the REST port (advertised via Alt-Svc) follows rest.http3.
	// The loopback desktop engine is the one NodeServing() deployment
	// that does NOT reach this node's own listeners (Config.LoopbackDesktop
	// -- see buildXKMSQRDBConfig): it forces Protocols.REST on but serves
	// REST itself on an injected, pre-bound listener instead.
	if s.config.NodeServing() && !s.config.LoopbackDesktop {
		s.logger.Info("unified API server: embedded qrdb node serves the xkms protocols via the xkms ServiceModule",
			"rest_port", s.config.Server.RESTPort,
			"grpc_port", s.config.Server.GRPCPort,
			"mcp_port", s.config.Server.MCPPort,
			"unix", s.config.Protocols.Unix,
			"rest_http3", s.config.REST.HTTP3Enabled())
	}

	// Loopback desktop engine: serve REST on the injected pre-bound
	// listener (127.0.0.1:0) only. Network REST is the unified server's.
	if s.restListener != nil {
		s.wg.Add(1)
		go s.startREST()
	}

	// Sweep abandoned WebAuthn ceremony sessions for the life of the
	// server; Shutdown stops the sweeper (s.ctx) and waits for it (s.wg).
	s.startWebAuthnSessionSweeper()

	// Purge keys past their deletion date for the life of the server.
	s.startKeyPurge()

	// Rotate keys whose policy asks for automatic rotation once they are
	// due, for the life of the server.
	s.startKeyRotation()

	// Start Noise bootstrap server if enabled
	if s.config.Protocols.Noise {
		// A CA still waiting for its offline import has no bundle to serve
		// yet: the listener starts once publishPendingCABundle publishes it
		// (#3426), instead of exiting now for lack of a bundler.
		s.caReadyMu.Lock()
		if s.caBundlePending {
			s.noiseDeferred = true
			s.caReadyMu.Unlock()
		} else {
			s.caReadyMu.Unlock()
			s.wg.Add(1)
			go s.startNoiseBootstrap()
		}
	}

	// Start metrics server if enabled
	if s.config.Metrics.Enabled {
		s.wg.Add(1)
		go s.startMetrics()

		s.wg.Add(1)
		go s.startBackendMetrics()
	}

	// Mark service as fully started for startup probes
	if s.healthChecker != nil {
		s.healthChecker.MarkStarted()
		s.logger.Info("Health checker marked as started")
	}

	s.logger.Info("All servers started successfully")

	return nil
}

// startWebAuthnSessionSweeper runs the WebAuthn service's session sweeper
// on a goroutine owned by the server lifecycle: it stops when Shutdown
// cancels s.ctx, and Shutdown's s.wg.Wait joins it. The server is the single
// owner of the sweeper because it owns the one WebAuthn service shared by
// the REST browser ceremony and the SDK ceremony. A no-op when WebAuthn is
// not enabled.
func (s *Server) startWebAuthnSessionSweeper() {
	if s.webauthnService == nil {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if s.webauthnTenants != nil {
			// Sweeps the system, decoy and every cached tenant service.
			s.webauthnTenants.SweepSessions(s.ctx, webauthn.DefaultSessionSweepInterval)
			return
		}
		s.webauthnService.SweepSessions(s.ctx, webauthn.DefaultSessionSweepInterval)
	}()
}

// keyPurgeInterval is how often the daemon purges keys past their deletion date.
const keyPurgeInterval = time.Hour

// startKeyPurge purges keys past their deletion date every keyPurgeInterval
// (keyPurgeEvery when a test sets it) until Shutdown; each node purges and a
// purge is idempotent.
func (s *Server) startKeyPurge() {
	if s.xkmsService == nil {
		return
	}
	every := s.keyPurgeEvery
	if every <= 0 {
		every = keyPurgeInterval
	}
	ticker := time.NewTicker(every)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer ticker.Stop()
		s.xkmsService.RunKeyPurge(s.ctx, ticker.C)
	}()
}

// keyRotationInterval is how often the daemon rotates keys whose automatic
// rotation is due.
const keyRotationInterval = time.Minute

// startKeyRotation rotates keys whose automatic rotation is due every
// keyRotationInterval (keyRotationEvery when a test sets it) until Shutdown.
// Each node ticks; a due key is judged again under its claim, so it is
// rotated once whichever nodes tick.
func (s *Server) startKeyRotation() {
	if s.xkmsService == nil {
		return
	}
	every := s.keyRotationEvery
	if every <= 0 {
		every = keyRotationInterval
	}
	ticker := time.NewTicker(every)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer ticker.Stop()
		s.xkmsService.RunKeyRotation(s.ctx, ticker.C)
	}()
}

// XKMSService returns the composed XKMSService reference under the
// server lock, or nil while composition is still running. The module's
// lazy resolvers read through this so the unified server's concurrent RPCs
// never race the composition-time assignment, and the composing binary hands
// it to the ACME admin plane, whose barrier routes operate the system
// barrier only through it (go-xkms#1244).
func (s *Server) XKMSService() *xkms.XKMSService {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.xkmsService
}

// ModuleRESTServer resolves the *rest.Server backing the unified-API-server
// module's HTTP surface (pkg/apimodule RegisterHTTP). It prefers the running
// legacy REST server so both surfaces share one handler state; when the
// legacy REST transport is disabled it lazily constructs a non-listening
// rest.Server from the identical configuration. Returns nil while the
// XKMSService is still composing — module routes answer 503 until then.
func (s *Server) ModuleRESTServer() *rest.Server {
	s.mu.Lock()
	if s.restServer != nil {
		srv := s.restServer
		s.mu.Unlock()
		return srv
	}
	composing := s.xkmsService == nil
	s.mu.Unlock()
	if composing {
		return nil
	}

	// A failed build is retried on the next request rather than spent once:
	// a transient failure must not leave the module surface answering 503
	// for the life of the daemon (#3426).
	s.moduleRESTMu.Lock()
	defer s.moduleRESTMu.Unlock()
	s.mu.Lock()
	built := s.moduleREST != nil
	s.mu.Unlock()
	if !built {
		cfg, err := s.buildRESTConfigTLS(false)
		if err != nil {
			s.logger.Error("module REST binding: config build failed; retrying on the next request", slog.Any("error", err))
			return nil
		}
		srv, err := rest.NewServer(cfg)
		if err != nil {
			s.logger.Error("module REST binding: server construction failed; retrying on the next request", slog.Any("error", err))
			return nil
		}
		s.mu.Lock()
		s.moduleREST = srv
		s.mu.Unlock()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.moduleREST != nil {
		return s.moduleREST
	}
	return s.restServer
}

// buildRESTConfig assembles the full REST server configuration from the
// composed server state. It is shared by the legacy in-process REST listener
// (startREST) and the unified-API-server ServiceModule's lazy REST binding
// (pkg/apimodule), so both surfaces are built from identical wiring.
func (s *Server) buildRESTConfig() (*rest.Config, error) {
	return s.buildRESTConfigTLS(true)
}

// buildRESTConfigTLS is buildRESTConfig with the listener TLS configuration
// optional. The unified-API-server module binding (ModuleRESTServer) never
// listens: the unified listener terminates TLS, so its handlers bind without
// a server certificate, which an offline-root CA has not issued until its
// import completes (#3426).
func (s *Server) buildRESTConfigTLS(withTLS bool) (*rest.Config, error) {
	restConfig := &rest.Config{
		Host:            s.config.Server.Host,
		Port:            s.config.Server.RESTPort,
		Backends:        s.backends,
		Version:         getBuildVersion(),
		Authenticator:   s.liveAuthenticator,
		EnableRBAC:      s.config.Auth.EnableRBAC,
		RBACAuthorizer:  s.rbacAuthorizer,
		AuditLogger:     s.auditLogger,
		PasswordStore:   s.passwordStore,
		BarrierRegistry: s.barrierRegistry,
		XKMSService:     s.xkmsService,
		SSHClient:       s.ensureSSHClient(),
	}

	// The tenant lifecycle routes are always authorized against qrdb's RBAC,
	// whatever EnableRBAC says (go-xkms#794).
	if s.qrdbClient != nil {
		restConfig.TenantAuthorizer = auth.NewAuthorizer(s.qrdbClient.RBAC())
	}

	// Embedded web UI: serve the compiled SPA (installed via SetUIAssets)
	// unless the configuration explicitly disables it. The prefix and root
	// redirect come from the ui config section; empty prefix selects the
	// REST transport's default.
	if s.uiAssets != nil && s.config.UIEnabled() {
		restConfig.UI = &rest.UIOptions{
			Enabled:      true,
			PathPrefix:   s.config.UI.PathPrefix,
			Assets:       s.uiAssets,
			RedirectRoot: s.config.UI.RedirectRoot,
		}
	}

	// Cross-origin access is opt-in: without an explicit allowlist the REST
	// router emits no CORS headers and browsers enforce same-origin (the
	// embedded web UI is served same-origin and needs none).
	restConfig.CORS = s.corsOptions()

	// Rate-limit identity: forwarding headers are believed only from the
	// configured reverse proxies (server.trusted_proxies; none by default).
	trustedProxies, err := ratelimit.ParseTrustedProxies(s.config.Server.TrustedProxies)
	if err != nil {
		return nil, &ErrServiceInit{Service: "rest trusted proxies", Err: err}
	}
	restConfig.TrustedProxies = trustedProxies

	// Session-token plane: the issuer behind the login flows plus a
	// dedicated, stricter per-client limiter on the login/refresh/ceremony
	// endpoints (hardware-ceremony endpoints are expensive and the exchange
	// endpoints are unauthenticated by design).
	if s.tokenIssuer != nil {
		restConfig.TokenIssuer = s.tokenIssuer
		restConfig.AuthUserStore = s.mtlsUserStore()

		loginRate := 10
		if s.config.Auth.Session != nil && s.config.Auth.Session.LoginRatePerMin > 0 {
			loginRate = s.config.Auth.Session.LoginRatePerMin
		}
		restConfig.AuthRateLimiter = ratelimit.New(&ratelimit.Config{
			Enabled:           true,
			RequestsPerMinute: loginRate,
		})

		if s.config.Auth.PIVLogin != nil {
			restConfig.PIVLogin = &rest.PIVLoginOptions{
				Enabled:         s.config.Auth.PIVLogin.Enabled,
				TrustedIssuers:  s.config.Auth.PIVLogin.TrustedIssuers,
				AllowUnattested: s.config.Auth.PIVLogin.AllowUnattested,
				TrustDomain:     s.TrustDomain(),
			}
			// The attestation anchors load here, at composition, and only for
			// an enabled exchange: a bundle that does not load fails the daemon
			// with the cause rather than mounting an exchange that would refuse
			// every card, while a stale path under a disabled block is inert,
			// exactly as validation treats it.
			if s.config.Auth.PIVLogin.Enabled {
				roots, intermediates, err := config.LoadPIVAttestationPools(s.config.Auth.PIVLogin)
				if err != nil {
					return nil, &ErrServiceInit{Service: "piv login attestation anchors", Err: err}
				}
				restConfig.PIVLogin.AttestationRoots = roots
				restConfig.PIVLogin.AttestationIntermediates = intermediates

				// Prefer a recorded enrollment level over the certificate
				// chain when xkms itself enrolled the login key. The PIV
				// manager is optional at composition time — a build with no
				// PIV backends configured has none — so its absence here
				// only means RecordedLevel is never wired, not a composition
				// failure: the exchange falls back to the chain-derived
				// decision exactly as it did before this existed.
				if pivManager, pivErr := xkms.GetPIVManager(); pivErr == nil {
					restConfig.PIVLogin.RecordedLevel = func(cert *x509.Certificate) (types.AttestLevel, bool) {
						level, found, lookupErr := pivManager.AttestLevelForCertificate(context.Background(), cert)
						if lookupErr != nil {
							slog.Warn("piv: recorded attest-level lookup failed, falling back to certificate chain",
								"error", lookupErr)
							return types.AttestLevelUnattested, false
						}
						return level, found
					}
				}
			}
		}
	}

	// Pass the XKMSService as CA servicer. The XKMSService wraps the raw CA
	// with transport-level methods (GetCABundle, IssueCertificate, etc.) that
	// match the caServicer interface expected by the REST handlers.
	if s.ca != nil && s.xkmsService != nil {
		restConfig.CA = s.xkmsService
	}

	// Add WebAuthn config if enabled, sharing the single service instance so the
	// REST browser ceremony and the SDK ceremony operate on the same sessions
	// and credentials.
	if s.webauthnConfig != nil {
		restConfig.WebAuthnConfig = s.webauthnConfig
		restConfig.WebAuthnService = s.webauthnService
		restConfig.WebAuthnTenants = s.webauthnTenants
		s.logger.Info("WebAuthn enabled for REST server",
			"rp_id", s.webauthnConfig.RPID)
	}

	// Add TLS config if enabled
	if withTLS && s.config.TLS.Enabled {
		tlsConfig, err := s.buildTLSConfig()
		if err != nil {
			return nil, err
		}
		restConfig.TLSConfig = tlsConfig
	}

	return restConfig, nil
}

// startREST starts the REST API server
func (s *Server) startREST() {
	defer s.wg.Done()

	restConfig, err := s.buildRESTConfig()
	if err != nil {
		s.logger.Error("Failed to build REST server config", slog.Any("error", err))
		return
	}

	// Loopback launcher: serve a pre-bound listener (127.0.0.1:0) instead of
	// binding the configured port, so the desktop standalone engine is
	// off-box unreachable and its ephemeral port is known to the shell.
	if s.restListener != nil {
		restConfig.Listener = s.restListener
	}

	// Create REST server
	restSrv, err := rest.NewServer(restConfig)
	if err != nil {
		s.logger.Error("Failed to create REST server", slog.Any("error", err))
		return
	}

	// Store the server so Shutdown can stop it. If Shutdown already began (ctx
	// cancelled) before we got here, do not start — return so this goroutine
	// releases its wg slot instead of blocking in Start. The pre-bound
	// loopback listener (already open before this goroutine ran; see
	// SetRESTListener) is this goroutine's to close in that case: it is only
	// registered with the stdlib http.Server's listener tracking — which is
	// what Shutdown closes — once Start below calls Serve/ServeTLS, so
	// returning here without closing it would leak the open socket for the
	// life of the process.
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		if s.restListener != nil {
			if cerr := s.restListener.Close(); cerr != nil {
				s.logger.Warn("Failed to close pre-bound REST listener during aborted startup", slog.Any("error", cerr))
			}
		}
		return
	}
	s.restServer = restSrv
	s.mu.Unlock()

	// Configure health checker for REST API
	if s.healthChecker != nil {
		restSrv.SetHealthChecker(s.healthChecker)
		s.logger.Info("Health checker configured for REST server")
	}

	s.logger.Info("Starting REST server",
		"port", s.config.Server.RESTPort,
		"auth", s.authenticator.Name(),
		"rbac", s.config.Auth.EnableRBAC)

	if err := restSrv.Start(); err != nil {
		s.logger.Error("REST server error", slog.Any("error", err))
	}
}

// backendMetricsInterval is how often startBackendMetrics re-probes backend
// health and reconciles the keys/certs gauges.
//
// There is no existing schedule or config to inherit this from: the REST
// readiness health checker (pkg/api/rest/health_handlers.go's ReadyHandler)
// runs s.healthChecker.Ready(ctx) on demand, once per incoming GET
// /health/ready request, not on a timer, and pkg/config's HealthConfig
// carries no interval field. This instead matches the resource collector's
// own interval (metrics.StartResourceCollector(s.ctx, 30*time.Second) in
// initializeMetrics below) so xkms has one periodic-metrics cadence, not two.
const backendMetricsInterval = 30 * time.Second

// backendMetricsProbeTimeout bounds one backend's health probe (ListKeys)
// plus its keys/certs listings so a wedged backend cannot stall the
// periodic refresher beyond this budget. It is applied per backend, not
// once for the whole sweep, so one unresponsive backend does not eat into
// the time budget the sweep would otherwise give its siblings.
const backendMetricsProbeTimeout = 5 * time.Second

// initializeMetrics initializes the metrics subsystem
func (s *Server) initializeMetrics() error {
	s.logger.Info("Initializing metrics...")

	// Enable metrics collection
	metrics.Enable()

	// Start resource collector with 30-second interval
	s.metricsCollector = metrics.StartResourceCollector(s.ctx, 30*time.Second)

	// Seed backend health, keys, and certs gauges synchronously so an
	// immediate scrape reports real values instead of the Prometheus
	// zero-value default; startBackendMetrics refreshes them thereafter.
	s.updateBackendMetrics()

	s.logger.Info("Metrics initialized successfully")
	return nil
}

// startBackendMetrics periodically probes each backend's health through the
// same health.Checker probes REST readiness uses (initializeHealth), and
// refreshes the keys/certs gauges, so /metrics reports real backend state
// instead of the constant "healthy" xkms shipped before go-xkms#720.
func (s *Server) startBackendMetrics() {
	defer s.wg.Done()

	ticker := time.NewTicker(backendMetricsInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.updateBackendMetrics()
		}
	}
}

// updateBackendMetrics runs one round of backend health probes and
// keys/certs gauge reconciliation across every registered backend.
//
// Each backend's ListKeys is called exactly once per tick: the same result
// answers both "is the backend responsive" (health) and "how many keys does
// it hold" (the keys-total gauge reconciliation), rather than probing health
// through s.healthChecker and separately listing again for the count. This
// intentionally does not go through s.healthChecker.Ready(ctx) -- that
// checker exists for REST's on-demand readiness endpoint (see
// backendMetricsInterval's doc comment) and Checker.Ready returns only a
// status/latency/error per check, never the key list a count needs, so
// routing through it here would still cost a second ListKeys per backend.
//
// ListCerts has no equivalent combined use (nothing else on this sweep
// needs a certs health signal), so it remains its own call -- one call per
// backend for keys, one for certs, never two for the same count.
func (s *Server) updateBackendMetrics() {
	for name, b := range s.backends {
		s.probeBackendMetrics(name, b)
	}
}

// probeBackendMetrics runs updateBackendMetrics's per-backend health probe
// and keys/certs gauge reconciliation. Each backend gets its own
// backendMetricsProbeTimeout budget (see that constant's doc comment).
func (s *Server) probeBackendMetrics(name string, b xkms.Backend) {
	ctx, cancel := context.WithTimeout(s.ctx, backendMetricsProbeTimeout)
	defer cancel()

	start := time.Now()
	keys, err := b.ListKeys(ctx)
	latency := time.Since(start)

	healthy := err == nil
	metrics.SetBackendHealth(name, healthy)

	status := metrics.StatusSuccess
	if !healthy {
		status = metrics.StatusError
	}
	metrics.RecordOperation(metrics.OpHealthCheck, name, status, latency.Seconds())

	// A failed probe must not publish a keys-total value: it has no count to
	// report, and publishing 0 would read as "backend is empty" rather than
	// "backend did not answer". The gauge is left at whatever the last
	// successful reconciliation (or a request-path increment/decrement)
	// published.
	if healthy {
		metrics.SetKeysTotal(name, float64(len(keys)))
	}

	if certs, certErr := b.ListCerts(ctx); certErr == nil {
		metrics.SetCertsTotal(name, float64(len(certs)))
	}
}

// listenAddr joins the configured bind host with a listener's port the way
// net.Listen expects it: an IPv6 host is bracketed ("[::1]:9090"), the empty
// default host binds every interface (":9090"). Every daemon listener that
// takes an address string builds it here, so server.host is consumed the same
// way by all of them; building it with "%s:%d" produced "::1:9090" for an
// IPv6 host, which net.Listen rejects (#140, review on #492).
func (s *Server) listenAddr(port int) string {
	return net.JoinHostPort(s.config.Server.Host, strconv.Itoa(port))
}

// RegisterMetricsGatherer adds an additional Prometheus gatherer to be
// combined with the default registry when /metrics is scraped. The gatherer
// list is re-read on every scrape (see serverGatherer), so a gatherer
// registered after the metrics server has already started listening -
// which is the normal case for the ACME subsystem, started after Start -
// is still picked up on the next request. Safe for concurrent use.
func (s *Server) RegisterMetricsGatherer(g prometheus.Gatherer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.extraGatherers = append(s.extraGatherers, g)
}

// serverGatherer combines prometheus.DefaultGatherer with any gatherers
// registered on s via RegisterMetricsGatherer. It reads the registration
// list fresh on every Gather call rather than capturing it once, so /metrics
// reflects gatherers registered after the metrics server started serving.
type serverGatherer struct {
	s *Server
}

// Gather implements prometheus.Gatherer.
func (g serverGatherer) Gather() ([]*dto.MetricFamily, error) {
	g.s.mu.RLock()
	gatherers := make(prometheus.Gatherers, 0, len(g.s.extraGatherers)+1)
	gatherers = append(gatherers, prometheus.DefaultGatherer)
	gatherers = append(gatherers, g.s.extraGatherers...)
	g.s.mu.RUnlock()
	return gatherers.Gather()
}

// startMetrics starts the Prometheus metrics server
func (s *Server) startMetrics() {
	defer s.wg.Done()

	addr := s.listenAddr(s.config.Metrics.Port)

	mux := http.NewServeMux()
	mux.Handle(s.config.Metrics.Path, promhttp.HandlerFor(serverGatherer{s: s}, promhttp.HandlerOpts{}))

	server := &http.Server{
		Addr:    addr,
		Handler: mux,
	}
	ApplyHardenedTimeouts(server) // Prevent Slowloris and idle-connection exhaustion attacks

	// Publish the server so Shutdown can stop it. Guard against a Shutdown that
	// already began (ctx cancelled): in that case do not start serving, so this
	// goroutine returns promptly and releases its wg slot. A pre-bound listener
	// (SetMetricsListener) is this goroutine's to close in that case: it is
	// only registered with the stdlib http.Server's listener tracking -- which
	// is what Shutdown closes -- once Serve/ListenAndServe below is called,
	// mirroring how startREST handles an aborted startup against
	// s.restListener.
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		if s.metricsListener != nil {
			if cerr := s.metricsListener.Close(); cerr != nil {
				s.logger.Warn("Failed to close pre-bound metrics listener during aborted startup", slog.Any("error", cerr))
			}
		}
		return
	}
	s.metricsServer = server
	s.mu.Unlock()

	// A pre-bound listener takes precedence over binding the configured
	// port, the same injected-listener-wins rule startREST follows for
	// s.restListener.
	if s.metricsListener != nil {
		s.logger.Info("Starting metrics server", "address", s.metricsListener.Addr().String(), "path", s.config.Metrics.Path)
		if err := server.Serve(s.metricsListener); err != nil && err != http.ErrServerClosed {
			s.logger.Error("Metrics server error", slog.Any("error", err))
		}
		return
	}

	s.logger.Info("Starting metrics server", "address", addr, "path", s.config.Metrics.Path)

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		s.logger.Error("Metrics server error", slog.Any("error", err))
	}
}

// startMCP starts the MCP JSON-RPC server
// buildMCPConfig assembles the MCP server configuration from the composed
// server state. It is shared by the legacy JSON-RPC listener (startMCP) and
// the unified-API-server ServiceModule's lazy MCP binding (pkg/apimodule),
// so both surfaces run the identical wiring and gates.
func (s *Server) buildMCPConfig() (*mcp.Config, error) {
	// Get default keystore for MCP (use first available if no default specified)
	var defaultKS xkms.Backend
	if s.config.Default != "" {
		defaultKS = s.backends[string(s.config.Default)]
	}
	if defaultKS == nil {
		for _, ks := range s.backends {
			defaultKS = ks
			break
		}
	}
	if defaultKS == nil {
		return nil, &MCPConfigError{Reason: "no keystore available"}
	}

	return &mcp.Config{
		Logger:      s.logger.With("component", "mcp"),
		XKMSService: s.xkmsService,
		SSHClient:   s.ensureSSHClient(),
		// Thread the resolved authenticator through: mcp.NewServer now
		// rejects a nil authenticator rather than silently substituting a
		// no-op one, so omitting it would leave MCP unable to start.
		Authenticator: s.liveAuthenticator,
		// Authorization uses the same qrdb-backed authorizer as REST, gRPC,
		// and QUIC. mcp.NewServer fails closed when RBAC is enabled without a
		// usable authorizer (RBAC on, no qrdb identity plane), so MCP never
		// runs believing it enforces RBAC while allowing every method.
		EnableRBAC: s.config.Auth.EnableRBAC,
		Authorizer: s.rbacAuthorizer,
		// BarrierRegistry gates per-request tenant access the same way REST,
		// gRPC, and QUIC do (see pkg/api/tenantgate).
		BarrierRegistry: s.barrierRegistry,
	}, nil
}

// MCPConfigError reports why the MCP configuration could not be assembled.
type MCPConfigError struct{ Reason string }

// Error implements the error interface.
func (e *MCPConfigError) Error() string { return "server: mcp config: " + e.Reason }

// ModuleMCPServer resolves the *mcp.Server backing the unified-API-server
// module's real MCP tools (pkg/apimodule RegisterMCP). It prefers the
// running legacy MCP server; when the legacy MCP transport is disabled it
// lazily constructs a non-listening mcp.Server from the identical
// configuration. Returns nil while the XKMSService is still composing.
func (s *Server) ModuleMCPServer() *mcp.Server {
	s.mu.Lock()
	composing := s.xkmsService == nil
	s.mu.Unlock()
	if composing {
		return nil
	}

	s.moduleMCPOnce.Do(func() {
		cfg, err := s.buildMCPConfig()
		if err != nil {
			s.logger.Error("module MCP binding: config build failed", slog.Any("error", err))
			return
		}
		srv, err := mcp.NewServer(cfg)
		if err != nil {
			s.logger.Error("module MCP binding: server construction failed", slog.Any("error", err))
			return
		}
		s.mu.Lock()
		s.moduleMCP = srv
		s.mu.Unlock()
	})

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.moduleMCP
}

// startNoiseBootstrap starts the Noise_NK bootstrap server for secure CA bundle distribution.
func (s *Server) startNoiseBootstrap() {
	defer s.wg.Done()

	addr := s.listenAddr(s.config.Server.NoisePort)

	// Get CA bundler
	bundler := s.grpcCABundler
	if bundler == nil {
		s.logger.Error("Noise bootstrap requires a CA bundler to be configured")
		return
	}

	noiseCfg := s.config.Bootstrap.Noise

	// Parse timeouts
	readTimeout := 10 * time.Second
	writeTimeout := 10 * time.Second
	if noiseCfg.ReadTimeout != "" {
		if d, err := time.ParseDuration(noiseCfg.ReadTimeout); err == nil {
			readTimeout = d
		}
	}
	if noiseCfg.WriteTimeout != "" {
		if d, err := time.ParseDuration(noiseCfg.WriteTimeout); err == nil {
			writeTimeout = d
		}
	}

	maxConns := noiseCfg.MaxConnections
	if maxConns <= 0 {
		maxConns = 100
	}

	// Resolve which handshake suites this build can offer and load a static
	// key for each, BEFORE the listener is constructed. A build that can serve
	// no suite says so once, here, instead of binding a port and then refusing
	// every handshake (go-xkms#269, go-trusted-platform#209).
	//
	// Ownership stays here until the keys are published to the Server below:
	// every early return between the two points has to release the protected
	// pages, and the pre-publication cancellation path is a normal shutdown
	// race, not an exceptional one.
	keys, err := s.loadBootstrapKeys()
	if err != nil {
		s.logger.Error("Failed to load bootstrap static keys", slog.Any("error", err))
		return
	}
	// This goroutine owns the keys ONLY until it publishes them below.
	//
	// It used to own them outright, on the stated premise that "Start blocks
	// until the server has stopped". That premise is false:
	// noiseboot.Server.Start binds the listener, launches its accept loop in
	// a goroutine, and returns nil. Destroying on the way out of this
	// function therefore freed the protected pages while the published server
	// and every future handshake still aliased the key — a use-after-free
	// reachable by any client that connected afterwards.
	//
	// So ownership moves to the Server at publication, and Shutdown destroys
	// the keys once Stop has confirmed the workers exited. Every exit path
	// BEFORE publication still has to release them, which is what published
	// tracks.
	published := false
	defer func() {
		if !published {
			keys.destroy()
		}
	}()

	serverCfg := &noiseboot.ServerConfig{
		ListenAddr: addr,
		// Both keys alias protected private scalars, so the bootstrap server
		// reads them in place. They stay valid until Shutdown stops the server
		// and destroys them. A nil key means that suite is not offered, and
		// the listener refuses its suite byte per connection; loadBootstrapKeys
		// has already guaranteed at least one is set.
		StaticKey:      keys.noise,
		P256StaticKey:  keys.p256,
		CABundler:      bundler,
		MaxConnections: maxConns,
		ReadTimeout:    readTimeout,
		WriteTimeout:   writeTimeout,
		Logger:         s.logger.With("component", "noise_bootstrap"),
	}

	server, err := noiseboot.NewServer(serverCfg)
	if err != nil {
		s.logger.Error("Failed to create Noise bootstrap server", slog.Any("error", err))
		return
	}

	// Do not start at all if Shutdown has already begun.
	s.mu.Lock()
	cancelled := s.ctx.Err() != nil
	s.mu.Unlock()
	if cancelled {
		return
	}

	s.logger.Info("Starting Noise bootstrap server", "address", addr)

	if err := server.Start(); err != nil {
		// No accept loop exists, so nothing can be reading the key. The defer
		// releases it.
		s.logger.Error("Noise bootstrap server error", slog.Any("error", err))
		return
	}

	// Build the admin-facing public-key report (go-xkms#632) before taking
	// s.mu: it reads only public bytes off keys, so it needs neither the
	// lock nor ownership of the keys.
	publicKeys := keys.publicKeysResponse()

	// Publish only AFTER Start succeeds, and re-check the shutdown context
	// under the same lock.
	//
	// Publishing before Start left a window that made the key destruction
	// unsafe again: Shutdown could snapshot a server that had not started,
	// call Stop on it (which returns ErrServerNotStarted without waiting for
	// anything), read that as a clean drain, and destroy the key — and only
	// then would this goroutine reach Start and hand the accept loop a DHKey
	// aliasing freed pages.
	//
	// Ordering it this way closes the window from both sides, because both
	// sides move under s.mu. Either Shutdown observes a published, started
	// server and stops it, or it does not observe one at all and this
	// goroutine sees the cancelled context and stops the server itself.
	s.mu.Lock()
	cancelled = s.ctx.Err() != nil
	if !cancelled {
		s.noiseBootstrapServer = server
		s.noiseBootstrapKey = keys.noise
		s.p256BootstrapKey = keys.p256
		published = true
		if s.xkmsService != nil {
			s.xkmsService.SetBootstrapListenerKeys(publicKeys)
		}
	}
	s.mu.Unlock()

	if !cancelled {
		return
	}

	// Shutdown began while we were starting, so it never saw this server and
	// stopping it is ours to do — with the same rule about the key: destroy
	// only on a confirmed drain.
	s.logger.Info("Shutdown began during Noise bootstrap startup; stopping the server it did not see")

	stopCtx, cancelStop := context.WithTimeout(context.Background(), noiseBootstrapStopTimeout)
	stopErr := server.Stop(stopCtx)
	if stopErr != nil {
		s.logger.Error("Error stopping the Noise bootstrap server", slog.Any("error", stopErr))
	}

	// The same decision Shutdown makes, through the same function. This path
	// once read the context alone, which treats a Stop that never waited for
	// anything as a completed drain and destroys a key whose handshake workers
	// may still be running.
	joined := noiseStopDrained(stopErr)
	cancelStop()

	if !joined {
		// Retained rather than freed, and deliberately kept reachable: see
		// the note on retention in Shutdown.
		published = true
		s.retainBootstrapKeys(keys)
		s.logger.Warn("retaining the bootstrap static keys: Stop did not " +
			"confirm a drain during startup teardown")
	}
}

// retainNoiseKey parks a static key that a shutdown could not prove
// unreferenced, keeping its owner reachable for the life of the Server.
func (s *Server) retainNoiseKey(key *noiseproto.StaticKey) {
	if key == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.retainedNoiseKeys = append(s.retainedNoiseKeys, key)
}

// retainBootstrapKeys parks both of a listener's static keys under the same
// rule retainNoiseKey applies to one: a key a shutdown could not prove
// unreferenced is kept, not freed. Nil fields are skipped, so a build that
// offered only one suite retains only that suite's key.
func (s *Server) retainBootstrapKeys(keys *bootstrapKeys) {
	if keys == nil {
		return
	}

	s.retainNoiseKey(keys.noise)

	if keys.p256 == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.retainedP256Keys = append(s.retainedP256Keys, keys.p256)
}

// loadNoiseStaticKey and loadP256StaticKey (custody for the bootstrap
// listener's static keys, go-xkms#35) live in bootstrap_key_custody.go.

// loadCATLSServerCert loads the TLS server certificate from the CA with the
// attributes its key was issued under: a remote key service signs with the
// algorithm of the attributes, which the CA's own key need not share. A key
// an operator made for the server is not of that type; it is looked up with
// the attributes of the CA's key.
func (s *Server) loadCATLSServerCert() (tls.Certificate, error) {
	keyName := s.tlsServerKeyName(s.config.TLS.ServerCN)
	cert, issuedErr := s.ca.TLSCertificate(s.ctx, tlsServerKeyAttributes(keyName))
	if issuedErr == nil {
		if leaf := tlsLeaf(cert); leaf != nil {
			if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && pub.Curve == elliptic.P256() {
				return cert, nil
			}
		}
	}

	attrs, err := s.operatorTLSServerKeyAttributes(keyName)
	if err != nil {
		return tls.Certificate{}, &ErrTLSCertOp{Operation: "build TLS key attributes from CA config", Err: errors.Join(err, issuedErr), Sentinel: ErrCATLSCertFailed}
	}
	cert, err = s.ca.TLSCertificate(s.ctx, attrs)
	if err == nil && issuedErr != nil {
		// The first lookup may have failed only for a moment: a certificate
		// for another algorithm than the one asked for cannot sign.
		if leaf := tlsLeaf(cert); leaf != nil && leaf.PublicKeyAlgorithm != attrs.KeyAlgorithm {
			err = issuedErr
		}
	}
	if err != nil {
		return tls.Certificate{}, &ErrTLSCertOp{Operation: "load CA-backed TLS certificate", Err: err, Sentinel: ErrCATLSCertFailed}
	}
	return cert, nil
}

// buildTLSConfig builds a crypto/tls.Config from the server configuration
func (s *Server) buildTLSConfig() (*tls.Config, error) {
	if !s.config.TLS.Enabled {
		return nil, ErrTLSNotEnabled
	}

	// Load server certificate -- prefer CA-backed (hardware crypto.Signer) over file-based
	var cert tls.Certificate
	var certLoaded bool
	if s.ca != nil && s.ca.IsInitialized() {
		// CA-backed TLS: the CA provides a tls.Certificate with crypto.Signer
		// from the configured backend. Private key management is handled by the CA.
		var err error
		cert, err = s.loadCATLSServerCert()
		switch {
		case err == nil:
			s.logger.Info("Using CA-backed TLS certificate", "cn", s.config.TLS.ServerCN)
			certLoaded = true
		case s.config.TLS.CertFile == "" && s.config.TLS.KeyFile == "":
			return nil, err
		default:
			s.logger.Warn("CA-backed TLS unavailable, falling back to file-based TLS",
				"error", err)
		}
	}
	if !certLoaded && s.config.TLS.CertFile != "" && s.config.TLS.KeyFile != "" {
		// File-based TLS: backward compatible with existing deployments
		var err error
		cert, err = tls.LoadX509KeyPair(s.config.TLS.CertFile, s.config.TLS.KeyFile)
		if err != nil {
			return nil, &ErrTLSCertOp{Operation: "load server certificate", Err: err}
		}
		certLoaded = true
		s.logger.Info("Using file-based TLS certificate")
	}
	if !certLoaded {
		return nil, ErrNoTLSCertAvailable
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13, // Default to TLS 1.3; operators may opt down via config
	}

	// Set TLS version based on configuration
	if s.config.TLS.MinVersion != "" {
		minVersion := parseTLSVersion(s.config.TLS.MinVersion)
		if minVersion > 0 {
			tlsConfig.MinVersion = minVersion
		}
	}

	if s.config.TLS.MaxVersion != "" {
		maxVersion := parseTLSVersion(s.config.TLS.MaxVersion)
		if maxVersion > 0 {
			tlsConfig.MaxVersion = maxVersion
		}
	}

	// Build the ClientCAs pool from the primary CA file, any additional
	// client CAs configured via TLS.ClientCAs, and the init ceremony root
	// (configuredClientCAs). Each path is canonicalized and deduplicated so
	// the same CA referenced from multiple sources is loaded only once.
	clientPool, err := s.configuredClientCAs()
	if err != nil {
		// Map the helper's typed error into the legacy CA parse sentinel
		// when the failure is the primary CAFile entry to keep callers
		// that match on ErrCAParseCert stable.
		var certParseErr *ErrCertParse
		if errors.As(err, &certParseErr) && s.config.TLS.CAFile != "" && certParseErr.Path != "" {
			if abs, absErr := filepath.Abs(s.config.TLS.CAFile); absErr == nil && abs == certParseErr.Path {
				return nil, ErrCAParseCert
			}
		}
		return nil, err
	}
	if clientPool != nil {
		tlsConfig.ClientCAs = clientPool
	}

	// Configure client authentication (mTLS) if specified
	switch s.config.TLS.ClientAuth {
	case "require", "require_and_verify":
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	case "verify":
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	case "request":
		tlsConfig.ClientAuth = tls.RequestClientCert
	default:
		tlsConfig.ClientAuth = tls.NoClientCert
	}

	// Set cipher suites if specified
	if len(s.config.TLS.CipherSuites) > 0 {
		tlsConfig.CipherSuites = parseCipherSuites(s.config.TLS.CipherSuites)
	}

	// Configure server cipher preference

	return tlsConfig, nil
}

// parseTLSVersion converts a version string to a tls.uint16 version constant
func parseTLSVersion(version string) uint16 {
	switch version {
	case "TLS1.2", "tls1.2", "1.2":
		return tls.VersionTLS12
	case "TLS1.3", "tls1.3", "1.3":
		return tls.VersionTLS13
	default:
		return 0
	}
}

// parseCipherSuites converts cipher suite names to their corresponding constants
func parseCipherSuites(names []string) []uint16 {
	cipherMap := map[string]uint16{
		"TLS_AES_128_GCM_SHA256":                  tls.TLS_AES_128_GCM_SHA256,
		"TLS_AES_256_GCM_SHA384":                  tls.TLS_AES_256_GCM_SHA384,
		"TLS_CHACHA20_POLY1305_SHA256":            tls.TLS_CHACHA20_POLY1305_SHA256,
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":   tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":   tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305":  tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305":    tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}

	var result []uint16
	for _, name := range names {
		if cipher, ok := cipherMap[name]; ok {
			result = append(result, cipher)
		}
	}
	return result
}

// handleHealth handles health check requests

// Shutdown gracefully shuts down all servers
func (s *Server) Shutdown() error {
	// Latched. Concurrent callers used to race into close(s.shutdownCh) and
	// panic on close-of-closed; they also each independently stopped the
	// bootstrap server and could destroy the same protected key twice. Now
	// the first caller performs the shutdown and everyone receives its
	// result.
	s.shutdownCalled.Store(true)
	s.shutdownOnce.Do(func() { s.shutdownErr = s.shutdown() })
	return s.shutdownErr
}

func (s *Server) shutdown() error {
	s.logger.Info("Shutting down server...")

	// Components that could not be proven drained. Collected rather than
	// logged-and-forgotten: a shutdown that returns nil over a timed-out
	// drain tells a caller holding a borrowed key that freeing it is safe.
	var incomplete []string

	// Stop metrics collector if running
	if s.metricsCollector != nil {
		s.logger.Info("Stopping metrics collector...")
		s.metricsCollector.Stop()
	}

	// Cancel context to signal all goroutines
	s.cancel()

	// Create shutdown context with timeout
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Copy server references under lock to avoid races with startup goroutines
	// We copy first, then release the lock before calling shutdown operations
	// which could take a long time
	// The Noise bootstrap server and its key are CLAIMED here, not merely
	// read: taken and cleared in one critical section so a concurrent
	// Shutdown cannot snapshot the same key, stop the same server
	// independently, and destroy pages the other caller is still draining.
	// A write lock rather than a read lock, for the same reason.
	s.mu.Lock()
	restSrv := s.restServer
	noiseSrv := s.noiseBootstrapServer
	noiseKeys := &bootstrapKeys{noise: s.noiseBootstrapKey, p256: s.p256BootstrapKey}
	s.noiseBootstrapServer = nil
	s.noiseBootstrapKey = nil
	s.p256BootstrapKey = nil
	if s.xkmsService != nil {
		s.xkmsService.ClearBootstrapListenerKeys()
	}
	metricsSrv := s.metricsServer
	s.mu.Unlock()

	// Shutdown metrics server. Without this its ListenAndServe blocks forever,
	// so the startMetrics goroutine never calls wg.Done and the wait below can
	// only end via the timeout branch.
	if metricsSrv != nil {
		s.logger.Info("Shutting down metrics server...")
		if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
			s.logger.Error("Error shutting down metrics server", slog.Any("error", err))
		}
	}

	// Shutdown REST server
	if restSrv != nil {
		s.logger.Info("Shutting down REST server...")
		if err := restSrv.Stop(shutdownCtx); err != nil {
			s.logger.Error("Error shutting down REST server", slog.Any("error", err))
		}
	}

	// Shutdown Noise bootstrap server
	if noiseSrv != nil {
		s.logger.Info("Shutting down Noise bootstrap server...")

		// Its own deadline, derived from the shutdown budget. Stop's outcome
		// has to be attributable to THIS server: sharing shutdownCtx would
		// let a slow earlier step exhaust the budget and make a bootstrap
		// server that drained instantly look like one that hung.
		noiseCtx, cancelNoise := context.WithTimeout(shutdownCtx, noiseBootstrapStopTimeout)
		stopErr := noiseSrv.Stop(noiseCtx)
		if stopErr != nil {
			s.logger.Error("Error shutting down Noise bootstrap server", slog.Any("error", stopErr))
		}

		joined := noiseStopDrained(stopErr)
		cancelNoise()

		if joined {
			noiseKeys.destroy()
		} else {
			incomplete = append(incomplete, "noise bootstrap handshake workers")
			s.retainBootstrapKeys(noiseKeys)
			s.logger.Warn("retaining the bootstrap static keys: Stop did not " +
				"confirm a drain, so a handshake may still be reading them")
		}
	}

	// Shutdown the Raft cluster-TLS Noise advertiser (first node only)
	s.stopRaftClusterAdvertiser()

	// Wait for all goroutines to finish
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		s.logger.Info("All servers stopped")
	case <-shutdownCtx.Done():
		s.logger.Warn("Shutdown timeout exceeded, forcing stop")
		incomplete = append(incomplete, "server goroutines")
	}

	// Close the audit sink this server opened; the node's own sink is closed
	// with the node.
	s.closeOwnedAuditLogger()

	// Close escrow agents
	if s.escrowRegistry != nil {
		if err := s.escrowRegistry.Close(); err != nil {
			s.logger.Error("Failed to close escrow registry", slog.Any("error", err))
		}
	}

	// Close all backends. A keystore closes the key provider under it, so the
	// PKCS#11 one is left to closeBackends: the node still runs here and can
	// sign a Raft handshake with a key on that token.
	for name, ks := range s.backends {
		if name == string(xkms.BackendPKCS11) {
			continue
		}
		s.logger.Info("Closing backend...", "backend", name)
		if err := ks.Close(); err != nil {
			s.logger.Error("Error closing backend", slog.Any("error", err), "backend", name)
		}
	}

	// Detach this server's store from the process-wide AEAD nonce guard
	// before closing the storage it is built over.
	s.detachAEADNonceStore()

	// Close all key providers
	s.closeBackends()

	// A key retained by startNoiseBootstrap's own teardown happens in a
	// goroutine that cannot reach this function's incomplete list, so read
	// the retention set instead. The retained key IS the observable record
	// that some worker could not be confirmed finished; leaving that visible
	// only in a log line was the last place an incomplete shutdown could
	// still report success.
	s.mu.RLock()
	retained := len(s.retainedNoiseKeys) + len(s.retainedP256Keys)
	s.mu.RUnlock()
	if retained > 0 {
		incomplete = append(incomplete,
			fmt.Sprintf("%d retained bootstrap static key(s)", retained))
	}

	close(s.shutdownCh)

	if len(incomplete) > 0 {
		s.logger.Warn("server shutdown complete, but some components could not "+
			"be confirmed drained", "components", strings.Join(incomplete, ", "))
		return fmt.Errorf("%w: %s", ErrShutdownIncomplete, strings.Join(incomplete, ", "))
	}

	s.logger.Info("Server shutdown complete")
	return nil
}

// closeBackends closes all key provider connections, the audit file this
// server opened and, when in use, the shared qrdb storage backend.
// closeQRDBStorage and closeOwnedAuditLogger are idempotent, so callers may
// invoke closeBackends on any error path without double-close concerns.
// The PKCS#11 provider closes after the node (closeFailedStart), every
// other one before it.
func (s *Server) closeBackends() {
	s.closeOIDCCredentials()
	s.closeTPMPolicies()
	// Zeroize the held backend PIN first (#2262). Under manual this also
	// closes the PKCS#11 provider and removes it from keyProviders, so
	// closeFailedStart never closes it a second time. That is before the
	// node, and no node can need it there: a Raft key on the token needs the
	// token open before the node, and that open takes the tpm2 strategy only
	// (resolvePreNodeBackendPIN refuses manual). The other strategies
	// zeroize the held PIN here and leave the provider open.
	if err := s.SealBackendPIN(); err != nil {
		s.logger.Error("Error sealing the backend PIN", slog.Any("error", err))
	}
	for name, backend := range s.keyProviders {
		if name == string(xkms.BackendPKCS11) {
			continue
		}
		s.logger.Info("Closing key provider...", "key_provider", name)
		s.heldTPM.release(backend)
		if err := backend.Close(); err != nil {
			s.logger.Error("Error closing backend", slog.Any("error", err), "backend", name)
		}
	}
	s.closePlatformStoreTPM()
	if err := s.closeFailedStart(); err != nil {
		s.logger.Error("Error closing qrdb storage or the PKCS#11 provider", slog.Any("error", err))
	}
	// The singleton this server installed serves the backends closed
	// above: release it, so a failed New or a shutdown leaves no service
	// pointing at closed backends. A service another module installed is
	// not the server's: it stays installed, untouched.
	if s.initializedService != nil {
		xkms.Release(s.initializedService)
		s.initializedService = nil
	}
	// Last, so whatever closes above can still audit. Shutdown has closed it
	// by now; a failed New has not.
	s.closeOwnedAuditLogger()
}

// closeFailedStart closes the node with its storage, then the PKCS#11
// provider, which may have been opened before the node
// (openPreNodePKCS11Backend). The provider goes last, because a clustered
// node signs its Raft handshakes with a key on that token for as long as it
// runs. It leaves keyProviders as it is closed, so no other path closes it
// again. A start that fails before closeBackends takes over calls it
// directly; every later failure and Shutdown reach it through closeBackends.
func (s *Server) closeFailedStart() error {
	err := s.closeQRDBStorage()
	provider, ok := s.keyProviders["pkcs11"]
	if !ok {
		return err
	}
	delete(s.keyProviders, "pkcs11")
	if closeErr := provider.Close(); closeErr != nil {
		return errors.Join(err, fmt.Errorf("server: close the PKCS#11 provider: %w", closeErr))
	}
	return err
}

// closeOwnedAuditLogger closes the audit file this server opened itself (see
// initializeAuditLogger), which releases go-qrdb's exclusive lock on it: a
// later New in this process can open the same trail. It leaves the hosted
// node's sink and a host's logger alone, and is idempotent.
func (s *Server) closeOwnedAuditLogger() {
	if s.ownedAuditLogger == nil {
		return
	}
	if err := s.ownedAuditLogger.Close(); err != nil {
		s.logger.Error("Failed to close audit logger", slog.Any("error", err))
	}
	s.ownedAuditLogger = nil
}

// closePlatformStoreTPM releases a TPM open made standalone for the platform
// store's tpm2 seal strategy (see buildTPM2PlatformSealer), when one was
// opened. It is a no-op when the platform store reused the node-seal flip's
// TPM open (that open is released by closeQRDBNode instead) or used a
// non-tpm2 strategy. Idempotent and safe on every shutdown/abort path.
func (s *Server) closePlatformStoreTPM() {
	if s.platformStoreTPMClose == nil {
		return
	}
	closeFn := s.platformStoreTPMClose
	s.platformStoreTPMClose = nil
	s.heldTPM.release(s.platformStoreTPM)
	if err := closeFn(); err != nil {
		s.logger.Warn("platform store: failed to close the standalone TPM open", "error", err)
	}
}

// WaitForShutdown blocks until the server is shut down
func (s *Server) WaitForShutdown() {
	<-s.shutdownCh
}

// SetupSignalHandler sets up signal handling for graceful shutdown
func SetupSignalHandler() context.Context {
	ctx, cancel := context.WithCancel(context.Background()) // #nosec G118 -- cancel is called in the goroutine below

	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-signalCh
		slog.Info("Received shutdown signal")
		cancel()
	}()

	return ctx
}

// RESTServer returns the REST server instance
func (s *Server) RESTServer() *rest.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.restServer
}

// MetricsAddr returns the address the metrics server is bound to. It only
// reports a value when a listener was injected via SetMetricsListener --
// the loopback :0 case a caller avoiding a fixed-port bind uses -- since
// that is the only case with a net.Listener to ask; when the metrics
// server bound its own configured port there is nothing to read it back
// from. This mirrors rest.Server.Addr's identical pre-bound-listener-only
// contract for the REST transport.
func (s *Server) MetricsAddr() net.Addr {
	if s.metricsListener != nil {
		return s.metricsListener.Addr()
	}
	return nil
}

// MCPServer returns the MCP dispatch backend the unified server's module
// tools drive (nil until first resolved via ModuleMCPServer).
func (s *Server) MCPServer() *mcp.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.moduleMCP
}

// NoiseBootstrapServer returns the Noise bootstrap server instance
func (s *Server) NoiseBootstrapServer() *noiseboot.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.noiseBootstrapServer
}
