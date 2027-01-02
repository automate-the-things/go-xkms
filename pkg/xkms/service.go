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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/peergate"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/escrow"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/pkcs11state"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	credentialspkg "github.com/jeremyhahn/go-xkms/pkg/server/credentials"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/validation"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// Compile-time interface compliance check: XKMSService implements
// the full XKMSServicer interface used by the embedded SDK transport.
var _ transport.XKMSServicer = (*XKMSService)(nil)

// Service singleton instance
var (
	service  *XKMSService
	initOnce sync.Once
	initMu   sync.RWMutex
)

// DEKStatusSource reports the versions of the caller's data-encryption key
// keyring, kept per tenant by go-qrdb. A go-qrdb transport.DEKClient is one.
// It never returns key material.
type DEKStatusSource interface {
	TenantDEKStatus(ctx context.Context, req *qrdbtransport.TenantDEKRequest) (*qrdbtransport.TenantDEKStatusResponse, error)
}

// XKMSService provides a simplified API for xkms operations
// across multiple backends. Applications and services use this instead of managing
// Backend instances directly, preventing leaky abstractions.
//
// When optional subsystem setters are called (SetBarrier, SetWebAuthn, etc.),
// XKMSService implements the full transport.XKMSServicer interface, enabling
// direct in-process access via the SDK's embedded transport.
type XKMSService struct {
	backends       map[string]Backend // full-service backend name -> Backend
	keyProviders   map[string]Backend // partial key provider name -> Backend
	defaultBackend string             // default backend to use
	mu             sync.RWMutex

	// keyQuota tracks key creations in flight against tenant MaxKeys.
	keyQuota keyQuota

	// tenantService is go-qrdb's canonical TenantService, composed over the
	// barrier registry with xkms hardware seal strategies injected. It owns
	// tenant lifecycle: entitlement-gated isolation modes, system-managed
	// auto-unseal, quotas, and per-tenant hardware/cloud barrier sealing. Every
	// tenant servicer method requires it; when nil they return
	// ErrTenantServiceNotConfigured. There is no fallback to direct
	// barrier-registry operations.
	tenantService qrdbsdk.ServiceTenantServicer

	// tenantRecords keeps the CA record each tenant carries beside its
	// go-qrdb identity. The hosted ACME CA wires it after start-up
	// (SetTenantRecords); until then tenants have no record and read as
	// active.
	tenantRecords subsystem[TenantRecords]
	// tenantRecordsPending is set by AwaitTenantRecords and cleared by
	// SetTenantRecords: while set, the tenant issuers are unknown
	// (ErrTenantRecordsPending).
	tenantRecordsPending atomic.Bool

	pinManager    subsystem[qrdbsdk.PINBackend]
	passwordStore subsystem[*staticpw.DAOStore]

	// pkcs11StateStore persists a remote-mode PKCS#11 module's durable token and
	// object state (token metadata, PIN hashes, lockout counters, object
	// metadata, handle counter) in the embedded qrdb node. Nil unless the
	// deployment enables it.
	pkcs11StateStore *pkcs11state.Store

	// users and roles are the embedded qrdb node's identity clients. xkms
	// presents its own user-management API on top of them, so callers only
	// ever see xkms users; qrdb is an internal implementation detail.
	users qrdbtransport.UserClient
	// firstAdminUsers returns the embedded node's user service a new
	// tenant's first admin is created through (SetFirstAdminUsers); nil when
	// none is wired, and then the admin goes through users.
	firstAdminUsers func() FirstAdminUserService
	// ceremonyUsers returns the tenant-confined user client of invitation
	// redemption; nil uses users.
	ceremonyUsers func(tenantID string) qrdbtransport.UserClient
	roles         qrdbtransport.RoleClient
	platformStore subsystem[seal.PlatformStore]
	tpmPolicies   subsystem[*tpmpolicy.Service]
	keyVersions   subsystem[*keyversion.Store]
	keyPolicies   subsystem[*keypolicy.Store]
	keyUseAudit   subsystem[qrdbsdk.NodeAuditLogger]
	// localService marks a service only in-process callers reach: a key use
	// whose context binds no identity is audited under
	// auth.LocalServiceSubject rather than an empty actor.
	localService bool
	// beforeKeyGate, when set, runs between a key's resolution and its
	// admission decision; tests use it to interleave a rotation there.
	beforeKeyGate func(k *versionedKey)
	// onSafetyLevel is the host's callback for a key reaching a safety
	// level (SetOnSafetyLevel); nil when none is set.
	onSafetyLevel atomic.Pointer[SafetyLevelFunc]
	// rotationJudged, when set by a test, runs after the scheduler has judged
	// a key due and before the rotation takes the key's claim.
	rotationJudged func(keyID string)
	// processClock, when set by a test, is the process clock the rotation
	// scheduler reads (processNow); nil reads time.Now.
	processClock func() time.Time
	// deletionAskedHook, when set by a test, runs after a deletion has read the
	// key's current version and before it waits for the version lock.
	deletionAskedHook func(keyID string)
	// deletionClaimedHook, when set by a test, runs once guardedDelete holds
	// the key's claims and before the key material goes.
	deletionClaimedHook func(keyID string)
	// rotationPolicyHook, when set by a test, runs after SetKeyRotationPolicy
	// has resolved the key and before it takes the key's version claim.
	rotationPolicyHook func(keyID string)
	// versionCommittedHook, when set by a test, runs once a rotation has
	// recorded the new version and before it moves the policy record to it.
	versionCommittedHook func(keyID string)
	// purgeListedHook, when set by a test, runs after PurgeDueKeys lists a due record.
	purgeListedHook func(keyID string)
	// purgeDueHook, when set by a test, runs once the purge has found a record due.
	purgeDueHook    func(keyID string)
	oidcCredentials subsystem[*credential.Service]
	trustRoots      subsystem[*truststore.DAOStore]
	cryptoPolicies  subsystem[*policystore.Store]
	// cryptoPolicyCache serves the key verbs' crypto-policy checks.
	cryptoPolicyCache cryptoPolicyCache
	// cryptoPolicyFault is why a configured crypto-policy store could not
	// be built (SetCryptoPolicyStoreFailed): the key verbs and the crypto
	// policy calls then refuse rather than run unjudged. nil while it was
	// built, or was never asked for.
	cryptoPolicyFault atomic.Pointer[error]
	// cryptoPolicyMu makes the store and its fault one state: a setter
	// changes both under it, and cryptoPolicyState reads both under it.
	cryptoPolicyMu sync.RWMutex
	devices        subsystem[*devicereg.Registry]
	peerEvidence   subsystem[*peergate.Collector]
	appraiser      subsystem[*appraisal.Appraiser]
	dekStatus      subsystem[DEKStatusSource] // tenant DEK keyring status; nil reports no DEKs
	// The relying party and tenant router are published by host builds
	// while ceremonies may already read them.
	webauthnService atomic.Pointer[webauthn.Service]
	webauthnTenants atomic.Pointer[webauthn.TenantRouter]

	// tokenIssuer mints and revokes the browser/desktop session token
	// pairs behind the WebAuthn, PIV, and mTLS login flows. DisableUser and
	// DeleteUser use it to revoke every refresh-token session an affected
	// account holds the moment the lifecycle change lands (go-xkms#1297).
	// Nil when the deployment did not wire one (SetTokenIssuer not
	// called), in which case those methods still update the qrdb account
	// but revoke no session directly; the refresh-time re-check
	// (pkg/auth.QRDBUserResolver, consulted by pkg/auth/token.Issuer on
	// every refresh) is the enforcement backstop either way.
	tokenIssuer *token.Issuer

	credentialService subsystem[*credentialspkg.Service]
	// backendPINStrategy reports the resolved backend PIN strategy (#2262).
	backendPINStrategy subsystem[func() string]

	// authorizer is the process's single qrdb-backed Authorizer, the same one
	// every transport gates on. The service consults it only where a decision
	// depends on more than the transport's route permission (AuthorizeCaller,
	// for a feature's explicit permission below the gate). Nil (or disabled)
	// means RBAC is off, and the service then honours the configured
	// allow-all intent exactly as the transports do.
	authorizer *auth.Authorizer

	// auditLogger is the node audit sink the service records the
	// decisions it makes below the transport gate on (authorizeAudited).
	// Nil means auditing is off, as audit.Emit treats it.
	auditLogger qrdbsdk.NodeAuditLogger

	// tenantTarget decides a request that names a tenant other than the
	// caller's (SetTenantTargetAuthorizer). Nil confines decisions to the
	// caller's own tenant.
	tenantTarget qrdbserver.TenantTargetAuthorizer

	// escrow holds the configured external key-escrow agents (pkg/escrow).
	// Nil when escrow is not configured, in which case every EscrowServicer
	// method returns ErrNotConfigured.
	escrow *escrow.Registry

	// cluster is the embedded go-qrdb node's cluster client, used to resolve
	// the leader's dialable API endpoint for not-leader write redirects
	// (ClusterLeaderEndpoint). It is nil when the node runs standalone
	// (non-clustered), in which case no redirect target exists.
	cluster ClusterClient

	// clusterShardID is the Raft shard (group) identifier leader-endpoint
	// resolution operates on. It is sourced from xkms Config.Cluster.ShardID
	// (default 1).
	clusterShardID uint64

	// passwordStoreManager manages per-tenant password stores with
	// session lock state and TenantBarrier-backed encryption.
	passwordStoreManager subsystem[*staticpw.TenantPasswordStoreManager]

	// ceremonyService is stored as any to break the import cycle:
	// xkms -> init -> ca -> xkms. The concrete type is *initialize.CeremonyService.
	// Callers retrieve it via CeremonyService() and type-assert as needed.
	ceremonyService any

	// ca is the Certificate Authority provider. Uses the provider.CA interface
	// from pkg/ca/provider to break the import cycle (pkg/ca imports pkg/xkms).
	// The concrete type is *ca.CA which implements provider.CA (and optionally
	// provider.TCGCA for TCG operations).
	ca subsystem[provider.CA]

	// attestationVerifiers holds the hardware-attestation verifiers keyed by
	// normalized attestation format ("tpm2", "yubikey-piv", ...). Each verifier
	// carries the trust anchors for that format's device vendor, so a YubiKey
	// chain can only be anchored by a YubiKey anchor and a TPM chain only by a
	// TPM manufacturer anchor. The map is nil until wired by the server from
	// operator config; attestation-gated CSR signing fails closed while it is
	// nil or lacks an entry for the requested format.
	attestationVerifiers map[string]*attestation.Verifier

	// attestationClock supplies the instant attestation certificate chains are
	// validated against. It is nil everywhere a server is built, which leaves
	// the verifier on time.Now(); only tests set it, so that a captured chain's
	// validity window does not put an expiry date on the suite. Keeping it
	// unexported is what stops the injection reaching a deployment: no
	// configuration path can pin a CA's clock and quietly accept dead evidence.
	attestationClock func() time.Time

	// androidEnrollmentPolicy gates CSRs presenting Android key attestation.
	// Nil makes every such CSR fail closed: chain provenance alone does not
	// say the evidence is fresh, covers the key being certified, or comes
	// from an application this CA has agreed to enroll.
	androidEnrollmentPolicy *AndroidEnrollmentPolicy

	// allowUnboundAttestation permits formats whose key-binding mechanism this
	// server does not verify. Off by default; see
	// AllowUnboundAttestationFormats for why it should stay off.
	allowUnboundAttestation bool

	// spiffeTrustDomain is the operator-configured SPIFFE trust domain used to
	// stamp tenant-scoped SPIFFE SANs onto broker-issued client certificates.
	// When empty, no SPIFFE SAN is synthesized (legacy behavior). Set via
	// SetSPIFFETrustDomain at server startup from operator config.
	spiffeTrustDomain string

	// bootstrapListenerKeys holds the trust-bootstrap listener's public keys
	// and SPKI pins, published by pkg/server once the listener's Start
	// succeeds (see SetBootstrapListenerKeys). Unlike the other optional
	// subsystems above, publication happens from a goroutine independent of
	// whatever wires the rest of XKMSService, so this field carries its own
	// mutex rather than relying on the single-assignment-before-use pattern
	// the Set* methods otherwise share.
	bootstrapListenerKeys bootstrapListenerKeyState

	// inviteStore mints and redeems the single-use enrollment invitations
	// issued by CreateUser (go-xkms#1294 part B). Nil until SetInviteStore
	// is called, in which case CreateUser refuses to create an invited
	// account with ErrNotConfigured rather than create one no invitation
	// can ever activate.
	//
	// pkg/compose wires its one production implementation (see
	// pkg/compose/invite.go).
	inviteStore InviteStore

	// inviteConfig holds the operator-configured invitation link base URL
	// and TTL bounds. The zero value is usable: an empty PublicBaseURL
	// yields a link with no origin, and empty TTL bounds fall back to
	// qrdbsdk.DefaultInviteTTL and a 7-day cap (see effectiveInviteTTL).
	inviteConfig InviteConfig

	// tenantCAKeys holds tenant CA keys and certificates in a backend,
	// addressed by tenant and CA identifier. pkg/server builds one instance
	// and hands the same one to ACME, the tenant admin service and this
	// service (SetTenantCAKeys). Nil until set.
	tenantCAKeys atomic.Pointer[tenantCAKeysHolder]
}

// tenantCAKeysHolder boxes the kms.TenantCAKeys interface for atomic.Pointer.
type tenantCAKeysHolder struct{ keys kms.TenantCAKeys }

// ServiceConfig configures the xkms service
type ServiceConfig struct {
	// Backends is a map of full-service backend name to Backend.
	// Full-service backends support sign, verify, encrypt, decrypt, certs, seal/unseal.
	Backends map[string]Backend

	// KeyProviders is a map of partial key provider name to Backend.
	// Key providers support key generation and limited crypto ops,
	// composed into full-service backends (e.g., pkcs8, symmetric, quantum, frost, threshold).
	KeyProviders map[string]Backend

	// DefaultBackend is the name of the default backend to use
	// when no backend is specified in the key ID
	DefaultBackend string

	// KeyUseAudit is the go-qrdb audit sink every key-use decision is
	// written to, installed in the same construction as the backends. When
	// nil, every key use fails closed with ErrKeyUseAuditNotConfigured
	// until a sink is set with SetKeyUseAuditLogger.
	KeyUseAudit qrdbsdk.NodeAuditLogger

	// KeyVersions is the key-version store, installed in the same
	// construction as the backends so no key use runs before it is in
	// place. When nil, it can be set later with SetKeyVersionStore.
	KeyVersions *keyversion.Store

	// KeyPolicies is the key-policy store, installed in the same
	// construction as the backends so no key use runs before its policy
	// (a revocation included) is enforced. When nil, it can be set later
	// with SetKeyPolicyStore.
	KeyPolicies *keypolicy.Store

	// LocalService marks a service only in-process callers reach (an
	// embedded host): a key use whose context binds no identity is audited
	// under auth.LocalServiceSubject. It names the audit actor only; it
	// grants no role.
	LocalService bool

	// Authorizer is the qrdb-backed authorizer the service decides with,
	// the same one the transports gate on. NewService wires it as
	// SetAuthorizer does; nil leaves RBAC off, as SetAuthorizer(nil) does.
	Authorizer *auth.Authorizer
}

// Get returns the initialized XKMSService singleton.
// Returns ErrNotInitialized if Initialize has not been called.
func Get() (*XKMSService, error) {
	initMu.RLock()
	defer initMu.RUnlock()
	if service == nil {
		return nil, ErrNotInitialized
	}
	return service, nil
}

// SetSPIFFETrustDomain sets the operator-configured SPIFFE trust domain used
// to stamp tenant-scoped SPIFFE SANs onto broker-issued client certificates.
// An empty trust domain disables SPIFFE SAN synthesis.
func (s *XKMSService) SetSPIFFETrustDomain(trustDomain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spiffeTrustDomain = trustDomain
}

// SPIFFETrustDomain returns the configured SPIFFE trust domain.
func (s *XKMSService) SPIFFETrustDomain() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.spiffeTrustDomain
}

// SetPINManager sets the PIN backend subsystem.
func (s *XKMSService) SetPINManager(p qrdbsdk.PINBackend) { s.pinManager.store(p) }

// SetPasswordStore sets the static password management subsystem.
func (s *XKMSService) SetPasswordStore(p *staticpw.DAOStore) { s.passwordStore.store(p) }

// SetPKCS11StateStore wires the remote-mode PKCS#11 state persistence store.
func (s *XKMSService) SetPKCS11StateStore(p *pkcs11state.Store) { s.pkcs11StateStore = p }

// SetCeremonyUsers wires the per-tenant user client invitation redemption
// reads and activates accounts through.
func (s *XKMSService) SetCeremonyUsers(users func(tenantID string) qrdbtransport.UserClient) {
	s.ceremonyUsers = users
}

// inviteUsers returns the user client an invitation of tenantID is redeemed
// through: the tenant-confined ceremony client when one is wired, else the
// service's user client.
func (s *XKMSService) inviteUsers(tenantID string) qrdbtransport.UserClient {
	if s.ceremonyUsers != nil && tenantID != "" {
		if users := s.ceremonyUsers(tenantID); users != nil {
			return users
		}
	}
	return s.users
}

// SetUserClients wires the embedded qrdb node's user and role clients into the
// service so xkms can present its own user-management API backed by qrdb.
func (s *XKMSService) SetUserClients(users qrdbtransport.UserClient, roles qrdbtransport.RoleClient) {
	s.users = users
	s.roles = roles
}

// SetTokenIssuer wires the session-token issuer so DisableUser and
// DeleteUser can revoke every refresh-token session belonging to the
// affected account (go-xkms#1297).
func (s *XKMSService) SetTokenIssuer(issuer *token.Issuer) { s.tokenIssuer = issuer }

// SetPlatformStore sets the sealed platform credential store subsystem.
func (s *XKMSService) SetPlatformStore(p seal.PlatformStore) { s.platformStore.store(p) }

// SetDEKStatusSource wires the tenant DEK keyring status source SafetyReport
// counts; nil wires none.
func (s *XKMSService) SetDEKStatusSource(src DEKStatusSource) { s.dekStatus.store(src) }

// DEKStatusSource returns the source SetDEKStatusSource wired, nil when none was.
func (s *XKMSService) DEKStatusSource() DEKStatusSource { return s.dekStatus.load() }

// SetEscrowRegistry wires the external key-escrow agent registry
// (pkg/escrow) into the service.
func (s *XKMSService) SetEscrowRegistry(r *escrow.Registry) { s.escrow = r }

// SetTenantCAKeys hands the service the server's tenant CA key service, the
// one that holds every tenant CA key in a backend. A nil keys clears it.
func (s *XKMSService) SetTenantCAKeys(keys kms.TenantCAKeys) {
	if keys == nil {
		s.tenantCAKeys.Store(nil)
		return
	}
	s.tenantCAKeys.Store(&tenantCAKeysHolder{keys: keys})
}

// TenantCAKeys returns the tenant CA key service set by SetTenantCAKeys, or
// nil when none is set.
func (s *XKMSService) TenantCAKeys() kms.TenantCAKeys {
	h := s.tenantCAKeys.Load()
	if h == nil {
		return nil
	}
	return h.keys
}

// SetWebAuthn sets the WebAuthn/FIDO2 subsystem.
func (s *XKMSService) SetWebAuthn(w *webauthn.Service) { s.webauthnService.Store(w) }

// SetWebAuthnTenants makes the passkey ceremonies tenant-aware
// (go-xkms#2319): a request naming a tenant reaches that tenant's relying
// party, an unknown tenant reaches the decoy, and an empty tenant keeps the
// SetWebAuthn service.
func (s *XKMSService) SetWebAuthnTenants(r *webauthn.TenantRouter) { s.webauthnTenants.Store(r) }

// WebAuthnTenants returns the tenant router the SDK ceremony lane routes
// through, nil when none is installed.
func (s *XKMSService) WebAuthnTenants() *webauthn.TenantRouter { return s.webauthnTenants.Load() }

// WebAuthnTenantExists reports whether tenantID names a registered tenant,
// for TenantRouter. A login is unauthenticated, so this asks the tenant
// service directly with no caller admission; it answers only the router,
// never a client. Only qrdbsdk.ErrTenantMissing reads as an unknown tenant,
// which the router answers with the decoy; any other failure is returned.
func (s *XKMSService) WebAuthnTenantExists(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" {
		return false, nil
	}
	// No directory means existence is unknown, not "absent": answering
	// false would decoy every real tenant's login, so fail closed.
	if s.tenantService == nil {
		return false, ErrTenantServiceNotConfigured
	}
	info, err := s.tenantService.GetTenant(ctx, tenantID)
	if err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) {
			return false, nil
		}
		return false, err
	}
	// go-qrdb's operational status is the one an administrator changes
	// (UpdateTenantStatus): only a matching directory entry that is active
	// admits login and refresh. An empty status (a record older than the
	// field) fails closed, as go-qrdb reads it.
	if info == nil || info.ID != tenantID || !info.Status.IsActive() {
		return false, nil
	}
	// A tenant can outlive its deletion in go-qrdb while its local record
	// is marked deleted; GetTenantDetail refuses it, so login must too.
	detail, err := tenantDetail(ctx, s.tenantRecords.load(), tenantInfoToTransport(info))
	if err != nil {
		var deleted *TenantDeletedError
		if errors.As(err, &deleted) {
			return false, nil
		}
		return false, err
	}
	// The local CA record must also be active (absent reads as active):
	// a record marked suspended is refused like a deleted one.
	return detail.Status() == transport.TenantStatusActive, nil
}

// webauthnFor returns the relying party of tenantID, applying the tenant host
// rule to the host webauthn.ContextWithRequestHost put on ctx (no host and no
// tenant reaches the system RP).
// Codex round 2 on #2387: the SDK lane must follow the same host rule as
// pkg/webauthn/http, so a mapped host decoys a login naming another tenant.
func (s *XKMSService) webauthnFor(ctx context.Context, tenantID string) (*webauthn.Service, error) {
	router := s.webauthnTenants.Load()
	if router == nil {
		// No router (the exported adapter, or a router that failed to
		// build): an explicit tenant is honoured only when it is the one
		// the installed relying party serves, never answered by it.
		svc := s.webauthnService.Load()
		if tenantID != "" && svc != nil && tenantID != svc.TenantID() {
			return nil, ErrWebAuthnTenantNotRouted
		}
		return svc, nil
	}
	return router.ForRequest(ctx, webauthn.RequestHostFromContext(ctx), tenantID)
}

// SetInviteStore wires the per-tenant enrollment-invitation store
// (go-xkms#1294 part B) into the service. Nil leaves invitations
// unconfigured: CreateUser then refuses to create an account it cannot
// issue an activation link for, and every invite-redemption entry point
// reports ErrNotConfigured.
func (s *XKMSService) SetInviteStore(store InviteStore) { s.inviteStore = store }

// SetInviteConfig wires the operator-configured invitation link base URL
// and TTL bounds. The zero value is usable (see InviteConfig).
func (s *XKMSService) SetInviteConfig(cfg InviteConfig) { s.inviteConfig = cfg }

// SetAuthorizer wires the process's qrdb-backed Authorizer into the service
// for the decisions that are made below the transport gate (see QueryAudit).
// Pass the same Authorizer the transports use; nil means RBAC is disabled.
func (s *XKMSService) SetAuthorizer(a *auth.Authorizer) {
	s.authorizer = a
}

// EnabledAuthorizer returns the service's qrdb-backed Authorizer for
// embedders, or the nil interface when none is wired or RBAC is disabled. A
// disabled *auth.Authorizer allows every request, so it is never returned: a
// caller that refuses when the result is nil keeps refusing.
func (s *XKMSService) EnabledAuthorizer() qrdbsdk.Authorizer {
	if s == nil || !s.authorizer.Enabled() {
		return nil
	}
	return s.authorizer
}

// Authorizer returns the authorizer SetAuthorizer set, nil when none was.
func (s *XKMSService) Authorizer() *auth.Authorizer {
	return s.authorizer
}

// AuthorizeCaller reports whether the identity ctx carries holds
// resource:action, for a decision made below the transport gate (for example
// ssh:service, which only a request's scope reveals is needed). It returns nil
// when allowed; with no Authorizer wired, RBAC is disabled and every request
// is allowed, as at the transport gate.
func (s *XKMSService) AuthorizeCaller(ctx context.Context, resource, action string) error {
	return s.authorizer.Authorize(ctx, auth.GetIdentity(ctx), resource, action)
}

// SetAuditLogger wires the node audit sink the service records its own
// authorization decisions on (the ones made below the transport gate, such
// as users:invite on CreateUser). Pass the sink the transports use; nil
// means auditing is off. The service never closes it.
func (s *XKMSService) SetAuditLogger(sink qrdbsdk.NodeAuditLogger) {
	s.auditLogger = sink
}

// AuditLogger returns the sink SetAuditLogger set, nil when none was.
func (s *XKMSService) AuditLogger() qrdbsdk.NodeAuditLogger {
	return s.auditLogger
}

// SetTenantTargetAuthorizer wires the host's target-aware authorizer (the
// AuthMiddleware its transports gate on), which decides a request naming a
// tenant other than the caller's under go-qrdb's scope rules. Nil confines
// every decision to the caller's own tenant.
func (s *XKMSService) SetTenantTargetAuthorizer(a qrdbserver.TenantTargetAuthorizer) {
	s.tenantTarget = a
}

// authorizeTenant is AuthorizeCaller for identity against tenantID ("" is the
// identity's own tenant). A foreign tenant is decided by the tenant-target
// authorizer on the supplied identity, and refused when none is wired.
func (s *XKMSService) authorizeTenant(ctx context.Context, identity *auth.Identity, tenantID, resource, action string) error {
	own := qrdbsdk.SystemTenantID
	if identity != nil && identity.TenantID != "" {
		own = identity.TenantID
	}
	if tenantID == "" || tenantID == own {
		if !s.authorizer.Enabled() {
			return nil
		}
		if identity == nil {
			return auth.ErrUnauthenticated
		}
		return s.authorizer.Authorize(ctx, identity, resource, action)
	}
	// A tenant other than the caller's is go-qrdb's decision on that tenant
	// whether or not RBAC is enabled for the caller's own tenant: with no
	// identity or no target authorizer there is no decision to obtain, so
	// the request is refused.
	if identity == nil {
		return auth.ErrUnauthenticated
	}
	if s.tenantTarget == nil {
		return &qrdbsdk.PermissionDeniedError{
			Resource: resource,
			Action:   action,
			Subject:  identity.Subject,
			Reason:   "target tenant is not the caller's tenant",
		}
	}
	bound := *identity
	bound.TenantID = own
	authzCtx := qrdbsdk.ContextWithTenant(auth.WithIdentity(ctx, &bound), own)
	return s.tenantTarget.AuthorizeTenantTarget(authzCtx, tenantID, qrdbsdk.Permission(resource+":"+action))
}

// authorizeAudited is AuthorizeCaller against tenantID (the tenant the
// request names; "" is the caller's own, authorizeTenant)
// with the decision recorded on the audit chain, allow or deny
// (docs/audit-log/engineering.md: denials are logged, always). A failed
// audit write fails the call with go-qrdb's *AuditGateError rather than let
// the decision be acted on unaudited; the refusal itself is returned
// unchanged otherwise.
func (s *XKMSService) authorizeAudited(ctx context.Context, tenantID, resource, action string) error {
	identity := auth.GetIdentity(ctx)
	return s.auditDecision(ctx, identity, tenantID, resource, action, s.authorizeTenant(ctx, identity, tenantID, resource, action))
}

// auditDecision records the decision err (nil is an allow) on identity's
// resource:action against tenantID on the audit chain and returns err, or
// go-qrdb's *AuditGateError when the audit write fails.
func (s *XKMSService) auditDecision(ctx context.Context, identity *auth.Identity, tenantID, resource, action string, err error) error {
	event := &audit.Event{
		Timestamp: time.Now(),
		Action:    action,
		Resource:  resource,
		Outcome:   audit.OutcomeAllow,
		Details:   map[string]string{"layer": "service"},
	}
	if identity != nil {
		event.Subject = identity.Subject
	}
	if tenantID != "" {
		event.Details["target_tenant"] = tenantID
	}
	if err != nil {
		event.Outcome = audit.OutcomeDeny
		event.Details["reason"] = err.Error()
	}
	if auditErr := audit.Emit(ctx, s.auditLogger, event); auditErr != nil {
		return auditErr
	}
	return err
}

// SetClusterClient wires the embedded qrdb node's cluster client into the
// service along with the Raft shard it serves. The service uses it solely to
// resolve the leader's dialable API endpoint for not-leader write redirects
// (ClusterLeaderEndpoint); cluster status, membership and management are
// go-qrdb's own control plane. Passing a nil client configures the service
// for a standalone (non-clustered) node, in which case ClusterLeaderEndpoint
// reports no endpoint.
func (s *XKMSService) SetClusterClient(c ClusterClient, shardID uint64) {
	s.cluster = c
	s.clusterShardID = shardID
}

// Clustered reports whether this node runs as part of a Raft cluster
// (go-qrdb's NewClusteredNode with clustering enabled) rather than the
// standalone single-node engine.
func (s *XKMSService) Clustered() bool {
	return s.cluster != nil
}

// SetTenantService injects go-qrdb's TenantService so the tenant servicer
// delegates lifecycle (entitlement-gated isolation, system-managed auto-unseal,
// quotas, per-tenant hardware barrier sealing) to the canonical implementation.
// Every tenant servicer method requires this to be set; there is no
// barrier-registry fallback.
func (s *XKMSService) SetTenantService(t qrdbsdk.ServiceTenantServicer) { s.tenantService = t }

// TenantService returns the composed go-qrdb TenantService, or nil when it has
// not been wired.
func (s *XKMSService) TenantService() qrdbsdk.ServiceTenantServicer { return s.tenantService }

// SetTenantRecords wires the keeper of the tenants' CA records into the
// tenant lifecycle. It may run while transports already serve requests.
func (s *XKMSService) SetTenantRecords(r TenantRecords) {
	s.tenantRecords.store(r)
	s.tenantRecordsPending.Store(false)
}

// AwaitTenantRecords declares that SetTenantRecords will run once the
// daemon has settled whether tenant records resolve tenant issuers (xkmsd
// wires them after it starts serving). Until then SignCSR,
// IssueCertificate and the crypto policy checks of the tenant issuers
// refuse with ErrTenantRecordsPending, and discovery offers no issuer
// default, rather than take the service-wide CA for an issuer the records
// may name otherwise. SetTenantRecords, with records or nil, ends the wait.
func (s *XKMSService) AwaitTenantRecords() { s.tenantRecordsPending.Store(true) }

// tenantRecordsAwaited reports ErrTenantRecordsPending while the tenant
// records are awaited (AwaitTenantRecords) and not yet wired.
func (s *XKMSService) tenantRecordsAwaited() error {
	if s.tenantRecordsPending.Load() {
		return ErrTenantRecordsPending
	}
	return nil
}

// SetPasswordStoreManager sets the per-tenant password store manager.
func (s *XKMSService) SetPasswordStoreManager(m *staticpw.TenantPasswordStoreManager) {
	s.passwordStoreManager.store(m)
}

// SetCredentialService sets the credential management subsystem.
func (s *XKMSService) SetCredentialService(svc *credentialspkg.Service) {
	s.credentialService.store(svc)
}

// SetCeremonyService sets the init ceremony subsystem. The value is stored as
// any to break the import cycle (xkms -> init -> ca -> xkms). The concrete
// type is *initialize.CeremonyService; callers type-assert after retrieval.
func (s *XKMSService) SetCeremonyService(svc any) {
	s.ceremonyService = svc
}

// CeremonyService returns the ceremony service. Callers must type-assert
// to *initialize.CeremonyService.
func (s *XKMSService) CeremonyService() any {
	return s.ceremonyService
}

// SetCA sets the Certificate Authority provider. The concrete type is *ca.CA
// which implements provider.CA (and optionally provider.TCGCA for TCG ops).
func (s *XKMSService) SetCA(ca provider.CA) {
	s.ca.store(ca)
}

// CA returns the Certificate Authority provider, or nil if not configured.
func (s *XKMSService) CA() provider.CA {
	return s.ca.load()
}

// LookupBackend returns the raw Backend instance for the given name.
// Unlike GetBackend (which is part of the transport.XKMSServicer interface and
// returns a DTO), LookupBackend returns the Backend interface for direct use.
func (s *XKMSService) LookupBackend(name string) (Backend, error) {
	if err := validation.ValidateBackendName(name); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.backends[name]
	if !ok {
		return nil, &ErrBackendLookup{
			Sentinel: ErrBackendNotFound,
			Name:     validation.SanitizeForLog(name),
		}
	}
	return b, nil
}

// LookupTenantBackend returns the named backend viewed through tenantID, so
// every key lookup made against it sees only that tenant's keys. It is the
// tenant-aware form of LookupBackend, for transports that hold a backend name
// and the caller's tenant and resolve keys by common name — a name that is
// unique only within a tenant.
//
// The system tenant resolves to the unscoped backend; see ScopeBackendToTenant.
func (s *XKMSService) LookupTenantBackend(name, tenantID string) (Backend, error) {
	base, err := s.LookupBackend(name)
	if err != nil {
		return nil, err
	}
	return ScopeBackendToTenant(base, tenantID)
}

// DefaultBackendName returns the resolved default backend name, or the empty
// string when none is configured.
func (s *XKMSService) DefaultBackendName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.defaultBackend
}

// LookupDefaultBackend returns the raw Backend interface for the configured
// default backend. Callers that need the backend for direct crypto operations
// should use this instead of the DTO-returning transport interface method.
func (s *XKMSService) LookupDefaultBackend() (Backend, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.defaultBackend == "" {
		return nil, ErrNoDefaultBackend
	}
	b, ok := s.backends[s.defaultBackend]
	if !ok {
		return nil, &ErrBackendLookup{
			Sentinel: ErrBackendNotFound,
			Name:     s.defaultBackend,
		}
	}
	return b, nil
}

// BackendNames returns the names of all registered backends on this service instance.
func (s *XKMSService) BackendNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.backends))
	for name := range s.backends {
		names = append(names, name)
	}
	return names
}

// CanSealDirect returns true if the specified backend supports sealing operations.
// If backendName is empty, checks the default backend. This is the low-level
// boolean check; the transport interface's CanSeal returns a structured response.
func (s *XKMSService) CanSealDirect(backendName ...string) bool {
	var b Backend
	var err error
	if len(backendName) > 0 && backendName[0] != "" {
		b, err = s.LookupBackend(backendName[0])
	} else {
		b, err = s.LookupDefaultBackend()
	}
	if err != nil {
		return false
	}
	return b.CanSeal()
}

// validateTenantAccess checks that the TenantID in KeyAttributes is valid.
// Returns nil when TenantID is empty (single-tenant mode).
func validateTenantAccess(attrs *types.KeyAttributes) error {
	if attrs == nil || attrs.TenantID == "" {
		return nil // single-tenant mode
	}
	return storage.ValidateTenantID(attrs.TenantID)
}

// validateConfiguredBackendNames checks every name in a service configuration
// against the canonical backend-name validator.
//
// Both maps are checked: a key provider is addressed by name exactly as a
// backend is, and validating only one would leave the gap half open. The name
// is reported through SanitizeForLog because it came from a caller.
func validateConfiguredBackendNames(config *ServiceConfig) error {
	for _, named := range []struct {
		kind string
		set  map[string]Backend
	}{
		{"backend", config.Backends},
		{"key provider", config.KeyProviders},
	} {
		for name := range named.set {
			if err := validation.ValidateBackendName(name); err != nil {
				return &ErrBackendLookup{
					Sentinel: ErrInvalidBackendName,
					Name:     named.kind + " " + validation.SanitizeForLog(name),
				}
			}
		}
	}
	return nil
}

// Initialize sets up the xkms service.
// This should be called once at application startup.
// Subsequent calls are no-ops due to sync.Once semantics.
func Initialize(config *ServiceConfig) error {
	var initErr error

	initOnce.Do(func() {
		// The service is built outside the lock and published under the
		// same lock Get reads it under, so a concurrent first caller sees
		// either no service or one fully built (its audit sink and policy
		// store installed), never a torn pointer.
		svc, err := NewService(config)
		initErr = err
		initMu.Lock()
		service = svc
		initMu.Unlock()
	})

	return initErr
}

// Install makes svc, a service its caller built with NewService, the
// process-wide service Get returns, but only when none is installed. It
// reports whether it installed svc. A caller that gets false keeps serving
// its own svc and leaves the installed one, which another module owns, alone:
// it must not wire into, release or close it. Once svc is installed, a later
// Initialize keeps it, and Release(svc) empties the slot again.
func Install(svc *XKMSService) bool {
	initMu.Lock()
	defer initMu.Unlock()
	if svc == nil || service != nil {
		return false
	}
	// Spend the once, so a later Initialize does not build over svc.
	initOnce.Do(func() {})
	service = svc
	return true
}

// NewService builds an XKMSService from config without touching the
// process-wide singleton that Initialize and Get manage.
//
// An embedder that runs its own, separately scoped key service next to
// whatever else the process composes (the node-local signing server in
// pkg/signserver is one) uses this: the instance owns exactly the backends it
// was given, and nothing reached through Get can see or close them. The
// validation is the one Initialize applies, because Initialize is built on it.
func NewService(config *ServiceConfig) (*XKMSService, error) {
	if config == nil {
		return nil, ErrNilConfig
	}

	if len(config.Backends) == 0 {
		return nil, ErrNoBackendsConfigured
	}

	// Validate every configured name before anything is registered.
	//
	// RegisterServiceBackend validates the single name it is handed, and
	// LookupBackend validates on every lookup, so a name that reaches the
	// service through those paths has been checked. Initialize assigned
	// its maps verbatim, which left the bulk entry point — exported to
	// embedders as ServiceInitialize — as the one way to install a name no
	// other path would have admitted.
	//
	// The canonical charset is lowercase, so this also makes a
	// fold-collision unconstructible rather than merely unlikely: two
	// names differing only by case cannot both be valid, and downstream
	// code that compares names case-insensitively (pkg/api/mcp's import
	// guard does) can no longer be pointed at the wrong backend by
	// registering both.
	if err := validateConfiguredBackendNames(config); err != nil {
		return nil, err
	}
	for name, b := range config.Backends {
		if b == nil {
			return nil, &ErrBackendLookup{Sentinel: ErrNilBackend, Name: "backend " + validation.SanitizeForLog(name)}
		}
	}

	// Resolve the default backend deterministically. A name the caller
	// configured is authoritative and must be present — substituting some
	// other store for a default that was named but not loaded hides an
	// operator error and changes where keys land. Only when no default is
	// configured does the package fallback rule apply.
	//
	// Ranging config.Backends to take "the first" entry read Go's
	// randomized map iteration order, so an embedder that supplied several
	// backends and no default got a different one on each start, and keys
	// written before a restart were looked for in another store after it.
	defaultBackend := config.DefaultBackend
	if defaultBackend == "" {
		defaultBackend = ResolveDefaultBackend("", config.Backends)
	}

	// Verify default backend exists
	if _, ok := config.Backends[defaultBackend]; !ok {
		return nil, &ErrBackendLookup{
			Sentinel: ErrDefaultBackendNotFound,
			Name:     validation.SanitizeForLog(defaultBackend),
		}
	}

	svc := &XKMSService{
		backends:       config.Backends,
		keyProviders:   config.KeyProviders,
		defaultBackend: defaultBackend,
		localService:   config.LocalService,
	}
	if config.KeyUseAudit != nil {
		svc.keyUseAudit.store(config.KeyUseAudit)
	}
	if config.KeyVersions != nil {
		svc.keyVersions.store(config.KeyVersions)
	}
	if config.KeyPolicies != nil {
		svc.keyPolicies.store(config.KeyPolicies)
	}
	svc.SetAuthorizer(config.Authorizer)
	return svc, nil
}

// Release clears the process-wide service when it is svc, so the next
// Initialize builds a fresh one. Unlike Reset it closes nothing: the caller
// that built svc's backends closes them. A different or nil svc is a no-op.
func Release(svc *XKMSService) {
	initMu.Lock()
	defer initMu.Unlock()
	if svc == nil || service != svc {
		return
	}
	service = nil
	initOnce = sync.Once{}
}

// Reset clears the service (useful for testing)
func Reset() {
	initMu.Lock()
	defer initMu.Unlock()

	if service != nil {
		service.mu.Lock()
		for _, b := range service.backends {
			if closeErr := b.Close(); closeErr != nil {
				log.Printf("failed to close backend during reset: %v", closeErr)
			}
		}
		for _, kp := range service.keyProviders {
			if closeErr := kp.Close(); closeErr != nil {
				log.Printf("failed to close key provider during reset: %v", closeErr)
			}
		}
		service.backends = nil
		service.keyProviders = nil
		service.mu.Unlock()
	}

	service = nil
	initOnce = sync.Once{}
}

// IsInitialized returns whether the service has been initialized
func IsInitialized() bool {
	initMu.RLock()
	defer initMu.RUnlock()
	return service != nil
}

// UnregisterBackend removes a backend from the service. This is used when
// a backend needs to be replaced (e.g., after a PKCS#11 token reconnection).
func UnregisterBackend(name string) {
	if !IsInitialized() {
		return
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	delete(service.backends, name)
}

func GetBackend(name string) (Backend, error) {
	// Validate backend name to prevent injection attacks
	if err := validation.ValidateBackendName(name); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	if !IsInitialized() {
		return nil, ErrNotInitialized
	}

	return service.lookupBackend(name)
}

// DefaultBackend returns the default backend
func DefaultBackend() (Backend, error) {
	if !IsInitialized() {
		return nil, ErrNotInitialized
	}

	return service.lookupDefaultBackend()
}

// lookupBackend returns the backend registered in s under name. The service's
// own registry is the one consulted, so an instance built by NewService
// resolves its own backends and never the process-wide service's.
func (s *XKMSService) lookupBackend(name string) (Backend, error) {
	if err := validation.ValidateBackendName(name); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	b, ok := s.backends[name]
	if !ok {
		return nil, &ErrBackendLookup{
			Sentinel: ErrBackendNotFound,
			Name:     validation.SanitizeForLog(name),
		}
	}

	return b, nil
}

// lookupDefaultBackend returns s's default backend.
func (s *XKMSService) lookupDefaultBackend() (Backend, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.defaultBackend == "" {
		return nil, ErrNoDefaultBackend
	}

	b, ok := s.backends[s.defaultBackend]
	if !ok {
		return nil, &ErrBackendLookup{
			Sentinel: ErrBackendNotFound,
			Name:     s.defaultBackend,
		}
	}

	return b, nil
}

// BackendFor returns the appropriate backend for the given key attributes.
// If Backend is specified in attrs, returns that backend by its registry
// name. Otherwise returns the default backend.
// This centralizes backend resolution logic to avoid scattered conditionals.
func BackendFor(attrs *types.KeyAttributes) (Backend, error) {
	if attrs == nil {
		return DefaultBackend()
	}

	// Validate tenant access before resolving backend
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}

	return resolveBackendFromAttrs(attrs)
}

// resolveBackendFromAttrs resolves the registered Backend that owns attrs,
// keyed by name -- the model go-xkms#312 settled on: the registry has
// always been service.backends[name], and StoreType is a label the resolved
// backend reports, not a second name for the same map.
//
// attrs.Backend, when set, names the registered backend directly. Every
// producer of KeyAttributes that has a name to give it sets this field --
// ParseKeyIDToAttributes from the Key ID string's backend segment, the
// Simplified API's ListKeys from the registry name it listed under (see
// stampBackendName) -- so there is no supported path left that carries a
// backend selection only in StoreType. Attributes with no Backend resolve
// to DefaultBackend, exactly as attributes with neither field set always
// have.
func resolveBackendFromAttrs(attrs *types.KeyAttributes) (Backend, error) {
	if attrs == nil {
		return DefaultBackend()
	}

	if attrs.Backend != "" {
		return GetBackend(attrs.Backend)
	}

	return DefaultBackend()
}

// ParseCertificateID parses a certificate ID string into KeyAttributes.
// This uses the unified 4-part Key ID format: backend:type:algo:keyname
// All segments except keyname are optional.
//
// Examples:
//   - "my-key" - shorthand for just keyname (uses defaults)
//   - ":::my-key" - explicit form of above
//   - "pkcs11:::my-key" - specify backend only
//   - "pkcs11:signing:ecdsa-p256:my-key" - full specification
func ParseCertificateID(kid string) (*types.KeyAttributes, error) {
	return ParseKeyIDToAttributes(kid)
}

// RegisterServiceBackend dynamically adds a backend to the running xkms service.
// This allows backends discovered after startup (e.g., PKCS#11 tokens
// connected via the admin area) to participate in key operations and PIV.
func RegisterServiceBackend(name string, backend Backend) error {
	if !IsInitialized() {
		return ErrNotInitialized
	}
	if err := validation.ValidateBackendName(name); err != nil {
		return &ErrBackendNameValidation{Err: err}
	}
	if backend == nil {
		return &ErrBackendLookup{Sentinel: ErrNilBackend, Name: validation.SanitizeForLog(name)}
	}

	service.mu.Lock()
	defer service.mu.Unlock()

	service.backends[name] = backend
	return nil
}

// Backends returns the names of all registered backends
func Backends() []string {
	if !IsInitialized() {
		return nil
	}

	service.mu.RLock()
	defer service.mu.RUnlock()

	backends := make([]string, 0, len(service.backends))
	for name := range service.backends {
		backends = append(backends, name)
	}

	return backends
}

// KeyProviders returns the names of all registered key providers.
// Key providers are partial implementations (key generation + limited ops)
// that are composed into full-service backends.
func KeyProviders() []string {
	if !IsInitialized() {
		return nil
	}

	service.mu.RLock()
	defer service.mu.RUnlock()

	providers := make([]string, 0, len(service.keyProviders))
	for name := range service.keyProviders {
		providers = append(providers, name)
	}

	return providers
}

// GetKeyProvider returns a specific key provider by name.
func GetKeyProvider(name string) (Backend, error) {
	if err := validation.ValidateBackendName(name); err != nil {
		return nil, &ErrKeyProviderNameValidation{Err: err}
	}

	if !IsInitialized() {
		return nil, ErrNotInitialized
	}

	service.mu.RLock()
	defer service.mu.RUnlock()

	kp, ok := service.keyProviders[name]
	if !ok {
		return nil, &ErrBackendLookup{
			Sentinel: ErrKeyProviderNotFound,
			Name:     validation.SanitizeForLog(name),
		}
	}

	return kp, nil
}

// getBackendForKID determines which backend to use for a given key ID (kid).
// It parses the 4-part kid format (backend:type:algo:keyname) and returns the
// appropriate backend along with the parsed KeyAttributes.
//
// The kid format supports optional segments:
//   - "my-key" - shorthand for just keyname (uses default backend)
//   - ":::my-key" - explicit form of above
//   - "pkcs11:::my-key" - specify backend only
//   - "pkcs11:signing:ecdsa-p256:my-key" - full specification
func getBackendForKID(kid string) (Backend, *types.KeyAttributes, error) {
	if !IsInitialized() {
		return nil, nil, ErrNotInitialized
	}

	attrs, err := ParseKeyIDToAttributes(kid)
	if err != nil {
		return nil, nil, err
	}
	if err := refuseWrappingKey(attrs); err != nil {
		return nil, nil, err
	}

	b, err := resolveBackendFromAttrs(attrs)
	if err != nil {
		return nil, nil, err
	}

	return b, attrs, nil
}

// loadStoredKeyAttrs resolves cn's PERSISTED key attributes from b's own
// record, rather than the ones ParseKeyIDToAttributes reconstructs from a kid
// string alone.
//
// The kid format "backend:type:algo:keyname" cannot encode Exportable -- or
// any other field the identifier does not carry -- so a caller that only
// parsed the kid always got the zero value for those fields back. That is
// why ExportKey by kid could never succeed even for a key created with
// Exportable: true, and why RotateKey by kid silently downgraded a rotated
// key to Exportable: false regardless of what the original key had (#925).
//
// It reuses findKeyAttrs (servicer_helpers.go), the servicer's CN lookup
// over ListKeys, and translates its miss to backend.ErrKeyNotFound, the
// not-found sentinel every other Simplified API function in this file
// surfaces for an unknown kid.
func loadStoredKeyAttrs(ctx context.Context, b Backend, cn string) (*types.KeyAttributes, error) {
	attrs, err := findKeyAttrs(ctx, b, cn)
	if errors.Is(err, ErrKeyNotFound) {
		return nil, backend.ErrKeyNotFound
	}
	return attrs, err
}

// Simplified API - applications use these functions directly

// stampKeyOrigin sets the key's provenance from the code path that is running,
// discarding whatever the caller supplied.
//
// This is the same rule PKCS#11 applies to CKA_LOCAL: provenance is recorded
// by the system, never accepted as input, and a caller's template has the
// token-computed attributes stripped "so a caller cannot forge provenance"
// (pkg/pkcs11/module/object.go). A provenance field a caller can set is worse
// than no field at all, because a verifier would read it as authoritative when
// it is merely asserted.
//
// It mutates attrs in place: every caller here owns the value it passes for
// the duration of the operation, and the stamped value is what reaches the
// backend's persisted record.
func stampKeyOrigin(attrs *types.KeyAttributes, origin types.KeyOrigin) {
	if attrs == nil {
		return
	}
	attrs.KeyOrigin = origin
}

// GenerateKey generates a new key with the given attributes.
// Uses BackendFor(attrs) to resolve the correct backend based on StoreType.
func GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return nil, err
	}
	stampKeyOrigin(attrs, types.KeyOriginGenerated)

	b, err := BackendFor(attrs)
	if err != nil {
		return nil, err
	}

	// Route to appropriate generation method based on algorithm
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		return b.GenerateRSA(ctx, attrs)
	case x509.ECDSA:
		return b.GenerateECDSA(ctx, attrs)
	case x509.Ed25519:
		return b.GenerateEd25519(ctx, attrs)
	default:
		return nil, &ErrUnsupportedPublicKeyAlgorithm{Algorithm: attrs.KeyAlgorithm}
	}
}

// Key retrieves a key by its attributes.
// Uses BackendFor(attrs) to resolve the correct backend based on StoreType.
func Key(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return nil, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return nil, err
	}

	return b.GetKey(ctx, attrs)
}

// Signer returns a crypto.Signer for the specified key attributes.
// This is the primary method - use SignerByID for string-based lookups.
func Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return nil, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return nil, err
	}

	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	// The handle signs only through the key-use gate: each Sign is one
	// audited use, refused when it cannot be recorded.
	h, err := newGatedKeyHandle(ctx, b, attrs, signer.Public())
	if err != nil {
		return nil, err
	}
	return gatedSigner{h}, nil
}

// Decrypter returns a crypto.Decrypter for the specified key attributes.
// This is the primary method - use DecrypterByID for string-based lookups.
func Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return nil, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return nil, err
	}

	decrypter, err := b.Decrypter(ctx, attrs)
	if err != nil {
		return nil, err
	}
	// The handle decrypts only through the key-use gate: each Decrypt is
	// one audited use, refused when it cannot be recorded.
	h, err := newGatedKeyHandle(ctx, b, attrs, decrypter.Public())
	if err != nil {
		return nil, err
	}
	return gatedDecrypter{h}, nil
}

// DeleteKey deletes a key by its attributes.
// This is the primary method - use DeleteKeyByID for string-based lookups.
func DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := validateTenantAccess(attrs); err != nil {
		return err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return err
	}

	return guardPackageDelete(ctx, attrs, func() error { return b.DeleteKey(ctx, attrs) })
}

// Certificate retrieves a certificate by key attributes.
// This is the primary method - use CertificateByID for string-based lookups.
func Certificate(ctx context.Context, attrs *types.KeyAttributes) (*x509.Certificate, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return nil, err
	}

	return b.GetCert(ctx, attrs.CertificateID())
}

// SaveCertificate saves a certificate using key attributes.
// This is the primary method - use SaveCertificateByID for string-based lookups.
func SaveCertificate(ctx context.Context, attrs *types.KeyAttributes, cert *x509.Certificate) error {
	if err := validateTenantAccess(attrs); err != nil {
		return err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return err
	}

	return b.SaveCert(ctx, attrs.CertificateID(), cert)
}

// DeleteCertificate deletes a certificate by key attributes.
// This is the primary method - use DeleteCertificateByID for string-based lookups.
func DeleteCertificate(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := validateTenantAccess(attrs); err != nil {
		return err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return err
	}

	return b.DeleteCert(ctx, attrs.CertificateID())
}

// CertificateChain retrieves a certificate chain by key attributes.
// This is the primary method - use CertificateChainByID for string-based lookups.
func CertificateChain(ctx context.Context, attrs *types.KeyAttributes) ([]*x509.Certificate, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return nil, err
	}

	return b.GetCertChain(ctx, attrs.CertificateID())
}

// SaveCertificateChain saves a certificate chain using key attributes.
// This is the primary method - use SaveCertificateChainByID for string-based lookups.
func SaveCertificateChain(ctx context.Context, attrs *types.KeyAttributes, chain []*x509.Certificate) error {
	if err := validateTenantAccess(attrs); err != nil {
		return err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return err
	}

	return b.SaveCertChain(ctx, attrs.CertificateID(), chain)
}

// CertificateExists checks if a certificate exists for the given key attributes.
// This is the primary method - use CertificateExistsByID for string-based lookups.
func CertificateExists(ctx context.Context, attrs *types.KeyAttributes) (bool, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return false, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return false, err
	}

	return b.CertExists(ctx, attrs.CertificateID())
}

// TLSCertificate returns a complete tls.Certificate for the given key attributes.
// This is the primary method - use TLSCertificateByID for string-based lookups.
func TLSCertificate(ctx context.Context, attrs *types.KeyAttributes) (tls.Certificate, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return tls.Certificate{}, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return tls.Certificate{}, err
	}

	b, err := BackendFor(attrs)
	if err != nil {
		return tls.Certificate{}, err
	}

	return b.GetTLSCertificate(ctx, attrs.CertificateID(), attrs)
}

// ========================================================================
// Secondary API - String-based lookups (use primary KeyAttributes methods when possible)
// ========================================================================

// KeyByID retrieves a key by its key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer Key(attrs) for type-safe lookups.
func KeyByID(ctx context.Context, kid string) (crypto.PrivateKey, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}
	if err := refuseReservedKey(kid); err != nil {
		return nil, err
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	return b.GetKeyByID(ctx, kid)
}

// SignerByID returns a signer for the specified key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer Signer(attrs) for type-safe lookups.
func SignerByID(ctx context.Context, kid string) (crypto.Signer, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}
	if err := refuseReservedKey(kid); err != nil {
		return nil, err
	}

	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	signer, err := b.GetSignerByID(ctx, kid)
	if err != nil {
		return nil, err
	}
	// Each Sign through the handle is one audited use of the key.
	h, err := newGatedKeyHandle(ctx, b, attrs, signer.Public())
	if err != nil {
		return nil, err
	}
	return gatedSigner{h}, nil
}

// DecrypterByID returns a decrypter for the specified key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer Decrypter(attrs) for type-safe lookups.
func DecrypterByID(ctx context.Context, kid string) (crypto.Decrypter, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}
	if err := refuseReservedKey(kid); err != nil {
		return nil, err
	}

	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	decrypter, err := b.GetDecrypterByID(ctx, kid)
	if err != nil {
		return nil, err
	}
	// Each Decrypt through the handle is one audited use of the key.
	h, err := newGatedKeyHandle(ctx, b, attrs, decrypter.Public())
	if err != nil {
		return nil, err
	}
	return gatedDecrypter{h}, nil
}

// DeleteKeyByID deletes a key by its key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer DeleteKey(attrs) for type-safe lookups.
func DeleteKeyByID(ctx context.Context, kid string) error {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return &ErrKeyIDParse{Err: err}
	}
	if err := refuseReservedKey(kid); err != nil {
		return err
	}

	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return err
	}

	return guardPackageDelete(ctx, attrs, func() error { return b.DeleteKey(ctx, attrs) })
}

// ListKeys lists all keys across all backends or from a specific backend. A
// secret key that is not the service's is left out (see isServiceKey).
func ListKeys(ctx context.Context, backendName ...string) ([]*types.KeyAttributes, error) {
	if !IsInitialized() {
		return nil, ErrNotInitialized
	}

	// Validate backend name if provided
	if len(backendName) > 0 && backendName[0] != "" {
		if err := validation.ValidateBackendName(backendName[0]); err != nil {
			return nil, &ErrBackendNameValidation{Err: err}
		}
	}

	service.mu.RLock()
	defer service.mu.RUnlock()

	var allKeys []*types.KeyAttributes

	if len(backendName) > 0 && backendName[0] != "" {
		// List from specific backend
		b, ok := service.backends[backendName[0]]
		if !ok {
			return nil, &ErrBackendLookup{
				Sentinel: ErrBackendNotFound,
				Name:     validation.SanitizeForLog(backendName[0]),
			}
		}

		keys, err := b.ListKeys(ctx)
		if err != nil {
			return nil, err
		}
		keys = serviceKeys(keys)
		stampBackendName(keys, backendName[0])
		return keys, nil
	}

	// List from all backends
	for name, b := range service.backends {
		keys, err := b.ListKeys(ctx)
		if err != nil {
			// Log error but continue with other backends
			continue
		}
		keys = serviceKeys(keys)
		stampBackendName(keys, name)
		allKeys = append(allKeys, keys...)
	}

	return allKeys, nil
}

// stampBackendName sets attrs.Backend to name on every listed key.
//
// A backend's own ListKeys cannot know its registered name -- that mapping
// lives only in service.backends, one layer up -- so a key read back via
// ListKeys otherwise carries no Backend at all (go-xkms#312). This is the
// one place in the Simplified API that knows both the keys and the name
// they were listed under, and every caller that lists keys and then passes
// one to Key/Signer/Decrypter/DeleteKey (as the PIV slot lookups do) depends
// on the attributes it hands back resolving to the same backend the listing
// came from.
func stampBackendName(keys []*types.KeyAttributes, name string) {
	for _, k := range keys {
		if k != nil {
			k.Backend = name
		}
	}
}

// SaveCertificateByID saves a certificate by key ID.
// Format: "backend:key-id" or just "key-id" (uses default backend).
// Prefer SaveCertificate(attrs, cert) for type-safe lookups.
func SaveCertificateByID(ctx context.Context, kid string, cert *x509.Certificate) error {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return err
	}

	return b.SaveCert(ctx, kid, cert)
}

// CertificateByID retrieves a certificate by key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer Certificate(attrs) for type-safe lookups.
func CertificateByID(ctx context.Context, kid string) (*x509.Certificate, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	return b.GetCert(ctx, kid)
}

// DeleteCertificateByID deletes a certificate by key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer DeleteCertificate(attrs) for type-safe lookups.
func DeleteCertificateByID(ctx context.Context, kid string) error {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return err
	}

	return b.DeleteCert(ctx, kid)
}

// ListCertificates lists all certificate IDs across all backends or from a specific backend
func ListCertificates(ctx context.Context, backendName ...string) ([]string, error) {
	if !IsInitialized() {
		return nil, ErrNotInitialized
	}

	// Validate backend name if provided
	if len(backendName) > 0 && backendName[0] != "" {
		if err := validation.ValidateBackendName(backendName[0]); err != nil {
			return nil, &ErrBackendNameValidation{Err: err}
		}
	}

	service.mu.RLock()
	defer service.mu.RUnlock()

	var allCerts []string

	if len(backendName) > 0 && backendName[0] != "" {
		// List from specific backend
		b, ok := service.backends[backendName[0]]
		if !ok {
			return nil, &ErrBackendLookup{
				Sentinel: ErrBackendNotFound,
				Name:     validation.SanitizeForLog(backendName[0]),
			}
		}

		return b.ListCerts(ctx)
	}

	// List from all backends
	for _, b := range service.backends {
		certs, err := b.ListCerts(ctx)
		if err != nil {
			// Log error but continue with other backends
			continue
		}
		allCerts = append(allCerts, certs...)
	}

	return allCerts, nil
}

// Close closes all backends (called at application shutdown)
func Close() error {
	if !IsInitialized() {
		return nil
	}

	service.mu.Lock()
	defer service.mu.Unlock()

	var errs []error
	for name, b := range service.backends {
		if err := b.Close(); err != nil {
			errs = append(errs, &ErrBackendCloseItem{Backend: name, Err: err})
		}
	}

	if len(errs) > 0 {
		return &ErrBackendClose{Errs: errs}
	}

	return nil
}

// ========================================================================
// Sealing Operations
// ========================================================================

// Seal encrypts/protects data using the specified backend's sealing mechanism.
// The backendName parameter specifies which backend to use for sealing.
// If backendName is empty, the default backend is used.
//
// Different backends provide different security guarantees:
//   - TPM2: PCR-bound hardware sealing (strongest)
//   - PKCS#11: HSM-backed AES-GCM encryption
//   - AWS/Azure/GCP KMS: Cloud-managed envelope encryption
//   - PKCS#8: Software-based HKDF + AES-GCM (portable but weaker)
//
// Example:
//
//	// Seal with default backend
//	sealed, err := xkms.Seal(ctx, secretData, &types.SealOptions{
//	    KeyAttributes: keyAttrs,
//	})
//
//	// Seal with specific backend
//	sealed, err := xkms.SealWithBackend(ctx, "tpm2", secretData, opts)
func Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	b, err := DefaultBackend()
	if err != nil {
		return nil, err
	}
	svc, err := Get()
	if err != nil {
		return nil, err
	}
	return svc.sealWith(ctx, b, svc.defaultBackendName(), data, opts)
}

// SealWithBackend seals data using a specific backend.
// This is useful when you need to seal with a non-default backend.
func SealWithBackend(ctx context.Context, backendName string, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	// Validate backend name to prevent injection attacks
	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}
	svc, err := Get()
	if err != nil {
		return nil, err
	}
	return svc.sealWith(ctx, b, backendName, data, opts)
}

// Unseal decrypts/recovers data that was previously sealed.
// The sealed data's backend type determines which backend is used for unsealing.
// The backendName is optional; if provided it must match the sealed data's backend.
//
// Example:
//
//	// Unseal - backend is determined from sealed data
//	plaintext, err := xkms.Unseal(ctx, sealed, &types.UnsealOptions{
//	    KeyAttributes: keyAttrs,
//	})
func Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	if sealed == nil {
		return nil, ErrInvalidSealedData
	}

	// Find the backend that matches the sealed data's backend type. The
	// lookup lock is released before the key gate runs.
	svc, err := Get()
	if err != nil {
		return nil, err
	}
	b, name := svc.backendNamed(func(b Backend) bool { return b.KeyProvider().Type() == sealed.Backend })
	if b != nil {
		return svc.unsealWith(ctx, b, name, sealed, opts)
	}

	return nil, &ErrUnsealBackendNotFound{BackendType: sealed.Backend}
}

// UnsealWithBackend unseals data using a specific backend.
// The backend must match the sealed data's backend type.
func UnsealWithBackend(ctx context.Context, backendName string, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	// Validate backend name to prevent injection attacks
	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}
	svc, err := Get()
	if err != nil {
		return nil, err
	}
	return svc.unsealWith(ctx, b, backendName, sealed, opts)
}

// CanSeal returns true if the specified backend supports sealing operations.
// If backendName is empty, checks the default backend.
func CanSeal(backendName ...string) bool {
	var b Backend
	var err error

	if len(backendName) > 0 && backendName[0] != "" {
		b, err = GetBackend(backendName[0])
	} else {
		b, err = DefaultBackend()
	}

	if err != nil {
		return false
	}

	return b.CanSeal()
}

// ========================================================================
// Backend Information
// ========================================================================

// BackendInfo contains information about a backend.
type BackendInfo struct {
	// ID is the backend's unique identifier/name
	ID string

	// Type is the backend type (e.g., "pkcs8", "pkcs11", "tpm2", etc.)
	Type types.BackendType

	// HardwareBacked indicates if keys are stored in hardware
	HardwareBacked bool

	// Capabilities describes what features the backend supports
	Capabilities types.Capabilities
}

// GetBackendInfo returns information about a specific backend.
func GetBackendInfo(name string) (*BackendInfo, error) {
	if err := validation.ValidateBackendName(name); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(name)
	if err != nil {
		return nil, err
	}

	kp := b.KeyProvider()
	caps := kp.Capabilities()

	return &BackendInfo{
		ID:             name,
		Type:           kp.Type(),
		HardwareBacked: caps.HardwareBacked,
		Capabilities:   caps,
	}, nil
}

// GetBackendCapabilities returns the capabilities of a specific backend.
func GetBackendCapabilities(name string) (types.Capabilities, error) {
	if err := validation.ValidateBackendName(name); err != nil {
		return types.Capabilities{}, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(name)
	if err != nil {
		return types.Capabilities{}, err
	}

	return b.KeyProvider().Capabilities(), nil
}

// ========================================================================
// Extended Key Operations
// ========================================================================

// GenerateKeyWithBackend generates a new key on a specific backend.
func GenerateKeyWithBackend(ctx context.Context, backendName string, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return nil, err
	}
	stampKeyOrigin(attrs, types.KeyOriginGenerated)

	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}

	switch attrs.KeyAlgorithm {
	case x509.RSA:
		return b.GenerateRSA(ctx, attrs)
	case x509.ECDSA:
		return b.GenerateECDSA(ctx, attrs)
	case x509.Ed25519:
		return b.GenerateEd25519(ctx, attrs)
	default:
		return nil, &ErrUnsupportedPublicKeyAlgorithm{Algorithm: attrs.KeyAlgorithm}
	}
}

// RotateKey creates the next version of the key a kid names and makes it
// current, exactly as XKMSService.RotateKey does: the new version is a new
// backend key "<keyname>--v<n>" with the key's algorithm and attributes, and
// every earlier version is kept. It returns the new version's private key
// (nil for a symmetric key, whose material is not handed out).
//
// The kid format is "backend:type:algo:keyname" with optional segments, or
// just "keyname" (uses defaults). The key is resolved on the unscoped backend,
// as every kid operation is. It needs the key-version store; without one it
// returns ErrKeyVersionsNotConfigured.
func RotateKey(ctx context.Context, kid string) (crypto.PrivateKey, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	svc, err := Get()
	if err != nil {
		return nil, err
	}
	backendName := attrs.Backend
	if backendName == "" {
		backendName = svc.defaultBackendName()
	}

	rotated, err := svc.rotateKey(ctx, b, backendName, attrs.CN, nil)
	if errors.Is(err, ErrKeyNotFound) {
		// A kid operation reports a missing key as the backend sentinel,
		// as loadStoredKeyAttrs does.
		return nil, backend.ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}
	return rotated.key, nil
}

// ========================================================================
// Signing and Verification
// ========================================================================

// SignOptions contains options for signing operations.
type SignOptions struct {
	// Hash is the hash algorithm to use (default: SHA256). It does not apply
	// to an Ed25519 or ML-DSA key, which signs the message itself; an Ed25519
	// key on a phone refuses a request that names one.
	Hash crypto.Hash

	// PSSOptions for RSA-PSS signatures (optional)
	PSSOptions *rsa.PSSOptions

	// BlobCN, when set, persists the produced digest and signature through
	// the backend's SignerStore, keyed by the signing key's CN and this blob
	// CN. A later Verify call against the same key with the same
	// VerifyOpts.BlobCN and VerifyOpts.IntegrityCheck set confirms the
	// digest presented for verification against this persisted record.
	BlobCN string
}

// Sign signs data using the specified key.
// The kid format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func Sign(ctx context.Context, kid string, data []byte, opts *SignOptions) ([]byte, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}
	if err := refuseReservedKey(kid); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &SignOptions{}
	}

	var (
		signature, savedDigest []byte
		saveTo                 Backend
		saveOpts               *store.SignerOpts
	)
	err := gateHelperKeyUse(ctx, kid, keypolicy.OpSign, helperCurrent, func(b Backend, attrs *types.KeyAttributes) error {
		signer, err := b.Signer(ctx, attrs)
		if err != nil {
			return &ErrCryptoOperation{Operation: "signer", Err: err}
		}

		var (
			digest, sig []byte
			format      string
		)
		// Ed25519 uses pure signing (no prehashing) by default, and ML-DSA
		// has no other form. The signer expects the raw message and
		// crypto.Hash(0) as SignerOpts. The digest persisted for BlobCN is
		// the raw message for Ed25519, matching how
		// signing.SignerOpts.GetDigest treats a zero Hash, and a checksum of
		// the message, marked as one, for ML-DSA (mldsaBlobFormat).
		switch {
		case isMLDSAKey(attrs, signer.Public()):
			if opts.BlobCN != "" {
				sum := sha256.Sum256(data)
				digest, format = sum[:], mldsaBlobFormat
			}
			sig, err = signer.Sign(nil, data, crypto.Hash(0))
		case attrs.KeyAlgorithm == x509.Ed25519:
			digest = data
			sig, err = signEd25519Message(signer, nil, data, opts.Hash)
		default:
			if opts.Hash == 0 {
				opts.Hash = crypto.SHA256
			}

			hasher := opts.Hash.New()
			hasher.Write(data)
			digest = hasher.Sum(nil)

			var signerOpts crypto.SignerOpts = opts.Hash
			if opts.PSSOptions != nil {
				signerOpts = opts.PSSOptions
			}

			if signerOpts.HashFunc() == opts.Hash {
				sig, err = signHashedMessage(signer, nil, data, digest, signerOpts)
			} else {
				// PSSOptions name another hash than the digest's: the
				// signer decides on the digest, as it always has.
				sig, err = signer.Sign(nil, digest, signerOpts)
			}
		}
		if err != nil {
			return err
		}

		signature, savedDigest, saveTo = sig, digest, b
		saveOpts = &store.SignerOpts{KeyAttributes: attrs, BlobCN: opts.BlobCN, DigestFormat: format}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The signature is saved only once its use's audit event is written: a
	// use that cannot be audited leaves no saved signature.
	if opts.BlobCN != "" {
		if saveErr := saveTo.SignerStore().SaveSignature(saveOpts, signature, savedDigest); saveErr != nil {
			return nil, saveErr
		}
	}
	return signature, nil
}

// Verify verifies a signature against data using the specified key.
// The kid format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func Verify(ctx context.Context, kid string, data, signature []byte, opts *types.VerifyOpts) error {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return &ErrKeyIDParse{Err: err}
	}

	if opts == nil {
		opts = &types.VerifyOpts{Hash: crypto.SHA256}
	}
	// A signature names no key version: every enabled version is tried,
	// newest first, and the event names the one that verified. Only the
	// signing version's public key passes the check. An error other than a
	// signature mismatch ends the call.
	return gateHelperKeyUse(ctx, kid, keypolicy.OpVerify, helperTrial, func(b Backend, attrs *types.KeyAttributes) error {
		vopts := *opts
		return verifyHelperWith(ctx, b, attrs, data, signature, &vopts)
	})
}

// verifyHelperWith checks signature over data with the public half of the key
// version attrs names.
func verifyHelperWith(ctx context.Context, b Backend, attrs *types.KeyAttributes, data, signature []byte, opts *types.VerifyOpts) error {
	privKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return &ErrKeyOperation{Operation: "get key", Err: err}
	}

	var pubKey crypto.PublicKey
	if signer, ok := privKey.(crypto.Signer); ok {
		pubKey = signer.Public()
	} else {
		return ErrKeySigningNotSupported
	}

	if opts.IntegrityCheck {
		// The store's Checksum keys its lookup by KeyAttributes.CN; the
		// caller names the key through kid, not through opts, so attrs
		// resolved from kid fills this in when the caller left it unset.
		if opts.KeyAttributes == nil {
			opts.KeyAttributes = attrs
		}
		if opts.ChecksumProvider == nil {
			opts.ChecksumProvider = b.SignerStore()
		}
	}

	// Ed25519 and ML-DSA use pure verification (no prehashing). Verify
	// against the raw message, not a hash. A local copy carries BlobCN,
	// IntegrityCheck and ChecksumProvider through without mutating the
	// caller's opts. An ML-DSA signature is checked by verifyMLDSA, as
	// XKMSService.Verify checks it, and its blob record by checkMLDSABlob:
	// the verifier would compare the record with the message itself.
	if isMLDSAKey(attrs, pubKey) {
		resp, err := verifyMLDSA(b, attrs, pubKey, data, signature)
		if err != nil {
			return err
		}
		if !resp.Valid {
			return backend.RejectSignature(&errs.Message{Msg: "ML-DSA signature verification failed"})
		}
		if opts.IntegrityCheck {
			return checkMLDSABlob(opts, data)
		}
		return nil
	}
	if attrs.KeyAlgorithm == x509.Ed25519 {
		pureOpts := *opts
		pureOpts.Hash = crypto.Hash(0)
		return verifyClassical(pubKey, data, signature, &pureOpts)
	}

	if opts.Hash == 0 {
		opts.Hash = crypto.SHA256
	}

	hasher := opts.Hash.New()
	hasher.Write(data)
	digest := hasher.Sum(nil)

	return verifyClassical(pubKey, digest, signature, opts)
}

// verifyClassical checks an RSA, ECDSA or Ed25519 signature over input (a
// digest, or an Ed25519 message), then input against the blob record when opts
// asks for the integrity check. A signature that does not verify is marked
// backend.ErrSignatureInvalid; a check that did not complete, and a failed
// integrity check, are not.
func verifyClassical(pubKey crypto.PublicKey, input, signature []byte, opts *types.VerifyOpts) error {
	signatureOnly := *opts
	signatureOnly.IntegrityCheck = false
	if err := types.NewVerifier(&signatureOnly).Verify(pubKey, input, signature); err != nil {
		switch pubKey.(type) {
		case *ecdsa.PublicKey, ed25519.PublicKey:
			// The verifier has no other error for these keys.
			return backend.RejectSignature(err)
		}
		if errors.Is(err, rsa.ErrVerification) {
			return backend.RejectSignature(err)
		}
		return err
	}
	if !opts.IntegrityCheck {
		return nil
	}
	return types.NewVerifier(opts).Verify(pubKey, input, signature)
}

// mldsaBlobFormat is the store.SignerOpts.DigestFormat of a blob an ML-DSA key
// signed: the digest is the SHA-256 checksum of the message, whatever hash the
// caller's options name. The signature covers the message itself, so the
// checksum only identifies the blob. A record without the format is an earlier
// one, whose digest is the message itself: bytes the signer's caller chose,
// which can equal any checksum.
const mldsaBlobFormat = "mldsa-blob-sha256-v1"

// formatChecksumProvider is a types.ChecksumProvider that tells the formats of
// its records apart, as store.SignerStore does.
type formatChecksumProvider interface {
	ChecksumFormat(opts *types.VerifyOpts, format string) ([]byte, error)
}

// checkMLDSABlob confirms that message is the blob recorded under opts.BlobCN
// when an ML-DSA key signed it. A record without mldsaBlobFormat confirms
// nothing and is refused, and so is a provider that cannot tell.
func checkMLDSABlob(opts *types.VerifyOpts, message []byte) error {
	if opts.BlobCN == "" {
		return types.ErrBlobCNRequired
	}
	if opts.ChecksumProvider == nil {
		return types.ErrChecksumProviderRequired
	}
	provider, ok := opts.ChecksumProvider.(formatChecksumProvider)
	if !ok {
		return &errs.Detail{Err: types.ErrIntegrityCheckFailed, Detail: opts.BlobCN + ": the checksum provider reports no record format"}
	}
	recorded, err := provider.ChecksumFormat(opts, mldsaBlobFormat)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(message); !bytes.Equal(recorded, sum[:]) {
		return &errs.Detail{Err: types.ErrIntegrityCheckFailed, Detail: opts.BlobCN}
	}
	return nil
}

// ========================================================================
// Symmetric Encryption/Decryption
// ========================================================================

// Encrypt encrypts data using a symmetric key.
// The kid format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func Encrypt(ctx context.Context, kid string, data []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}
	if _, ok := b.KeyProvider().(types.SymmetricKeyProvider); !ok {
		return nil, &ErrBackendUnsupported{Sentinel: ErrSymmetricNotSupported}
	}

	// The helper meters its encryption by the mode it requests, as
	// XKMSService.Encrypt does: a CBC or ECB encryption is not charged to
	// the AEAD allowance, and one a backend ran as its AEAD anyway is
	// charged late, its ciphertext withheld when that charge is refused.
	var (
		sealed *types.EncryptedData
		key    *versionedKey
		mode   meterMode
		// ranVersion is the version the gate selected, the one that encrypted.
		ranVersion uint32
	)
	var cipherMode string
	if opts != nil {
		cipherMode = string(opts.Mode)
	}
	meter := func(k *versionedKey) meterMode {
		key, mode = k, encryptMeter(k, cipherMode)
		return mode
	}
	err = gateHelperKeyUseMetered(ctx, kid, keypolicy.OpEncrypt, helperCurrent, meter, func(b Backend, attrs *types.KeyAttributes) error {
		symBackend, ok := b.KeyProvider().(types.SymmetricKeyProvider)
		if !ok {
			return &ErrBackendUnsupported{Sentinel: ErrSymmetricNotSupported}
		}
		encrypter, err := symBackend.SymmetricEncrypter(ctx, attrs)
		if err != nil {
			return &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "failed to get symmetric encrypter", Err: err}
		}
		ranVersion = 1
		if base, n, ok := keyversion.Parse(attrs.CN); ok && key != nil && base == key.keyID {
			ranVersion = n
		}
		sealed, err = encrypter.Encrypt(data, opts)
		return err
	}, uint64(len(data)))
	if err != nil {
		return nil, err
	}
	if mode == meterCheck && (len(sealed.Nonce) > 0 || len(sealed.Tag) > 0) {
		svc, err := Get()
		if err != nil {
			return nil, err
		}
		// The charge is of the version that encrypted, the one the gate
		// selected; a rotation since then refuses it.
		if err := svc.meterLateAt(auth.WithLocalCaller(ctx), key, keypolicy.OpEncrypt, ranVersion, uint64(len(data))); err != nil {
			return nil, err
		}
	}
	return sealed, nil
}

// Decrypt decrypts data using a symmetric key.
// The kid format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func Decrypt(ctx context.Context, kid string, data *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}
	if _, ok := b.KeyProvider().(types.SymmetricKeyProvider); !ok {
		return nil, &ErrBackendUnsupported{Sentinel: ErrSymmetricNotSupported}
	}

	// An EncryptedData names no key version. An authenticated ciphertext is
	// tried against every enabled version, newest first, and the event names
	// the one that decrypted: only the right key passes its tag. CBC has no
	// tag, so a wrong version can "decrypt" to garbage; it is decrypted only
	// under the single enabled version and refused when there are several.
	var plaintext []byte
	err = gateHelperKeyUse(ctx, kid, keypolicy.OpDecrypt, helperDecryptVersions(opts), func(b Backend, attrs *types.KeyAttributes) error {
		symBackend, ok := b.KeyProvider().(types.SymmetricKeyProvider)
		if !ok {
			return &ErrBackendUnsupported{Sentinel: ErrSymmetricNotSupported}
		}
		encrypter, err := symBackend.SymmetricEncrypter(ctx, attrs)
		if err != nil {
			return &ErrOperationWrap{Sentinel: ErrDecryptionFailed, Detail: "failed to get symmetric encrypter", Err: err}
		}
		plaintext, err = encrypter.Decrypt(data, opts)
		return err
	})
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// helperDecryptVersions picks the versions a Decrypt helper call tries. An
// authenticated (AEAD) mode's tag check makes trying every enabled version
// safe; the CBC and ECB modes carry no tag, so they use the single enabled
// version only.
func helperDecryptVersions(opts *types.DecryptOptions) helperVersions {
	if opts == nil {
		return helperTrial
	}
	switch opts.Mode {
	case types.CipherModeCBC, types.CipherModeCBCPad, types.CipherModeECB:
		return helperSingle
	default:
		return helperTrial
	}
}

// ========================================================================
// Certificate Chain Operations (String-based - prefer KeyAttributes versions)
// ========================================================================

// SaveCertificateChainByID saves a certificate chain by key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer SaveCertificateChain(attrs, chain) for type-safe lookups.
func SaveCertificateChainByID(ctx context.Context, kid string, chain []*x509.Certificate) error {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return err
	}

	return b.SaveCertChain(ctx, kid, chain)
}

// CertificateChainByID retrieves a certificate chain by key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer CertificateChain(attrs) for type-safe lookups.
func CertificateChainByID(ctx context.Context, kid string) ([]*x509.Certificate, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	return b.GetCertChain(ctx, kid)
}

// CertificateExistsByID checks if a certificate exists for the given key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer CertificateExists(attrs) for type-safe lookups.
func CertificateExistsByID(ctx context.Context, kid string) (bool, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return false, &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return false, err
	}

	return b.CertExists(ctx, kid)
}

// ========================================================================
// TLS Operations (String-based - prefer KeyAttributes versions)
// ========================================================================

// TLSCertificateByID returns a complete tls.Certificate by key ID (kid).
// Format: "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
// Prefer TLSCertificate(attrs) for type-safe lookups.
func TLSCertificateByID(ctx context.Context, kid string) (tls.Certificate, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return tls.Certificate{}, &ErrKeyIDParse{Err: err}
	}
	if err := refuseReservedKey(kid); err != nil {
		return tls.Certificate{}, err
	}

	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return tls.Certificate{}, err
	}

	return b.GetTLSCertificate(ctx, kid, attrs)
}

// ========================================================================
// Import/Export Operations
// ========================================================================

// GetImportParameters retrieves parameters needed to import a key into a backend.
func GetImportParameters(ctx context.Context, backendName string, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}

	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Backend:  backendName,
			Detail:   "does not support import operations",
		}
	}

	return importer.GetImportParameters(ctx, attrs, algorithm)
}

// WrapKey wraps key material for secure transport using the specified parameters.
func WrapKey(ctx context.Context, backendName string, keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Backend:  backendName,
			Detail:   "does not support import operations",
		}
	}

	return importer.WrapKey(ctx, keyMaterial, params)
}

// UnwrapKey unwraps key material that was previously wrapped.
func UnwrapKey(ctx context.Context, backendName string, wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error) {
	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Backend:  backendName,
			Detail:   "does not support import operations",
		}
	}

	return importer.UnwrapKey(ctx, wrapped, params)
}

// WrapKeyByID wraps a server-side target key with a server-side wrapping key,
// both identified by key ID and backend, delegating to the initialized
// XKMSService singleton. See XKMSService.WrapKeyByID (servicer_key.go) for
// the operation itself; this is the process-singleton entry point used by
// in-process callers such as the embedded PKCS#11 transport.
func WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	s, err := Get()
	if err != nil {
		return nil, err
	}

	return s.WrapKeyByID(ctx, req)
}

// UnwrapKeyByID unwraps key material with a server-side unwrapping key and
// imports the result as a new key, delegating to the initialized XKMSService
// singleton. See XKMSService.UnwrapKeyByID (servicer_key.go) for the
// operation itself; this is the process-singleton entry point used by
// in-process callers such as the embedded PKCS#11 transport.
func UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error) {
	s, err := Get()
	if err != nil {
		return nil, err
	}

	return s.UnwrapKeyByID(ctx, req)
}

// ImportKey imports externally generated key material into a backend.
func ImportKey(ctx context.Context, backendName string, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	if err := validateTenantAccess(attrs); err != nil {
		return err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return err
	}
	// Whatever the caller claimed, this is the import path.
	stampKeyOrigin(attrs, types.KeyOriginImported)

	if err := validation.ValidateBackendName(backendName); err != nil {
		return &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Backend:  backendName,
			Detail:   "does not support import operations",
		}
	}

	return importer.ImportKey(ctx, attrs, wrapped)
}

// ExportKey exports a key in wrapped form for secure transport.
// The kid format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func ExportKey(ctx context.Context, kid string, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, _, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	exporter, ok := exportBackendFor(b)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Detail:   "does not support export operations",
		}
	}

	// The export is of the current version, gated and audited as the
	// service's own export is.
	var wrapped *backend.WrappedKeyMaterial
	err = gateHelperKeyUse(ctx, kid, keypolicy.OpExportKey, helperCurrent, func(b Backend, attrs *types.KeyAttributes) error {
		// The gate's attributes are the admitted version's persisted record
		// in the caller's tenant, Exportable included (#925); a lookup by
		// name on the unscoped backend could reach another tenant's key.
		var err error
		wrapped, err = exporter.ExportKey(ctx, attrs, algorithm)
		return err
	})
	if err != nil {
		return nil, err
	}
	return wrapped, nil
}

// ========================================================================
// Cross-Backend Operations
// ========================================================================

// CopyKey copies a key from one backend to another.
// The sourceKID format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func CopyKey(ctx context.Context, sourceKID string, destBackend string, destAttrs *types.KeyAttributes) error {
	if err := validation.ValidateKeyReference(sourceKID); err != nil {
		return &ErrKeyIDParse{Err: err}
	}

	if err := validateTenantAccess(destAttrs); err != nil {
		return err
	}
	if err := refuseReservedKey(sourceKID); err != nil {
		return err
	}
	if err := refuseReservedDestination(destAttrs); err != nil {
		return err
	}

	if err := validation.ValidateBackendName(destBackend); err != nil {
		return &ErrBackendNameValidation{Err: err}
	}

	sourceB, _, err := getBackendForKID(sourceKID)
	if err != nil {
		return &ErrCopyKeyBackend{Role: "source", Err: err}
	}

	destB, err := GetBackend(destBackend)
	if err != nil {
		return &ErrCopyKeyBackend{Role: "destination", Err: err}
	}

	sourceExporter, ok := exportBackendFor(sourceB)
	if !ok {
		return &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Detail:   "source backend does not support export operations",
		}
	}

	destImporter, ok := importBackendFor(destB)
	if !ok {
		return &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Detail:   "destination backend does not support import operations",
		}
	}

	// The copy is of the source key's current version, gated and audited as
	// an export of it. The destination key is created only once the use's
	// audit event is written, so a use that cannot be audited leaves no
	// copy behind.
	var wrappedKey *backend.WrappedKeyMaterial
	err = gateHelperKeyUse(ctx, sourceKID, keypolicy.OpExportKey, helperCurrent, func(b Backend, attrs *types.KeyAttributes) error {
		// The gate's attributes are the admitted version's persisted record
		// in the caller's tenant, Exportable included (#925); a lookup by
		// name on the unscoped backend could reach another tenant's key.
		if destAttrs == nil {
			// The copy is the logical key, not the backend key of the
			// version copied: a rotated key's "K--v2" is copied as "K".
			d := *attrs
			if base, _, ok := keyversion.Parse(d.CN); ok {
				d.CN = base
			}
			destAttrs = &d
		}
		// The same source check as XKMSService.CopyKey: the source's RSA
		// modulus is measured and checked, and the destination is told the
		// measured size.
		measuredBits, err := checkCopySourceRSAKeySize(ctx, b, attrs)
		if err != nil {
			return err
		}
		if destAttrs.KeyAlgorithm == x509.RSA || destAttrs.RSAAttributes != nil {
			destAttrs = withMeasuredRSAKeySize(destAttrs, measuredBits)
		}
		wrappedKey, err = exportForCopy(ctx, sourceExporter, destImporter, attrs, destAttrs)
		return err
	})
	if errors.Is(err, backend.ErrKeyNotFound) && !errors.As(err, new(*ErrCopyKeyBackend)) {
		return &ErrCopyKeyBackend{Role: "source", Err: err}
	}
	if err != nil {
		return err
	}
	return destImporter.ImportKey(ctx, destAttrs, wrappedKey)
}

// exportForCopy wraps the source key sourceAttrs names under the
// destination's own import parameters for destAttrs.
func exportForCopy(ctx context.Context, sourceExporter keyExporter, destImporter keyImporter, sourceAttrs, destAttrs *types.KeyAttributes) (*backend.WrappedKeyMaterial, error) {
	algorithm := backend.WrappingAlgorithmRSAES_OAEP_SHA_256
	importParams, err := destImporter.GetImportParameters(ctx, destAttrs, algorithm)
	if err != nil {
		return nil, &ErrImportExportOperation{Operation: "get import parameters", Err: err}
	}

	// The material is wrapped for the DESTINATION's own import parameters via
	// ExportKeyTo, never for a wrapping key the source mints and tracks for
	// itself. Overwriting a plain ExportKey's ImportToken field with the
	// destination's token (this function's own former behaviour) pointed
	// ImportKey at a wrapping key the material was never wrapped under: the
	// token named the destination's key, but the ciphertext was still
	// encrypted under the source's self-minted one, so the destination's
	// unwrap failed for every backend that honours its tokens (go-xkms#154).
	wrappedKey, err := sourceExporter.ExportKeyTo(ctx, sourceAttrs, importParams)
	if err != nil {
		return nil, &ErrImportExportOperation{Operation: "export key", Err: err}
	}
	return wrappedKey, nil
}

// ========================================================================
// Symmetric Key Operations
// ========================================================================

// GenerateSymmetricKey generates a new symmetric key.
func GenerateSymmetricKey(ctx context.Context, backendName string, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if err := validateTenantAccess(attrs); err != nil {
		return nil, err
	}
	if err := refuseReservedDestination(attrs); err != nil {
		return nil, err
	}

	if err := validation.ValidateBackendName(backendName); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	b, err := GetBackend(backendName)
	if err != nil {
		return nil, err
	}

	symBackend, ok := b.KeyProvider().(types.SymmetricKeyProvider)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrSymmetricNotSupported,
			Backend:  backendName,
		}
	}

	return symBackend.GenerateSymmetricKey(ctx, attrs)
}

// GetSymmetricKey retrieves an existing symmetric key.
// The kid format is "backend:type:algo:keyname" with optional segments, or just "keyname" (uses defaults).
func GetSymmetricKey(ctx context.Context, kid string) (types.SymmetricKey, error) {
	if err := validation.ValidateKeyReference(kid); err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}

	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return nil, err
	}

	symBackend, ok := b.KeyProvider().(types.SymmetricKeyProvider)
	if !ok {
		return nil, &ErrBackendUnsupported{Sentinel: ErrSymmetricNotSupported}
	}

	return symBackend.GetSymmetricKey(ctx, attrs)
}
