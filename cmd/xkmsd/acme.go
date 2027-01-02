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

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/gorilla/mux"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/internal/tenantca"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	dns01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01"
	http01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/http-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	acmeentities "github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmekms "github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/linter"
	acmenonce "github.com/jeremyhahn/go-xkms/pkg/acme/nonce"
	acmesdk "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	clustercasdk "github.com/jeremyhahn/go-xkms/sdk/go/clusterca"

	acmeserver "github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/circuitbreaker"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	acmemetrics "github.com/jeremyhahn/go-xkms/pkg/acme/server/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	nativeca "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/ratelimit"
	"github.com/jeremyhahn/go-xkms/pkg/server"
)

// ACME integration error types. These are returned from startACMEServer and
// embedded in start-up failures when the ACME subsystem cannot be brought up.
var (
	// ErrACMEBackendUnavailable is returned when the configured keystore
	// backend cannot be resolved from the xkmsd server.
	ErrACMEBackendUnavailable = errors.New("acme: keystore backend not available")

	// ErrACMEObjectStoreConfigure is returned when the object-store backend
	// used to persist ACME state cannot be configured.
	ErrACMEObjectStoreConfigure = errors.New("acme: failed to configure object store")

	// ErrACMECACreate is returned when the ACME certificate authority
	// cannot be created from the supplied configuration.
	ErrACMECACreate = errors.New("acme: failed to create certificate authority")

	// ErrACMEStorageFactory is returned when the ACME storage factory cannot
	// be created.
	ErrACMEStorageFactory = errors.New("acme: failed to create storage factory")

	// ErrACMERestService is returned when the ACME REST service cannot be
	// constructed from the supplied parameters.
	ErrACMERestService = errors.New("acme: failed to create REST service")

	// ErrACMETLSConfig is returned when the ACME TLS configuration cannot be
	// built (e.g. missing cert/key files).
	ErrACMETLSConfig = errors.New("acme: failed to build TLS configuration")

	// ErrACMEClientCALoad is returned when a client CA bundle cannot be
	// loaded from disk.
	ErrACMEClientCALoad = errors.New("acme: failed to load client CA bundle")

	// ErrACMENoClientCAPEM is returned when a client CA bundle file
	// contains no parseable PEM certificates.
	ErrACMENoClientCAPEM = errors.New("acme: no PEM certificates parsed")

	// ErrACMEDeviceAttestAnchors is returned when the device-attest-01 trust
	// anchors cannot be loaded or none is configured. The server does not start:
	// the challenge would otherwise verify against nothing.
	ErrACMEDeviceAttestAnchors = errors.New("acme: failed to configure device-attest-01 trust anchors")

	// ErrACMEDatastoreUnavailable is returned when the xkmsd server has no
	// shared datastore for ACME to persist through and report health on.
	ErrACMEDatastoreUnavailable = errors.New("acme: datastore not available")

	// ErrACMEListen is returned when the ACME listener cannot be bound.
	ErrACMEListen = errors.New("acme: failed to bind listener")

	// ErrACMEAuditLogger is returned when the audit trail cannot be opened.
	// The ACME CA does not start without it: a CA that issues and revokes
	// certificates it cannot record is not a CA any compliance regime accepts.
	ErrACMEAuditLogger = errors.New("acme: failed to open audit trail")

	// ErrACMECAAValidator is returned when the CAA validator cannot be
	// constructed from the supplied configuration.
	ErrACMECAAValidator = errors.New("acme: failed to create CAA validator")

	// ErrACMETrustedProxies is returned when server.trusted_proxies cannot be
	// parsed. Config.Validate rejects a malformed list before xkmsd starts,
	// so this only fires if that invariant is ever broken.
	ErrACMETrustedProxies = errors.New("acme: failed to parse trusted proxies")

	// ErrACMECTConfig is returned when acme.ct cannot be converted to a CT
	// policy. Config.Validate rejects a malformed log key or shard time
	// before xkmsd starts, so this only fires if that invariant is broken.
	ErrACMECTConfig = errors.New("acme: invalid certificate transparency configuration")
)

// acmeServer holds the runtime state of the embedded ACME HTTPS server so it
// can be gracefully shut down alongside the primary xkmsd server.
type acmeServer struct {
	httpServer *http.Server
	listener   net.Listener
	logger     *slog.Logger

	// auditLog is the ACME audit trail. It is flushed and closed during
	// Shutdown so no recorded event is lost on a clean stop.
	auditLog audit.AuditLogger

	// tcgCA and storageFactory are the same TCG-capable CA and ACME storage
	// factory the ACME protocol listener issues from and persists to.
	// Exposed via accessors so the admin surface (admin.go) administers the
	// identical CA and storage state instead of standing up a second copy.
	tcgCA          nativeca.TCGCA
	storageFactory storage.Factory

	// tenants is the store of the tenants' local records. The ACME handlers
	// read endorse-01's WaiveEndorseEvidence from it and the admin surface
	// writes it there, so both sides share this one store (go-xkms#2819).
	tenants qrdbsdk.GenericDAO[*acmeentities.Tenant]

	// endorsements is the store of admin approvals of device endorsement
	// requests: the admin tenant handlers put them and endorse-01 finalize
	// takes them, so both sides share this one store (go-xkms#2616).
	endorsements *endorsement.ApprovalStore

	// routerLimiters holds the tenant-aware and per-category rate limiters
	// mounted on the router. Several of these own a background cleanup
	// goroutine (server.TenantRateLimiter) that Shutdown stops.
	routerLimiters *acmeRouterLimiters

	// doneCh is closed when the server goroutine exits.
	doneCh chan struct{}

	// err records any terminal error from the server goroutine.
	mu  sync.Mutex
	err error
}

// startACMEServer brings up the ACME server on the ACME HTTPS listener when
// cfg.ACME is non-nil and enabled. On success the returned *acmeServer must
// be closed via Shutdown before the process exits to ensure clean release of
// filesystem handles and pending requests. When cfg.ACME is nil or disabled
// the function returns (nil, nil) and the caller can proceed without ACME.
// acmeIssuerSignaturePolicy is the check ACME finalization applies to the
// CA before it signs an order's precertificate and certificate: the
// operator and tenant crypto policies the XKMS issuance verbs apply
// (xkms.XKMSService.PermitIssuerSignature). A server with no XKMS service
// has no policy store, so no policy retires an issuer signature.
func acmeIssuerSignaturePolicy(srv *server.Server) handlers.IssuerSignaturePolicy {
	xkmsService := srv.XKMSService()
	if xkmsService == nil {
		return nil
	}
	return xkmsService.PermitIssuerSignature
}

func startACMEServer(srv *server.Server, cfg *config.Config, logger *slog.Logger) (*acmeServer, error) {
	if cfg.ACME == nil || !cfg.ACME.Enabled {
		return nil, nil
	}

	acmeCfg := cfg.ACME
	logger = logger.With("component", "acme")
	logger.Info("Starting ACME server",
		slog.String("https_addr", acmeCfg.HTTPSAddr),
		slog.String("external_url", acmeCfg.ExternalURL),
		slog.String("keystore_backend", acmeCfg.KeystoreBackend))

	// Client identity: forwarding headers are believed only from the
	// configured reverse proxies (server.trusted_proxies; none by default).
	// This is the one config key for the whole process — pkg/server wires the
	// same list into the REST rate limiters — and the parsed value here feeds
	// both the ACME rate limiter's own client-IP resolution
	// (acmeserver.TrustedProxies, consulted by acmeserver.ClientIP) and the
	// ACME audit trail's source-IP attribution (audit.SetTrustedProxies), so
	// a forwarding header is trusted, or not, identically for both purposes.
	trustedProxies, err := ratelimit.ParseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, &acmeInitError{Stage: "parse trusted proxies", Sentinel: ErrACMETrustedProxies, Err: err}
	}
	acmeserver.TrustedProxies = trustedProxies
	audit.SetTrustedProxies(trustedProxies)

	// Resolve data directory for ACME state. Defaults to "<datastore.path>/acme".
	dataDir := acmeCfg.DataDir
	if dataDir == "" {
		if cfg.Datastore.Path == "" {
			dataDir = "acme"
		} else {
			dataDir = filepath.Join(cfg.Datastore.Path, "acme")
		}
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, &acmeInitError{Stage: "create data dir", Err: err}
	}

	// Open the audit trail before anything else that can issue a certificate.
	// A disabled trail yields the no-op logger; an enabled trail whose log file
	// cannot be created fails the start-up rather than running a CA that
	// silently keeps no record of what it signs.
	auditCfg := acmeCfg.Audit.AuditConfig(dataDir)
	auditLogger, err := audit.NewFileAuditLogger(auditCfg)
	if err != nil {
		return nil, &acmeInitError{Stage: "open audit trail", Sentinel: ErrACMEAuditLogger, Err: err}
	}
	// Every failure below this point must release the audit writer goroutine.
	started := false
	defer func() {
		if !started {
			if cerr := auditLogger.Close(); cerr != nil {
				logger.Warn("acme: failed to close the audit trail after a failed start-up", "error", cerr)
			}
		}
	}()
	if auditLogger.Enabled() {
		logger.Info("ACME audit trail enabled", slog.String("log_path", auditCfg.LogPath))
	} else {
		logger.Warn("ACME audit trail disabled: certificate issuance and revocation will not be recorded")
	}

	// Resolve the keystore backend from the xkmsd server. The ACME CA reuses
	// the same keystore as the primary xkmsd CA when configured identically,
	// so the same physical keys back both subsystems.
	backend := srv.Backend(acmeCfg.KeystoreBackend)
	if backend == nil {
		return nil, &acmeBackendError{
			Backend: acmeCfg.KeystoreBackend,
			Err:     ErrACMEBackendUnavailable,
		}
	}

	// Resolve the primary xkmsd CA. ACME issues certificates through the
	// same TrustedCA that backs the xkmsd REST/gRPC/QUIC surfaces so that
	// both issuance paths share serial counters, revocation state, TCG
	// enrollment artefacts, and trust-chain material. This removes the
	// previous dual-CA wiring where ACME maintained an independent CA
	// instance against a parallel keystore / certstore / object store.
	primaryCA := srv.CA()
	if primaryCA == nil {
		return nil, &acmeInitError{Stage: "resolve primary CA", Err: ErrACMECACreate}
	}
	tcgCA, ok := primaryCA.(nativeca.TCGCA)
	if !ok {
		return nil, &acmeInitError{Stage: "assert TCG CA", Err: ErrACMECACreate}
	}

	// device-attest-01 verifies a device's evidence against configured trust
	// anchors, so the anchors are loaded and checked before anything is
	// started: a server offering the challenge with nothing to anchor it to
	// would verify nothing.
	deviceAttest, err := buildDeviceAttestVerifier(acmeCfg.Challenges)
	if err != nil {
		return nil, &acmeInitError{Stage: "build device-attest-01 verifier", Sentinel: ErrACMEDeviceAttestAnchors, Err: err}
	}

	ds := srv.Datastore()
	if ds == nil {
		return nil, &acmeInitError{Stage: "resolve datastore", Err: ErrACMEDatastoreUnavailable}
	}

	// Create the storage factory for ACME accounts/orders/authorizations.
	// ACME entities persist through the server's datastore: the DAOs come
	// from its go-qrdb DAO factory, so ACME state lives in the same
	// configured engine as the rest of xkmsd. The factory is tenant-aware:
	// tenant records and each tenant's external account bindings live under
	// that tenant, and the admin service and new-account share this factory,
	// so a binding an admin creates for a tenant is read from that tenant's
	// store and the tenant's signing CA is found at order time.
	storageFactory, err := acmeobjstore.NewTenantAwareFactory(ds.DAOFactory())
	if err != nil {
		return nil, &acmeInitError{Stage: "create storage factory", Err: err}
	}
	// The tenants' local records (endorse-01's WaiveEndorseEvidence among
	// their settings) are the storage factory's tenant store, the one the
	// admin service writes.
	tenants, err := storageFactory.TenantDAO()
	if err != nil {
		return nil, &acmeInitError{Stage: "open tenant record store", Err: err}
	}
	// Admin approvals of device endorsement requests live in the same
	// datastore, in their own go-qrdb database, which is opened (created on
	// first start) before the DAO factory can serve it; endorse-01 finalize
	// takes the approval an admin recorded.
	if _, err := ds.DatabaseKVStore(context.Background(), endorsement.DatabaseName); err != nil {
		return nil, &acmeInitError{Stage: "open endorsement approval database", Err: err}
	}
	endorsements, err := endorsement.NewApprovalStore(ds.DAOFactory())
	if err != nil {
		return nil, &acmeInitError{Stage: "create endorsement approval store", Err: err}
	}

	// The shared circuit breaker manager backs every wrapped ACME outbound
	// dependency: the challenge verifiers wrapped below, and the storage
	// breaker RestService creates for its own CA-bundle access. Threading one
	// Manager through both means HealthHandler reports every breaker from a
	// single registry.
	breakers := circuitbreaker.NewManager()

	// HealthHandler reports the shared datastore's readiness through the
	// go-qrdb SDK health checker alongside the breakers above.
	health := qrdbsdk.NewHealthChecker()
	health.RegisterCheck(datastore.HealthCheckName, ds.HealthCheck)

	// Build the challenge verifiers based on configured challenge types.
	challengeMap, attestingVerifiers := buildChallengeMap(acmeCfg.Challenges, acmeCfg.Resilience, breakers, deviceAttest)

	// When cluster ACME enrollment is active, register the pre-sign hook that
	// stamps the SPIFFE node identity (spiffe://<trust-domain>/node/<raft-addr>)
	// as a URI SAN on enrolling nodes' transport certificates, for configured
	// members enroll-01 validated. The hook is a no-op for every other order,
	// so registering it never affects non-cluster issuance.
	preSignHooks, err := buildClusterPreSignHooks(cfg)
	if err != nil {
		return nil, &acmeInitError{Stage: "build cluster pre-sign hooks", Err: err}
	}

	// Normalize directory path. The ACME routes are mounted under this prefix.
	directoryPath := acmeCfg.DirectoryPath
	if directoryPath == "" {
		directoryPath = "/acme"
	}
	directoryPath = "/" + strings.Trim(directoryPath, "/")

	// Build the CAA (RFC 8659) validator that order finalize consults before
	// signing (pkg/acme/server/handlers/order_finalize.go), per the RFC 8555
	// Section 8.1 requirement to check CAA before issuance. This is the one
	// construction path for a CAA validator; pkg/acme/client/trustedca.go's
	// standalone TrustedCA composition builds its own from the same
	// server.NewCAAValidator constructor. pkg/config/acme.go's Validate
	// requires CAAIdentities whenever ACME is enabled, so acmeCfg.CAAIdentities
	// is never empty here in a validated configuration.
	caaValidator, err := acmeserver.NewCAAValidator(&acmeserver.CAAValidatorParams{
		CAAIdentities: acmeCfg.CAAIdentities,
		Logger:        logger,
		Resolver:      acmeCfg.CAADNSServer,
	})
	if err != nil {
		return nil, &acmeInitError{Stage: "create CAA validator", Sentinel: ErrACMECAAValidator, Err: err}
	}

	// Build the per-client admission-control middleware. acmeserver.
	// NewClientRateLimiterMiddleware is the single construction path shared
	// with the standalone TrustedCA (pkg/acme/client/trustedca.go) so
	// neither composition hand-rolls its own limiter wiring. Disabling it is
	// an explicit, logged act: Config.ComplianceGaps reports it and xkmsd
	// refuses to start, so there is no silent way to run the ACME listener
	// unthrottled.
	var rateLimitMiddleware mux.MiddlewareFunc
	if acmeCfg.RateLimit.IsEnabled() {
		rateLimitMiddleware = acmeserver.NewClientRateLimiterMiddleware(
			acmeCfg.RateLimit.ResolveMaxRequests(),
			acmeCfg.RateLimit.ResolveInterval(),
			auditLogger,
		)
		logger.Info("ACME rate limiting enabled",
			slog.Int("max_requests", acmeCfg.RateLimit.ResolveMaxRequests()),
			slog.Duration("interval", acmeCfg.RateLimit.ResolveInterval()))
	} else {
		logger.Warn("ACME rate limiting disabled: the ACME endpoint accepts unlimited " +
			"new-account, new-order, and challenge requests")
	}

	// Build the tenant-aware admission control: the per-tenant overall quota
	// and the RFC 8555 Section 6.6 per-category limiters (new-account,
	// new-order, certificate, failed-validation). Every one of these keys on
	// the tenant handlers.RestService.TenantAuthMiddleware resolves from a
	// fully verified JWS "kid" — never on X-Tenant-ID, the host, or the
	// path — so a client cannot spoof its way into another tenant's bucket
	// or escape its own.
	routerLimiters := buildACMERouterLimiters(&acmeCfg.RateLimit, logger)

	// The CT logs finalize submits each precertificate to (RFC 6962 §4.2);
	// CT is off unless acme.ct enables a log.
	ctPolicy, err := acmeCfg.CT.PolicyConfig()
	if err != nil {
		return nil, &acmeInitError{Stage: "build CT policy", Sentinel: ErrACMECTConfig, Err: err}
	}

	// endorse-01 hardware evidence is checked by the server's evidence
	// formats against the hardware roots of its trust-root store.
	formats, err := compose.BuildAttestationFormats()
	if err != nil {
		return nil, &acmeInitError{Stage: "build evidence formats", Err: err}
	}

	// Construct the REST service that implements all ACME HTTP handlers.
	// tcgCA is the primary xkmsd TrustedCA asserted to TCGCA above; the
	// ACME handlers rely on the TCG extensions (IssueEKCertificate,
	// SignTCGCSRIDevID, ...) exposed by *pkg/ca.CA.
	service, err := handlers.NewRestService(&handlers.Params{
		AllowLoopbackIdentifier:     acmeCfg.Enrollment.AllowLoopbackIdentifier,
		AttestingVerifiers:          attestingVerifiers,
		AuditLogger:                 auditLogger,
		KMSService:                  acmeKMSService(srv),
		BaseRESTURI:                 acmeCfg.ExternalURL,
		CA:                          tcgCA,
		CAAIdentities:               acmeCfg.CAAIdentities,
		CAAValidator:                caaValidator,
		ChallengeMap:                challengeMap,
		ClusterCACN:                 clusterACMEIssuerCN(cfg),
		CT:                          ctPolicy,
		CTBreaker:                   acmeCfg.Resilience.CTSubmitter.CircuitBreakerConfig("ct_submitter"),
		EndorseEABOptional:          !acmeCfg.EndorseEABIsRequired(),
		EndorseDeviceIDMetaKey:      acmeCfg.EndorseDeviceIDMetaKey,
		EndorseEvidence:             &handlers.EndorseEvidence{Formats: formats, Roots: acmeTrustRoots{srv: srv}},
		EndorsementApprovals:        endorsements,
		ExternalAccountRequired:     acmeCfg.ExternalAccountRequired,
		FailedValidationRateLimiter: routerLimiters.failedValidation,
		Lint:                        acmeLintConfig(&acmeCfg.Lint),
		Logger:                      logger,
		NoncePrefix:                 clusterNoncePrefix(cfg),
		NonceLifetime:               acmeCfg.Nonce.ResolveLifetime(),
		NonceMaxUsed:                acmeCfg.Nonce.ResolveMaxUsed(),
		OrderPreSignHooks:           preSignHooks,
		IssuerSignaturePolicy:       acmeIssuerSignaturePolicy(srv),
		Policy:                      acmeCfg.Policy.PolicyConfig(),
		StorageFactory:              storageFactory,
		Tenants:                     tenants,
		TermsOfService:              acmeCfg.TermsOfService,
		Breakers:                    breakers,
		Health:                      health,
		StorageBreaker:              acmeCfg.Resilience.Storage.CircuitBreakerConfig("storage"),
		KMSBreaker:                  acmeCfg.Resilience.KMS.CircuitBreakerConfig("kms"),
		DegradationCacheTTL:         acmeCfg.Resilience.Degradation.ResolveCacheTTL(),
		DegradationStaleTTL:         acmeCfg.Resilience.Degradation.ResolveStaleTTL(),
		DegradationMaxCacheSize:     acmeCfg.Resilience.Degradation.ResolveMaxCacheSize(),
	})
	if err != nil {
		return nil, &acmeInitError{Stage: "create REST service", Sentinel: ErrACMERestService, Err: err}
	}
	// go-qrdb's tenant status gates every tenant-bound order and tenant
	// signing CA resolution. It is in-module wiring, not a Params field.
	if status := acmeTenantStatus(srv); status != nil && !tenantca.InstallStatus(service, status) {
		return nil, &acmeInitError{Stage: "wire tenant status", Sentinel: ErrACMERestService,
			Err: errors.New("the ACME REST service took no tenant status check")}
	}

	// When the cluster CA key strategy delivers post-enrollment material (the
	// tpm-kek cluster seed), its secret-delivery endpoint mounts on the same
	// HTTPS server the joiner already reaches for enrollment. Barrier/hsm
	// deliver nothing, so there is no handler and no endpoint.
	var deliveryHandler http.HandlerFunc
	if delivery := srv.ClusterSecretDeliveryService(); delivery != nil {
		deliveryHandler = delivery.Handler()
	}

	// Build the HTTP router: the ACME routes and the secret delivery.
	router := composeACMEHTTPRouter(service, directoryPath, rateLimitMiddleware, routerLimiters, deliveryHandler, logger)

	// Make the ACME metrics registry part of the same /metrics response
	// xkmsd already serves (pkg/server/server.go startMetrics), rather than
	// standing up a second scrape endpoint.
	srv.RegisterMetricsGatherer(acmemetrics.Registry)

	// Build the TLS configuration for the dedicated ACME listener.
	tlsCfg, err := buildACMETLSConfig(acmeCfg)
	if err != nil {
		return nil, &acmeInitError{Stage: "build TLS config", Sentinel: ErrACMETLSConfig, Err: err}
	}

	// Bind the listener before starting the goroutine so that configuration
	// errors are surfaced synchronously.
	ln, err := tls.Listen("tcp", acmeCfg.HTTPSAddr, tlsCfg)
	if err != nil {
		return nil, &acmeInitError{Stage: "listen on " + acmeCfg.HTTPSAddr, Sentinel: ErrACMEListen, Err: err}
	}

	httpSrv := &http.Server{
		Handler:   router,
		TLSConfig: tlsCfg,
	}
	server.ApplyHardenedTimeouts(httpSrv)

	as := &acmeServer{
		httpServer:     httpSrv,
		listener:       ln,
		logger:         logger,
		auditLog:       auditLogger,
		tcgCA:          tcgCA,
		storageFactory: storageFactory,
		tenants:        tenants,
		endorsements:   endorsements,
		routerLimiters: routerLimiters,
		doneCh:         make(chan struct{}),
	}
	started = true

	go func() {
		defer close(as.doneCh)
		logger.Info("ACME HTTPS server listening", slog.String("addr", acmeCfg.HTTPSAddr))
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			as.mu.Lock()
			as.err = err
			as.mu.Unlock()
			logger.Error("ACME server terminated with error", slog.Any("error", err))
		}
	}()

	return as, nil
}

// acmeKMSService is the server's tenant CA key service, the one the tenant
// admin service makes tenant CA keys in, so a tenant-bound order signs with
// the tenant's own CA. Nil (no tenant-bound issuance) without a server.
func acmeKMSService(srv *server.Server) acmekms.KMSService {
	if srv == nil {
		return nil
	}
	return srv.TenantCAKeys()
}

// errACMETrustRoots reports a server that serves no trust-root store.
var errACMETrustRoots = errors.New("acme: no trust-root store is served")

// acmeTrustRoots reads the trust-root store the server serves, on each call,
// so a root an administrator adds, quarantines or removes counts from the next
// endorse-01 answer on.
type acmeTrustRoots struct{ srv *server.Server }

// CertificatesByPurpose returns the served store's roots of purpose.
func (r acmeTrustRoots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	if r.srv == nil {
		return nil, errACMETrustRoots
	}
	svc := r.srv.XKMSService()
	if svc == nil {
		return nil, errACMETrustRoots
	}
	store := svc.TrustRootStore()
	if store == nil {
		return nil, errACMETrustRoots
	}
	return store.CertificatesByPurpose(purpose)
}

// acmeTenantStatus reads a tenant's status from go-qrdb's tenant service, the
// status UpdateTenantStatus moves, so an account of a suspended or disabled
// tenant neither orders nor finalizes. Nil without a server or tenant
// service.
func acmeTenantStatus(srv *server.Server) func(context.Context, string) (bool, error) {
	if srv == nil {
		return nil
	}
	tenants := srv.TenantService()
	if tenants == nil {
		return nil
	}
	return func(ctx context.Context, tenantID string) (bool, error) {
		t, err := tenants.GetTenant(ctx, tenantID)
		if err != nil {
			return false, fmt.Errorf("read tenant %s status: %w", tenantID, err)
		}
		if t == nil {
			return false, fmt.Errorf("read tenant %s status: no tenant returned", tenantID)
		}
		return t.Status == qrdbsdk.TenantStatusActive, nil
	}
}

// CA returns the TCG-capable certificate authority the ACME server issues
// from, or nil for a nil *acmeServer (ACME disabled). The admin surface
// (admin.go) administers this same CA rather than standing up a second one.
func (a *acmeServer) CA() nativeca.TCGCA {
	if a == nil {
		return nil
	}
	return a.tcgCA
}

// StorageFactory returns the ACME storage factory the ACME server persists
// accounts, orders, and authorizations through, or nil for a nil
// *acmeServer (ACME disabled). The admin surface (admin.go) reads and writes
// the same storage rather than a second copy.
func (a *acmeServer) StorageFactory() storage.Factory {
	if a == nil {
		return nil
	}
	return a.storageFactory
}

// Tenants returns the store of the tenants' local records the ACME handlers
// read endorse-01's evidence setting from, or nil on a nil *acmeServer
// (ACME disabled). The admin surface writes the settings into it.
func (a *acmeServer) Tenants() qrdbsdk.GenericDAO[*acmeentities.Tenant] {
	if a == nil {
		return nil
	}
	return a.tenants
}

// EndorsementApprovals returns the store of admin approvals the ACME
// endorse-01 finalize takes from, or nil on a nil *acmeServer (ACME
// disabled). The admin tenant handlers put approvals into the same store.
func (a *acmeServer) EndorsementApprovals() *endorsement.ApprovalStore {
	if a == nil {
		return nil
	}
	return a.endorsements
}

// AuditLogger returns the ACME server's audit trail, or nil on a nil
// *acmeServer (ACME disabled). The admin tenant handlers record endorsement
// approvals in the same trail.
func (a *acmeServer) AuditLogger() audit.AuditLogger {
	if a == nil {
		return nil
	}
	return a.auditLog
}

// Shutdown gracefully terminates the ACME HTTPS server and releases
// associated filesystem handles. It is safe to call Shutdown on a nil
// *acmeServer; this makes the caller side of shutdown cleaner when ACME is
// disabled.
func (a *acmeServer) Shutdown(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.logger.Info("Shutting down ACME server")
	shutdownErr := a.httpServer.Shutdown(ctx)
	select {
	case <-a.doneCh:
	case <-ctx.Done():
		// Shutdown context expired; the goroutine may still be running but we
		// proceed to release remaining resources. httpServer.Shutdown will
		// have already returned ctx.Err() in this case.
	}
	// Stop every tenant rate limiter's background cleanup goroutine before
	// the audit trail closes, so nothing can still be recording through it.
	for _, limiter := range a.routerLimiters.stoppableLimiters() {
		limiter.Stop()
	}

	// Close the audit trail last so any event recorded by an in-flight request
	// is flushed to disk before the process exits.
	if a.auditLog != nil {
		if err := a.auditLog.Close(); err != nil {
			a.logger.Error("Failed to close ACME audit trail", slog.Any("error", err))
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	return shutdownErr
}

// buildChallengeMap builds the verifiers for the supplied configuration: the
// map of challenge type -> verifier function for http-01 and dns-01, and the
// attesting verifiers for the attestation challenges (enroll-01, endorse-01,
// device-attest-01), which report the identity the device attested
// (go-xkms#828). At least one challenge type must be enabled; this is
// enforced by config.ACMEConfig.Validate.
//
// The http-01 and dns-01 verifiers are wrapped with a breaker from breakers,
// configured from resilience, so a target that stops responding trips its
// own breaker instead of holding up every challenge validation sharing the
// same worker. acmeserver.WrapChallengeVerifiers does the wrapping; it is
// the one construction path shared with the standalone TrustedCA
// (pkg/acme/client/trustedca.go), so neither composition hand-rolls its own
// wrapping. A nil breakers leaves both verifiers unwrapped.
//
// deviceAttest is the device-attest-01 trust policy from
// buildDeviceAttestVerifier; nil leaves the challenge unregistered.
// http01DialPort, when set, replaces the port the http-01 verifier dials
// (RFC 8555 §8.3 fixes it at 80). Only tests set it, so a real-server
// issuance test points the verifier at an ephemeral loopback listener
// instead of binding port 80; xkmsd leaves it empty.
var http01DialPort string

func buildChallengeMap(
	cfg config.ACMEChallengesConfig,
	resilience config.ACMEResilienceConfig,
	breakers *circuitbreaker.Manager,
	deviceAttest acmesdk.ACMEDeviceAttest01Verifier,
) (map[string]common.ChallengeVerifierFunc, map[string]common.AttestingVerifier) {
	// One challenge-validation client serves every verifier that contacts a
	// client-named target. It refuses reserved addresses unless
	// acme.challenges.allow_private_targets is set.
	client := acmesdk.NewACMEChallengeClient(acmesdk.ACMEChallengeClientConfig{
		AllowPrivateTargets: cfg.AllowPrivateTargets,
	})

	m := make(map[string]common.ChallengeVerifierFunc, 2)
	if cfg.HTTP01 {
		m[common.ChallengeTypeHTTP01] = common.ChallengeVerifierFunc(func(
			_ *net.Resolver,
			_ common.CertificateAuthority,
			authzValue, challengePort, challengeToken, expectedKeyAuth string) error {
			if http01DialPort != "" {
				challengePort = http01DialPort
			}
			return http01.Verify(client, authzValue, challengePort, challengeToken, expectedKeyAuth)
		})
	}
	if cfg.DNS01 {
		m[common.ChallengeTypeDNS01] = common.ChallengeVerifierFunc(func(
			resolver *net.Resolver,
			_ common.CertificateAuthority,
			authzValue, challengePort, challengeToken, expectedKeyAuth string) error {
			// The client's TXT record is read, never written: it may be
			// published through any DNS provider, not a zone xkmsd holds.
			return dns01.VerifyRecord(resolver, authzValue, challengePort, challengeToken, expectedKeyAuth)
		})
	}
	// The attestation challenges (enroll-01/endorse-01/device-attest-01) use
	// the shared SDK wiring so every ACME server in the stack (xkmsd,
	// quicbaas) enables them identically. The verifiers encapsulate the CA
	// type-assertion + Verify. They make no outbound call a breaker protects,
	// so they are not wrapped.
	attesting := acmesdk.ACMEAttestingVerifiers(client, cfg.Enroll01, cfg.Endorse01, deviceAttest)
	return acmeserver.WrapChallengeVerifiers(m, resilience, breakers), attesting
}

// buildClusterPreSignHooks returns the pre-sign hook registry for the ACME
// server. When cluster ACME enrollment is enabled it registers the SPIFFE
// node-identity URI-SAN hook so enrolling nodes' transport certificates carry
// spiffe://<trust-domain>/node/<raft-address> — only for a Raft address listed
// in cluster.peers whose order enroll-01 validated. cluster.peers on the node
// serving ACME must therefore name every node that will join through it. It
// returns nil when cluster ACME enrollment is off, leaving ordinary ACME
// issuance untouched.
func buildClusterPreSignHooks(cfg *config.Config) (*handlers.OrderPreSignHookRegistry, error) {
	if !cfg.Cluster.Enabled || !cfg.Cluster.RaftEnrollment.ACME.Enabled {
		return nil, nil
	}
	members, err := cfg.Cluster.Members()
	if err != nil {
		return nil, err
	}
	registry := handlers.NewOrderPreSignHookRegistry()
	registry.Register(handlers.NewClusterNodeURISANHook(clusterACMETrustDomain(cfg), members))
	return registry, nil
}

// clusterACMEIssuerCN returns the dedicated cluster intermediate CN that
// enroll-01 (TCG-CSR-IDEVID) issuance should chain to, or "" to keep default
// issuance. It is only active when cluster ACME enrollment is enabled and the
// operator configured a cluster_ca_cn.
func clusterACMEIssuerCN(cfg *config.Config) string {
	if !cfg.Cluster.Enabled || !cfg.Cluster.RaftEnrollment.ACME.Enabled {
		return ""
	}
	return cfg.Cluster.RaftEnrollment.ClusterCACN
}

// noncePrefixSalt is the HMAC key nonce.DerivePrefix uses to turn a node ID
// into an 8-character ACME nonce prefix. The prefix is a public routing tag
// embedded in every issued nonce (pkg/acme/nonce.MultiService routes
// redemption by it), not a value that needs to stay secret, so a fixed salt
// shared by every deployment is sufficient — it only needs to be stable so
// the same node ID always derives the same prefix.
var noncePrefixSalt = []byte("go-xkms/acme/nonce-prefix-v1")

// clusterNoncePrefix derives this node's ACME nonce-service prefix from its
// Raft NodeID, so pkg/acme/nonce.MultiService can distinguish nonces minted
// by different nodes in a load-balanced deployment. A standalone node (Raft
// clustering off) has no peer to disambiguate from and mints unprefixed
// nonces.
//
// The prefix alone does not make nonces portable across nodes: that also
// requires every node to encrypt with the same key (handlers.Params.NonceKey),
// which is not wired here — see docs/acme-issuance/engineering.md.
func clusterNoncePrefix(cfg *config.Config) string {
	if !cfg.Cluster.Enabled {
		return ""
	}
	return acmenonce.DerivePrefix(strconv.FormatUint(cfg.Cluster.NodeID, 10), noncePrefixSalt)
}

// clusterACMETrustDomain is the SPIFFE trust domain the ACME server stamps
// into cluster node certificates: the one cluster trust domain,
// embeddednode.TrustDomain, which the node provisioner and the embedded
// go-qrdb node (Auth.ClusterTrustDomain) use too.
func clusterACMETrustDomain(cfg *config.Config) string {
	return embeddednode.TrustDomain(cfg)
}

// buildACMERouter mounts the ACME REST handlers on a gorilla/mux router
// under the given directory path prefix. The route layout follows
// RFC 8555 Section 7.1.
//
// Every route reads its request body through acmeserver.RequestBodyMiddleware,
// mounted ahead of every other middleware except metrics instrumentation.
//
// rateLimitMiddleware, when non-nil, is applied to every route on the
// returned router (including any handler a caller mounts on it afterward,
// e.g. the cluster secret-delivery endpoint in composeACMEHTTPRouter) via
// mux.Router.Use, which every ACME server composition in the stack builds
// through acmeserver.NewClientRateLimiterMiddleware. A nil value mounts the
// router unthrottled — callers pass nil only when acme.rate_limit.enabled
// is false, which Config.ComplianceGaps reports.
//
// routerLimiters mounts the tenant-aware admission control (#886) alongside
// rateLimitMiddleware: TenantAuthMiddleware runs first so every tenant-keyed
// limiter after it (the overall quota, and the per-route new-order and
// certificate category limiters) reads an already-resolved, already-verified
// tenant from the request context. The new-account category limiter is
// mounted directly on its route since the tenant is never known at that
// point (no account exists yet).
func buildACMERouter(svc handlers.RestServicer, directoryPath string, rateLimitMiddleware mux.MiddlewareFunc, routerLimiters *acmeRouterLimiters) http.Handler {
	r := mux.NewRouter()

	// acmemetrics.Mount initializes the ACME Prometheus registry (base and
	// production metric sets) and attaches the request-instrumentation
	// middleware, the same shared entry point pkg/acme/client/trustedca.go
	// uses for the standalone TrustedCA, so both ACME server compositions
	// expose identical metrics. Mounted before the rate limiter so a
	// rate-limited (429) request is still recorded.
	acmemetrics.Mount(r)

	// RequestBodyMiddleware is the outermost middleware that touches the
	// request: it reads every body once, capped at
	// acmeserver.MaxRequestBodySize (an oversized body is a 413 problem), so
	// nothing below it — rate limiters, TenantAuthMiddleware, handlers —
	// ever reads the connection or holds shared state while a slow client
	// trickles its body in.
	r.Use(acmeserver.RequestBodyMiddleware)
	if rateLimitMiddleware != nil {
		r.Use(rateLimitMiddleware)
	}
	r.Use(svc.TenantAuthMiddleware)
	if routerLimiters != nil && routerLimiters.tenant != nil {
		r.Use(routerLimiters.tenant.Middleware())
	}
	r.HandleFunc(directoryPath+"/directory", svc.DirectoryHandler).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(directoryPath+"/new-nonce", svc.NewNonceHandler).Methods(http.MethodGet, http.MethodHead)
	r.Handle(directoryPath+"/new-account", routerLimiters.wrapNewAccount(http.HandlerFunc(svc.NewAccountHandler))).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/account/{id:[0-9]+}", svc.AccountHandler).Methods(http.MethodPost)
	r.Handle(directoryPath+"/new-order", routerLimiters.wrapNewOrder(http.HandlerFunc(svc.NewOrderHandler))).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/order/{id:[0-9]+}", svc.OrderHandler).Methods(http.MethodPost)
	r.Handle(directoryPath+"/order/{id:[0-9]+}/finalize", routerLimiters.wrapCertificate(http.HandlerFunc(svc.OrderFinalizeHandler))).Methods(http.MethodPost)
	// An enroll-01 device's configuration, a resource of its order (docs/SPEC.md
	// device-configuration); not RFC 8555. xkmsd sets no configuration store
	// yet (handlers.Params.DeviceConfigurations): with one, enroll-01 finalize
	// refuses every order whose device no configuration matched, cluster ACME
	// joins included, so until that is decided the resource answers every
	// device noDeviceConfiguration (endorse-01).
	r.HandleFunc(directoryPath+"/order/{id:[0-9]+}/device-configuration", svc.OrderDeviceConfigurationHandler).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/orders/{id:[0-9]+}", svc.OrdersListHandler).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/authz/{id:[0-9]+}", svc.AuthorizationHandler).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/challenge/{id:[0-9]+}", svc.ChallengeHandler).Methods(http.MethodPost)
	// The certificate ID is the issued certificate's full serial number,
	// hex-encoded (entities.ACMECertificate.Serial, entities.NormalizeSerial,
	// pkg/acme/server/handlers/certificate.go's CertificateHandler doc
	// comment) -- NOT a decimal DAO/account/order ID like every other route
	// above. A serial containing a-f (the overwhelming majority: 128-bit
	// random serials are hex digits, not just 0-9) never matched the old
	// "[0-9]+" pattern, so gorilla mux answered a literal, un-routed 404
	// ("404 page not found") for the client's very next request after a
	// successful finalize -- CertificateHandler's own hex-aware parsing and
	// its unit tests (certificate_test.go, driven directly against the
	// handler) never exercised the route pattern, so this shipped
	// unnoticed until an end-to-end lane fetched a real certificate over
	// the network (go-xkms#1125).
	r.HandleFunc(directoryPath+"/cert/{id:[0-9a-fA-F]+}", svc.CertificateHandler).Methods(http.MethodPost)
	// RFC 9773 renewalInfo: an unauthenticated GET, the {id} is the
	// base64url "<AKI>.<serial>" certificate identifier (common.CertID).
	r.HandleFunc(directoryPath+"/renewal-info/{id}", svc.RenewalInfoHandler).Methods(http.MethodGet)
	r.HandleFunc(directoryPath+"/revoke-cert", svc.RevokeCertHandler).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/key-change", svc.KeyChangeHandler).Methods(http.MethodPost)
	r.HandleFunc(directoryPath+"/ca-bundle", svc.CABundleHandler).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(directoryPath+"/health", svc.HealthHandler).Methods(http.MethodGet)
	r.MethodNotAllowedHandler = acmeMethodNotAllowed(svc, r)
	return r
}

// acmeMethodNotAllowed answers a request whose path is a route of r but whose
// method is not: with a problem document and an Allow header (RFC 9110 Section
// 15.5.6) on the routes that r holds now, which are the ACME routes, and with
// the bare 405 of mux on a route that is mounted on r later.
func acmeMethodNotAllowed(svc handlers.RestServicer, r *mux.Router) http.Handler {
	var routes []*mux.Route
	// The walk function returns no error, so Walk returns none.
	_ = r.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		routes = append(routes, route)
		return nil
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var allowed []string
		for _, route := range routes {
			methods, err := route.GetMethods()
			if err != nil || len(methods) == 0 {
				continue
			}
			// The same request with a method of the route matches the route
			// when its path does.
			probe := *req
			probe.Method = methods[0]
			if route.Match(&probe, &mux.RouteMatch{}) {
				allowed = append(allowed, methods...)
			}
		}
		if len(allowed) == 0 {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		svc.MethodNotAllowedHandler(w, req)
	})
}

// composeACMEHTTPRouter is the ACME listener's complete router, the one
// startACMEServer serves: the ACME routes under directoryPath and, when
// deliveryHandler is not nil, the cluster CA secret-delivery endpoint
// (clustercasdk.SecretDeliveryPath). The xkmsd route golden
// (route_surface_golden_test.go) walks this composition, so a mount dropped
// here fails it.
func composeACMEHTTPRouter(svc handlers.RestServicer, directoryPath string, rateLimitMiddleware mux.MiddlewareFunc,
	routerLimiters *acmeRouterLimiters, deliveryHandler http.HandlerFunc, logger *slog.Logger) http.Handler {
	router := buildACMERouter(svc, directoryPath, rateLimitMiddleware, routerLimiters)
	if deliveryHandler != nil && mountClusterSecretDelivery(router, deliveryHandler) {
		logger.Info("Cluster CA secret-delivery endpoint mounted", slog.String("path", clustercasdk.SecretDeliveryPath))
	}
	return router
}

// mountClusterSecretDelivery mounts the cluster CA secret-delivery endpoint
// (POST clustercasdk.SecretDeliveryPath) on the ACME router. It reports false,
// mounting nothing, when router is not the *mux.Router buildACMERouter
// returns. The route is on the xkmsd route golden
// (route_surface_golden_test.go, docs/SPEC.md row public-surface-stability).
func mountClusterSecretDelivery(router http.Handler, h http.HandlerFunc) bool {
	muxRouter, ok := router.(*mux.Router)
	if !ok {
		return false
	}
	muxRouter.HandleFunc(clustercasdk.SecretDeliveryPath, h).Methods(http.MethodPost)
	return true
}

// acmeRouterLimiters bundles the tenant-aware overall quota and the RFC 8555
// Section 6.6 per-category limiters buildACMERouter mounts alongside the
// per-client blanket limiter (#885). A nil field mounts its route(s)
// unthrottled for that one control — callers leave a field nil only when the
// corresponding acme.rate_limit.* sub-section is disabled, which
// Config.ComplianceGaps reports.
type acmeRouterLimiters struct {
	// tenant is the per-tenant overall admission-control quota, shared
	// across every account belonging to the same tenant (tenantSharedClientKey).
	tenant *acmeserver.TenantRateLimiter

	// newAccount is the RFC 8555 Section 6.6 new-account category, keyed by
	// client IP: the tenant is never known before an account exists.
	newAccount mux.MiddlewareFunc

	// newOrder and certificate are the RFC 8555 Section 6.6 new-order and
	// certificate-issuance categories, keyed by account within the account's
	// tenant (or the shared "" bucket for a non-tenant account).
	newOrder    *acmeserver.TenantRateLimiter
	certificate *acmeserver.TenantRateLimiter

	// failedValidation is the RFC 8555 Section 6.6 failed-validation
	// category. It cannot be mounted as route middleware — it must count
	// only actual validation failures — so it is handed to
	// handlers.Params.FailedValidationRateLimiter instead, and
	// handlers.RestService.ChallengeHandler consults it directly.
	failedValidation *acmeserver.TenantRateLimiter
}

// wrapNewAccount applies the new-account category limiter to next, or
// returns next unwrapped when the category is disabled.
func (l *acmeRouterLimiters) wrapNewAccount(next http.Handler) http.Handler {
	if l == nil || l.newAccount == nil {
		return next
	}
	return l.newAccount(next)
}

// wrapNewOrder applies the new-order category limiter to next, or returns
// next unwrapped when the category is disabled.
func (l *acmeRouterLimiters) wrapNewOrder(next http.Handler) http.Handler {
	if l == nil || l.newOrder == nil {
		return next
	}
	return l.newOrder.Middleware()(next)
}

// wrapCertificate applies the certificate category limiter to next, or
// returns next unwrapped when the category is disabled.
func (l *acmeRouterLimiters) wrapCertificate(next http.Handler) http.Handler {
	if l == nil || l.certificate == nil {
		return next
	}
	return l.certificate.Middleware()(next)
}

// stoppableLimiters returns every TenantRateLimiter that owns a background
// cleanup goroutine, for Shutdown to Stop.
func (l *acmeRouterLimiters) stoppableLimiters() []*acmeserver.TenantRateLimiter {
	if l == nil {
		return nil
	}
	var limiters []*acmeserver.TenantRateLimiter
	for _, limiter := range []*acmeserver.TenantRateLimiter{l.tenant, l.newOrder, l.certificate, l.failedValidation} {
		if limiter != nil {
			limiters = append(limiters, limiter)
		}
	}
	return limiters
}

// tenantSharedClientKey is the TenantRateLimiter client-key function the
// per-tenant overall quota uses: a constant, so every account belonging to
// the same tenant draws from one shared bucket rather than being
// sub-divided per account or client IP within the tenant. This is what
// makes the quota a genuinely per-tenant control (RFC 8555 Section 6.6 does
// not define multi-tenancy, so go-xkms extends "per account" to "per
// tenant, shared across its accounts" here).
func tenantSharedClientKey(*http.Request) string { return "" }

// buildACMERouterLimiters constructs the tenant-aware overall quota and the
// four RFC 8555 Section 6.6 per-category limiters from cfg, logging each
// enabled/disabled decision. Every limiter keys on
// acmeserver.TenantRateLimiterFromRequestContext, the tenant
// handlers.RestService.TenantAuthMiddleware resolves and publishes from a
// verified JWS "kid" — the same mechanism, never a client-asserted header,
// host, or path.
func buildACMERouterLimiters(cfg *config.ACMERateLimitConfig, logger *slog.Logger) *acmeRouterLimiters {
	limiters := &acmeRouterLimiters{}

	if cfg.TenantIsEnabled() {
		limiters.tenant = acmeserver.NewTenantRateLimiter(
			&acmeserver.TenantRateLimiterConfig{
				DefaultConfig: &acmeserver.RateLimitConfig{
					OverallRequestRate: &acmeserver.RateLimit{
						MaxRequests: cfg.TenantResolveMaxRequests(),
						Interval:    cfg.TenantResolveInterval(),
					},
				},
			},
			acmeserver.TenantRateLimiterFromRequestContext(),
			tenantSharedClientKey,
			"overall",
		)
		logger.Info("ACME tenant rate limiting enabled",
			slog.Int("max_requests", cfg.TenantResolveMaxRequests()),
			slog.Duration("interval", cfg.TenantResolveInterval()))
	} else {
		logger.Warn("ACME tenant rate limiting disabled: a multi-tenant deployment's accounts share no per-tenant quota")
	}

	if cfg.NewAccountIsEnabled() {
		limiters.newAccount = acmeserver.NewAccountRateLimiter(&acmeserver.RateLimit{
			MaxRequests: cfg.NewAccountResolveMaxRequests(),
			Interval:    cfg.NewAccountResolveInterval(),
		})
	} else {
		logger.Warn("ACME new-account rate limiting disabled (acme.rate_limit.new_account.enabled=false)")
	}

	if cfg.NewOrderIsEnabled() {
		limiters.newOrder = acmeserver.NewTenantOrderRateLimiter(&acmeserver.TenantRateLimiterConfig{
			DefaultConfig: &acmeserver.RateLimitConfig{
				NewOrderRate: &acmeserver.RateLimit{
					MaxRequests: cfg.NewOrderResolveMaxRequests(),
					Interval:    cfg.NewOrderResolveInterval(),
				},
			},
		}, acmeserver.TenantRateLimiterFromRequestContext())
	} else {
		logger.Warn("ACME new-order rate limiting disabled (acme.rate_limit.new_order.enabled=false)")
	}

	if cfg.CertificateIsEnabled() {
		limiters.certificate = acmeserver.NewTenantCertificateRateLimiter(&acmeserver.TenantRateLimiterConfig{
			DefaultConfig: &acmeserver.RateLimitConfig{
				CertificateRate: &acmeserver.RateLimit{
					MaxRequests: cfg.CertificateResolveMaxRequests(),
					Interval:    cfg.CertificateResolveInterval(),
				},
			},
		}, acmeserver.TenantRateLimiterFromRequestContext())
	} else {
		logger.Warn("ACME certificate rate limiting disabled (acme.rate_limit.certificate.enabled=false)")
	}

	if cfg.FailedValidationIsEnabled() {
		limiters.failedValidation = acmeserver.NewTenantFailedValidationRateLimiter(&acmeserver.TenantRateLimiterConfig{
			DefaultConfig: &acmeserver.RateLimitConfig{
				FailedValidationRate: &acmeserver.RateLimit{
					MaxRequests: cfg.FailedValidationResolveMaxRequests(),
					Interval:    cfg.FailedValidationResolveInterval(),
				},
			},
		}, acmeserver.TenantRateLimiterFromRequestContext())
	} else {
		logger.Warn("ACME failed-validation rate limiting disabled (acme.rate_limit.failed_validation.enabled=false)")
	}

	return limiters
}

// buildACMETLSConfig loads the TLS material for the ACME listener.
//
// The ACME listener always uses its own dedicated TLS certificate rather
// than the primary xkmsd TLS config: the xkmsd TLS stack is authenticated
// against the xkmsd REST/gRPC server CN and would generally not match an
// ACME client's expected hostname. Operators provision a dedicated TLS
// cert/key pair for the ACME endpoint via acme.tls.cert_file and
// acme.tls.key_file.
func buildACMETLSConfig(cfg *config.ACMEConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	if cfg.TLS.MinVersion != "" {
		if v := parseACMETLSVersion(cfg.TLS.MinVersion); v > 0 {
			tlsCfg.MinVersion = v
		}
	}
	if cfg.TLS.MaxVersion != "" {
		if v := parseACMETLSVersion(cfg.TLS.MaxVersion); v > 0 {
			tlsCfg.MaxVersion = v
		}
	}
	switch cfg.TLS.ClientAuth {
	case "request":
		tlsCfg.ClientAuth = tls.RequestClientCert
	case "require":
		tlsCfg.ClientAuth = tls.RequireAnyClientCert
	case "verify":
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
	case "require_and_verify":
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	case "", "none":
		tlsCfg.ClientAuth = tls.NoClientCert
	}
	if len(cfg.TLS.ClientCAs) > 0 {
		pool := x509.NewCertPool()
		for _, path := range cfg.TLS.ClientCAs {
			data, err := os.ReadFile(path) // #nosec G304 - path from trusted config
			if err != nil {
				return nil, &acmeInitError{Stage: "read client CA " + path, Sentinel: ErrACMEClientCALoad, Err: err}
			}
			if !pool.AppendCertsFromPEM(data) {
				return nil, &acmeInitError{Stage: "parse client CA " + path, Sentinel: ErrACMEClientCALoad, Err: ErrACMENoClientCAPEM}
			}
		}
		tlsCfg.ClientCAs = pool
	}
	return tlsCfg, nil
}

// parseACMETLSVersion converts a TLS version string to the corresponding
// crypto/tls constant, returning 0 when the value is not recognized.
func parseACMETLSVersion(version string) uint16 {
	switch version {
	case "TLS1.2", "tls1.2", "1.2":
		return tls.VersionTLS12
	case "TLS1.3", "tls1.3", "1.3":
		return tls.VersionTLS13
	default:
		return 0
	}
}

// acmeBackendError wraps ErrACMEBackendUnavailable with the offending
// backend name for diagnostic messages.
type acmeBackendError struct {
	Backend string
	Err     error
}

func (e *acmeBackendError) Error() string {
	return "acme: keystore backend \"" + e.Backend + "\" not available"
}

func (e *acmeBackendError) Unwrap() error { return e.Err }

// acmeInitError is the standard error type for ACME initialization failures.
// It captures the initialization stage, an optional sentinel for Is/As
// matching, and the underlying cause.
type acmeInitError struct {
	Stage    string
	Sentinel error
	Err      error
}

func (e *acmeInitError) Error() string {
	if e.Err == nil {
		return "acme: " + e.Stage
	}
	return "acme: " + e.Stage + ": " + e.Err.Error()
}

// Unwrap returns both the classifying sentinel and the underlying cause, so
// errors.Is matches either: callers typically match Sentinel, but the cause
// (e.g. a typed error stored in Err) must also be reachable.
func (e *acmeInitError) Unwrap() []error {
	if e.Sentinel != nil && e.Err != nil {
		return []error{e.Sentinel, e.Err}
	}
	if e.Sentinel != nil {
		return []error{e.Sentinel}
	}
	return []error{e.Err}
}

// acmeLintConfig returns the ACME CA's linter configuration: the private-PKI
// exclusions plus the ones the operator configures.
func acmeLintConfig(c *config.ACMELintConfig) linter.Config {
	lint := linter.PrivatePKIConfig()
	lint.ExcludeLints = append(lint.ExcludeLints, c.ExcludeLints...)
	lint.ExcludeSources = append(lint.ExcludeSources, c.ExcludeSources...)
	return lint
}
