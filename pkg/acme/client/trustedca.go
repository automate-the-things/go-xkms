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

// Package client provides the main entry point for the Trusted CA library.
// It integrates ACME server functionality with multi-tenant support, using
// go-qrdb for storage, and go-qrdb for authentication.
//
// Usage:
//
//	tca, err := client.New(
//	    client.WithQRDB(datastore.Client()),
//	    client.WithAuthClient(authClient),
//	    client.WithConfig(config),
//	    client.WithMultiTenant(),
//	)
//	tca.Serve(ctx)
package client

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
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
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/auth"
	acmecommon "github.com/jeremyhahn/go-xkms/pkg/acme/common"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/linter"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/circuitbreaker"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	xkmsauth "github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Version is the library version.
const Version = "0.1.0"

// Default network addresses.
const (
	DefaultACMEAddr  = ":8443"
	DefaultAdminAddr = ":9443"
)

// Common errors.
var (
	ErrNotInitialized = errors.New("trustedca: not initialized")
	ErrAlreadyStarted = errors.New("trustedca: already started")
	ErrMissingCA      = errors.New("trustedca: certificate authority is required")
	ErrMissingStorage = errors.New("trustedca: storage factory is required")
	ErrMissingQRDB    = errors.New("trustedca: qrdb client is required for multi-tenant mode")
)

// TrustedCA is the main entry point for the Trusted CA library.
// It orchestrates ACME server, admin API, and multi-tenant functionality.
type TrustedCA struct {
	// Configuration
	config          *TrustedCAConfig
	version         string
	multiTenant     bool
	listenAddr      string
	adminListenAddr string
	externalURL     string

	// Core components
	ca             ca.TCGCA
	storageFactory storage.Factory
	qrdbClient     admin.QRDBClient
	authClient     auth.Client
	authorizer     *xkmsauth.Authorizer
	kmsService     kms.KMSService
	challengeMap   map[string]acmecommon.ChallengeVerifierFunc
	attesting      map[string]acmecommon.AttestingVerifier
	logger         *slog.Logger

	// Rate limiting
	rateLimitRequests int
	rateLimitInterval time.Duration

	// Tenant rate limiting (#886): the per-tenant overall admission-control
	// quota, shared across every account belonging to the same tenant.
	// Meaningful only when multiTenant is true; zero (the default) leaves it
	// disabled until WithTenantRateLimit sets it, unlike the per-client limit
	// above, which New defaults to 20 requests per second (WithRateLimit).
	tenantRateLimitRequests int
	tenantRateLimitInterval time.Duration
	tenantRateLimiter       *server.TenantRateLimiter

	// Admin components
	adminService admin.Service

	// HTTP servers
	acmeServer  *http.Server
	adminServer *http.Server

	// ACME service
	restService handlers.RestServicer

	// Audit trail. auditLog records the CA's decisions and auditQuerier
	// serves them back through GET /admin/audit; the end of the run closes
	// both. Serve hands its own querier to its admin goroutine, which never
	// reads this field: a later run writes it.
	auditLog     audit.AuditLogger
	auditQuerier *runQuerier

	// State
	mu          sync.RWMutex
	initialized bool
	started     bool
	// stopping is set while the current run is being shut down, until its
	// audit trail is closed: the run publishes nothing more, and started
	// stays set.
	stopping bool
	// handlers counts the current run's requests in progress.
	handlers *runHandlers
	// shutdownGen counts the runs that ended. Serve records it when it starts
	// and publishes each start-up field only while it is unchanged (see
	// publish), so a Shutdown that runs during Serve's setup is never
	// followed by Serve storing, or starting, something nobody will close.
	shutdownGen uint64
}

// New creates a new TrustedCA instance with the provided options.
func New(opts ...Option) (*TrustedCA, error) {
	tca := &TrustedCA{
		config:            DefaultTrustedCAConfig(),
		version:           Version,
		logger:            slog.Default(),
		rateLimitRequests: 20,
		rateLimitInterval: time.Second,
	}

	// Apply options
	for _, opt := range opts {
		if err := opt(tca); err != nil {
			return nil, caerrors.InternalServerError("failed to apply option: %v", err)
		}
	}

	// Validate required components
	if err := tca.validate(); err != nil {
		return nil, err
	}

	// The option's URL replaces acme.external_url, so it has the same shape.
	if tca.externalURL != "" {
		if err := validateExternalURL("external URL", tca.externalURL); err != nil {
			return nil, err
		}
	}

	// Validate the TrustedCA configuration and fail closed with its typed
	// errors. This also resolves Audit.LogPath against DataDir when the
	// audit trail is enabled and no explicit path was given, exactly once:
	// Serve reads the already-resolved path rather than repeating this call
	// (go-xkms#938, go-xkms#929).
	if err := tca.config.Validate(); err != nil {
		return nil, err
	}

	// Make the enabled trail's path absolute here, once: the audit logger
	// resolves a relative path against the working directory each time a
	// Serve run opens it, so a relative LogPath (or DataDir) would move the
	// trail if the working directory changed between runs. Each run copies
	// this absolute value.
	if tca.config.Audit.Enabled {
		absLogPath, err := filepath.Abs(tca.config.Audit.LogPath)
		if err != nil {
			return nil, caerrors.InternalServerError("failed to resolve audit log path: %v", err)
		}
		tca.config.Audit.LogPath = absLogPath
	}

	// Initialize components
	if err := tca.initialize(); err != nil {
		return nil, caerrors.InternalServerError("failed to initialize: %v", err)
	}

	return tca, nil
}

// validate checks that all required components are configured.
func (tca *TrustedCA) validate() error {
	if tca.ca == nil {
		return ErrMissingCA
	}
	if tca.storageFactory == nil {
		return ErrMissingStorage
	}
	if tca.multiTenant && tca.qrdbClient == nil {
		return ErrMissingQRDB
	}
	return nil
}

// initialize sets up internal components.
func (tca *TrustedCA) initialize() error {
	tca.mu.Lock()
	defer tca.mu.Unlock()

	if tca.logger == nil {
		tca.logger = slog.New(slog.NewTextHandler(os.Stdout, nil))
	}

	// Set up admin service
	if tca.multiTenant && tca.qrdbClient != nil {
		// Multi-tenant mode with go-qrdb
		tenantAwareAdminSvc, err := admin.NewTenantAwareAdminService(
			tca.ca,
			tca.storageFactory,
			tca.qrdbClient,
			tca.logger,
			tca.version,
			tca.kmsService,
		)
		if err != nil {
			return caerrors.Wrap(caerrors.StorageFailure, err, "trustedca: failed to construct tenant-aware admin service: %s", err)
		}
		// The tenant CA keys come from the same KMS the handlers sign
		// with; without them a tenant CA could not be created through
		// the library.
		if keys, ok := tca.kmsService.(kms.TenantCAKeys); ok {
			tenantAwareAdminSvc.SetTenantCAKeys(keys)
		}
		tca.adminService = tenantAwareAdminSvc
	} else {
		// Single-tenant mode
		tca.adminService = admin.NewAdminService(
			tca.ca,
			tca.storageFactory,
			tca.logger,
			tca.version,
		)
	}

	tca.initialized = true
	return nil
}

// CA returns the Certificate Authority.
func (tca *TrustedCA) CA() ca.TCGCA {
	return tca.ca
}

// QRDBClient returns the go-qrdb client if configured.
func (tca *TrustedCA) QRDBClient() admin.QRDBClient {
	return tca.qrdbClient
}

// AdminService returns the admin service.
func (tca *TrustedCA) AdminService() admin.Service {
	return tca.adminService
}

// TenantService returns the tenant service if multi-tenant mode is enabled.
// Returns nil if not in multi-tenant mode.
func (tca *TrustedCA) TenantService() admin.TenantService {
	if ts, ok := tca.adminService.(admin.TenantService); ok {
		return ts
	}
	return nil
}

// IsMultiTenant returns whether multi-tenant mode is enabled.
func (tca *TrustedCA) IsMultiTenant() bool {
	return tca.multiTenant
}

// IsInitialized returns whether the instance is initialized.
func (tca *TrustedCA) IsInitialized() bool {
	tca.mu.RLock()
	defer tca.mu.RUnlock()
	return tca.initialized
}

// Version returns the version string.
func (tca *TrustedCA) Version() string {
	return tca.version
}

// Config returns the configuration.
func (tca *TrustedCA) Config() *TrustedCAConfig {
	return tca.config
}

// KMSService returns the KMS service if configured.
func (tca *TrustedCA) KMSService() kms.KMSService {
	return tca.kmsService
}

// RestService returns the ACME REST service.
// Returns nil if Serve() has not been called.
//
// Guarded by tca.mu: Serve constructs and publishes it from its own
// goroutine, so an unsynchronized read here raced with that write (and,
// transitively, with every field NewRestService initializes, since nothing
// established happens-before between the two goroutines) whenever a caller —
// health checks, admin tooling, or a test driving the service directly —
// read RestService() while Serve was still starting (#140).
func (tca *TrustedCA) RestService() handlers.RestServicer {
	tca.mu.RLock()
	defer tca.mu.RUnlock()
	return tca.restService
}

// Serve starts the ACME and admin HTTP servers.
// This method blocks until the servers are stopped.
//
// Every return ends the run, whether ctx ended, a server failed or the
// start-up did: both listeners, the tenant rate limiter and the audit trail
// are closed, the server goroutines and every request handler have returned,
// every connection has ended, and Serve can be called again. A handler that
// does not return holds Serve for as long, and Serve called meanwhile returns
// ErrAlreadyStarted.
//
// The listeners present the certificate the CA holds for the host of the
// external URL (see listenerKeyAttributes); without one Serve fails. The
// external URL is read and validated for each run.
func (tca *TrustedCA) Serve(ctx context.Context) (runErr error) {
	tca.mu.Lock()
	if !tca.initialized {
		tca.mu.Unlock()
		return ErrNotInitialized
	}
	if tca.started {
		tca.mu.Unlock()
		return ErrAlreadyStarted
	}
	tca.started = true
	gen := tca.shutdownGen
	active := &runHandlers{}
	tca.handlers = active
	tca.mu.Unlock()

	// End the run on every return. An external Shutdown may have ended it
	// already, and a replacement Serve may have started since: that run is
	// not ours to stop, and shutdownRun leaves it alone. An external Shutdown
	// that ran out of time left the run to this one, which has no deadline.
	// The server goroutines are waited for last, once their servers are closed.
	var servers sync.WaitGroup
	// A keystore may read the listener key's password for each handshake, and
	// an external Shutdown that ran out of time leaves the handshakes in
	// progress behind: the password goes when the last connection has. The
	// timeouts of the servers bound the socket, not a signer that blocks.
	var connections openConnections
	var listenerKey *types.KeyAttributes
	defer func() {
		if endErr := tca.shutdownRun(context.Background(), gen, active); endErr != nil {
			runErr = errors.Join(runErr, endErr)
		}
		servers.Wait()
		connections.wait()
		if listenerKey != nil && listenerKey.Password != nil {
			listenerKey.Password.Clear()
		}
	}()

	// Determine HTTPS listen address
	acmeListenAddr := tca.listenAddr
	if acmeListenAddr == "" {
		acmeListenAddr = tca.config.ACME.HTTPSAddr
	}
	if acmeListenAddr == "" {
		acmeListenAddr = DefaultACMEAddr
	}

	// Determine external URL
	externalURL := tca.externalURL
	if externalURL == "" {
		externalURL = tca.config.ACME.ExternalURL
	}
	urlName := "external URL"
	if externalURL == "" {
		// No advertised URL was configured: derive one from the listen
		// address so a wildcard bind advertises localhost and a named bind
		// advertises its name, never a host glued to a raw bind address.
		derived, err := derivedURL(ctx, acmeListenAddr)
		if err != nil {
			return caerrors.Wrap(caerrors.InternalServer, err, "failed to derive external URL: %v", err)
		}
		externalURL = derived
		urlName = fmt.Sprintf("external URL derived from listen address %q", acmeListenAddr)
	}
	// The configuration is the caller's and may have changed since New
	// validated it, and a listen address may hold what no URL can: nothing
	// below publishes or logs an unchecked URL.
	parsedURL, err := parseExternalURL(urlName, externalURL)
	if err != nil {
		return err
	}
	// certHost names the certificate the listeners present.
	certHost := parsedURL.Hostname()

	// Get TLS config from CA (TLS 1.3 enforced)
	listenerKey, err = tca.listenerKeyAttributes(ctx, certHost)
	if err != nil {
		return err
	}
	tlsConfig, err := tca.ca.TLSConfig(ctx, listenerKey)
	if err != nil {
		return caerrors.TLSErrorCreate("failed to get TLS config from CA: %v", err)
	}
	// Enforce TLS 1.3 on this run's own copy: a CA may hand every caller the
	// same config, and a replacement Serve starting while this one is still
	// in setup must not write the struct this run (or the CA) holds.
	tlsConfig = boundTLS13(tlsConfig)

	// The admin server has its own clone, made before any server starts:
	// http2ConfigureServer writes tls.Config.NextProtos.
	adminTLSConfig := tlsConfig.Clone()
	if tca.config.Admin.Enabled && tca.authClient == nil {
		// The admin API identifies its caller by client certificate, so the
		// handshake requires one that the authority's own root verifies.
		root, err := tca.ca.TrustedRoot()
		if err != nil {
			return caerrors.TLSErrorCreate("failed to get the CA root that verifies admin client certificates: %v", err)
		}
		if root == nil {
			return caerrors.TLSErrorCreate("the CA has no root to verify admin client certificates")
		}
		adminTLSConfig = requireClientCert(adminTLSConfig, root)
	}

	// Audit.LogPath was already resolved against config.DataDir by
	// TrustedCAConfig.Validate() in New() (go-xkms#938, go-xkms#929), and
	// made absolute there (#3118): Serve never repeats or diverges from that
	// resolution, whatever the working directory is now.

	// Open the audit trail before the CA can sign anything. A disabled trail
	// yields the no-op logger; an enabled trail whose file cannot be created
	// fails the start-up rather than running a CA that records nothing.
	//
	// Each run builds from its own copy of config.Audit: Validate writes
	// defaults (Format, sizes) and NewFileAuditLogger writes LogPath into the
	// config it is given, and a replacement Serve that starts while this one
	// is still in setup (after a Shutdown) must not write the same struct.
	// The logger keeps the pointer, so the copy lives as long as the run.
	auditCfg := tca.config.Audit
	auditLog, err := audit.NewFileAuditLogger(&auditCfg)
	if err != nil {
		return caerrors.InternalServerError("failed to open audit trail: %v", err)
	}

	// The admin API reads back the same trail. A disabled trail has no querier,
	// so GET /admin/audit reports that none is configured.
	var querier *runQuerier
	if auditLog.Enabled() {
		fileQuerier, err := audit.NewFileQuerier(&auditCfg)
		if err != nil {
			// Nothing has published auditLog yet, so Shutdown cannot close
			// it: close it here rather than leak the open trail.
			_ = auditLog.Close()
			return caerrors.InternalServerError("failed to open audit trail for querying: %v", err)
		}
		querier = newRunQuerier(fileQuerier)
	}

	// Publish the trail under tca.mu: Shutdown reads and clears both fields
	// under the same lock. If Shutdown already ran, it will never see this
	// logger, so close it here and stop: from then on Shutdown owns every
	// field Serve published, and Serve closes only what it did not publish.
	if !tca.publish(gen, func() {
		tca.auditLog = auditLog
		tca.auditQuerier = querier
	}) {
		if querier != nil {
			querier.close()
		}
		_ = auditLog.Close()
		return nil
	}
	if querier != nil {
		tca.logger.Info("audit trail enabled", slog.String("log_path", auditCfg.LogPath))
	} else {
		tca.logger.Warn("audit trail disabled: certificate issuance and revocation will not be recorded")
	}

	// A tenant's endorse-01 evidence waiver is changed through the admin
	// service only by a caller the gate permits, and is recorded in this trail.
	if tenants, ok := tca.adminService.(*admin.TenantAwareAdminService); ok {
		tenants.SetEvidenceWaiverControl(admin.NewPermissionGate(tca.authorizer, tca.logger), auditLog)
	}

	// Build the CAA (RFC 8659) validator that order finalize consults before
	// signing. RFC 8555 Section 8.1 requires this check. This is the same
	// server.NewCAAValidator constructor cmd/xkmsd's ACME composition uses —
	// the one construction path for a CAA validator. TCAACMEConfig.Validate
	// (run by New, go-xkms#938) requires at least one CA identifier, so
	// CAIdentifiers is never empty here: there is no warn-and-continue path.
	caaValidator, err := server.NewCAAValidator(&server.CAAValidatorParams{
		CAAIdentities: tca.config.ACME.CAIdentifiers,
		Logger:        tca.logger,
		Resolver:      tca.config.ACME.CAADNSServer,
	})
	if err != nil {
		return caerrors.InternalServerError("failed to initialize CAA validator: %v", err)
	}

	// The shared circuit breaker manager backs this router's own storage
	// breaker, the KMS breaker NewRestService wraps tca.kmsService with, and
	// the challenge verifiers wrapped below -- so HealthHandler reports every
	// breaker from a single registry, exactly as xkmsd's embedded ACME
	// listener does (cmd/xkmsd/acme.go). Unlike xkmsd this is unconditional:
	// there is no "resilience disabled" switch, matching
	// config.ACMEResilienceConfig's own always-on defaults.
	breakers := circuitbreaker.NewManager()

	// server.WrapChallengeVerifiers is the one construction path shared with
	// xkmsd's buildChallengeMap: it wraps the "http-01" and "dns-01" entries
	// of the caller-supplied challenge map (see WithChallengeMap) with a
	// breaker from breakers, and leaves every other challenge type
	// unchanged.
	challengeMap := server.WrapChallengeVerifiers(tca.challengeMap, tca.config.ACME.Resilience, breakers)

	// The CT logs finalize submits each precertificate to (RFC 6962 §4.2);
	// handlers.NewRestService builds the submitter, as it does for xkmsd.
	ctPolicy, err := tca.config.ACME.CT.PolicyConfig()
	if err != nil {
		return caerrors.MalformedError("invalid certificate transparency configuration: %v", err)
	}

	// Initialize ACME REST service
	restService, err := handlers.NewRestService(&handlers.Params{
		AllowLoopbackIdentifier: tca.config.ACME.AllowLoopbackIdentifier,
		AttestingVerifiers:      tca.attesting,
		AuditLogger:             auditLog,
		BaseRESTURI:             externalURL,
		CA:                      tca.ca,
		CAAIdentities:           tca.config.ACME.CAIdentifiers,
		CAAValidator:            caaValidator,
		ChallengeMap:            challengeMap,
		CT:                      ctPolicy,
		CTBreaker:               tca.config.ACME.Resilience.CTSubmitter.CircuitBreakerConfig("ct_submitter"),
		KMSService:              tca.kmsService,
		Lint:                    linter.PrivatePKIConfig(),
		Logger:                  tca.logger,
		StorageFactory:          tca.storageFactory,
		TermsOfService:          tca.config.ACME.TermsOfService,
		Breakers:                breakers,
		StorageBreaker:          tca.config.ACME.Resilience.Storage.CircuitBreakerConfig("storage"),
		KMSBreaker:              tca.config.ACME.Resilience.KMS.CircuitBreakerConfig("kms"),
		DegradationCacheTTL:     tca.config.ACME.Resilience.Degradation.ResolveCacheTTL(),
		DegradationStaleTTL:     tca.config.ACME.Resilience.Degradation.ResolveStaleTTL(),
		DegradationMaxCacheSize: tca.config.ACME.Resilience.Degradation.ResolveMaxCacheSize(),
	})
	if err != nil {
		return caerrors.InternalServerError("failed to initialize ACME service: %v", err)
	}
	// Shutdown has already closed the published audit trail if it ran.
	if !tca.publish(gen, func() { tca.restService = restService }) {
		return nil
	}

	// Set up rate limiter. server.NewClientRateLimiterMiddleware is the single
	// construction path shared with xkmsd's embedded ACME listener
	// (cmd/xkmsd/acme.go) so neither composition hand-rolls its own limiter
	// wiring.
	rateLimitMiddleware := server.NewClientRateLimiterMiddleware(tca.rateLimitRequests, tca.rateLimitInterval, auditLog)

	// Set up ACME router
	router := mux.NewRouter()
	acmeRouter := router.PathPrefix("/acme").Subrouter()

	// metrics.Mount initializes the ACME Prometheus registry (base and
	// production metric sets) and attaches the request-instrumentation
	// middleware. It is mounted before the rate limiter so every request -
	// including one the rate limiter refuses - is counted. The standalone
	// TrustedCA serves metrics.Registry as its only metrics source (below,
	// "/metrics"), so unlike the embedded xkmsd ACME server it also needs
	// the Go/process runtime collectors registered here.
	metrics.Mount(acmeRouter)
	metrics.RegisterRuntimeCollectors()
	// server.RequestBodyMiddleware is the outermost middleware that touches
	// the request: it reads every body once, capped at
	// server.MaxRequestBodySize (an oversized body is a 413 problem), so
	// nothing below it ever reads the connection again.
	acmeRouter.Use(server.RequestBodyMiddleware)
	acmeRouter.Use(rateLimitMiddleware)

	// Tenant-aware admission control (#886): TenantAuthMiddleware resolves
	// the tenant exclusively from a fully verified JWS "kid" — never from a
	// client-asserted header, host, or path — and publishes it via
	// server.WithTenantID for the per-tenant overall quota below to key on.
	// Wired unconditionally (it is a no-op, resolving the shared "" tenant,
	// for a non-multi-tenant deployment); the quota itself is only mounted
	// in multi-tenant mode and only when WithTenantRateLimit configured a
	// positive request cap.
	acmeRouter.Use(restService.TenantAuthMiddleware)
	if tca.multiTenant && tca.tenantRateLimitRequests > 0 {
		tenantRateLimiter := server.NewTenantRateLimiter(
			&server.TenantRateLimiterConfig{
				DefaultConfig: &server.RateLimitConfig{
					OverallRequestRate: &server.RateLimit{
						MaxRequests: tca.tenantRateLimitRequests,
						Interval:    tca.tenantRateLimitInterval,
					},
				},
			},
			server.TenantRateLimiterFromRequestContext(),
			func(*http.Request) string { return "" }, // shared bucket per tenant
			"overall",
		)
		// Published under tca.mu, matching every other field Shutdown reads
		// back (restService above, acmeServer below): Shutdown can run
		// concurrently with the tail of Serve's own setup (a caller invoking
		// it before the ACME listener goroutine even starts), and an
		// unsynchronized write here raced Shutdown's locked read of the same
		// field.
		if !tca.publish(gen, func() { tca.tenantRateLimiter = tenantRateLimiter }) {
			// Shutdown never saw this limiter: stop its sweeper here.
			tenantRateLimiter.Stop()
			return nil
		}
		acmeRouter.Use(tenantRateLimiter.Middleware())
		tca.logger.Info("ACME tenant rate limiting enabled",
			slog.Int("max_requests", tca.tenantRateLimitRequests),
			slog.Duration("interval", tca.tenantRateLimitInterval))
	}

	// Register ACME endpoints
	acmeRouter.HandleFunc("/directory", restService.DirectoryHandler).Methods("GET", "HEAD")
	acmeRouter.HandleFunc("/new-nonce", restService.NewNonceHandler).Methods("HEAD", "GET")
	acmeRouter.HandleFunc("/new-account", restService.NewAccountHandler).Methods("POST")
	acmeRouter.HandleFunc("/account/{id}", restService.AccountHandler).Methods("POST")
	acmeRouter.HandleFunc("/new-order", restService.NewOrderHandler).Methods("POST")
	acmeRouter.HandleFunc("/order/{id}", restService.OrderHandler).Methods("POST", "GET")
	acmeRouter.HandleFunc("/order/{id}/finalize", restService.OrderFinalizeHandler).Methods("POST")
	acmeRouter.HandleFunc("/authz/{id}", restService.AuthorizationHandler).Methods("POST", "GET")
	acmeRouter.HandleFunc("/challenge/{id}", restService.ChallengeHandler).Methods("POST", "GET")
	acmeRouter.HandleFunc("/cert/{id}", restService.CertificateHandler).Methods("POST", "GET")
	acmeRouter.HandleFunc("/renewal-info/{id}", restService.RenewalInfoHandler).Methods("GET")
	acmeRouter.HandleFunc("/revoke-cert", restService.RevokeCertHandler).Methods("POST")
	acmeRouter.HandleFunc("/key-change", restService.KeyChangeHandler).Methods("POST")
	acmeRouter.HandleFunc("/orders/{id}", restService.OrdersListHandler).Methods("POST", "GET")
	acmeRouter.HandleFunc("/ca-bundle", restService.CABundleHandler).Methods("GET")

	// Health and metrics endpoints. HealthHandler reports every breaker on
	// the breakers Manager built above (Params.Breakers), and whether the
	// directory/CA-bundle endpoints are currently degraded because the
	// storage breaker is open.
	router.HandleFunc("/health", restService.HealthHandler).Methods("GET")
	router.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("ready")); err != nil {
			tca.logger.Error("failed to write readiness check response", slog.String("error", err.Error()))
		}
	}).Methods("GET")
	router.Handle("/metrics", promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{})).Methods("GET")

	// Create ACME HTTPS server with TLS 1.3
	acmeServer := &http.Server{
		Addr:         acmeListenAddr,
		Handler:      active.count(router),
		TLSConfig:    tlsConfig,
		ConnState:    connections.track,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Store server reference under lock to avoid race with Shutdown(). A
	// server Shutdown never saw has not been started, so there is nothing to
	// close; a server it did see makes ListenAndServeTLS return
	// http.ErrServerClosed at once.
	if !tca.publish(gen, func() { tca.acmeServer = acmeServer }) {
		return nil
	}

	// Start servers in goroutines
	errCh := make(chan error, 2)

	// ACME HTTPS server (TLS 1.3 enforced)
	servers.Add(1)
	go func() {
		defer servers.Done()
		tca.logger.Info("starting ACME HTTPS server",
			slog.String("addr", acmeListenAddr),
			slog.String("external_url", externalURL),
			slog.String("tls", "1.3"))
		// ListenAndServeTLS with empty cert/key paths uses TLSConfig's GetCertificate
		if err := acmeServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			errCh <- caerrors.InternalServerError("ACME HTTPS server error: %v", err)
			return
		}
		errCh <- nil
	}()

	// Admin HTTPS server (if enabled)
	if tca.config.Admin.Enabled {
		servers.Add(1)
		go func() {
			defer servers.Done()
			adminListenAddr := tca.adminListenAddr
			if adminListenAddr == "" {
				adminListenAddr = tca.config.Admin.HTTPSAddr
			}
			if adminListenAddr == "" {
				adminListenAddr = DefaultAdminAddr
			}

			// Set up admin router
			adminRouter := mux.NewRouter()
			var adminOpts []admin.HandlerOption
			// querier is this run's own: never a field a later Serve rewrites.
			if querier != nil {
				adminOpts = append(adminOpts, admin.WithAuditQuerier(querier))
			}
			adminHandlers := admin.NewHandlers(tca.adminService, tca.logger, adminOpts...)

			// Every admin route authorizes through the qrdb-backed gate. A
			// deployment with no authorizer wired leaves RBAC disabled (the
			// documented stack-wide "RBAC disabled => allow all"), but the
			// authentication middleware below is never optional: registering
			// the admin surface with nil authentication left the whole
			// certificate / account / order / audit read surface reachable
			// without credentials.
			gate := admin.NewPermissionGate(tca.authorizer, tca.logger)
			authMiddleware := tca.adminAuthMiddleware()
			adminHandlers.RegisterRoutes(adminRouter, authMiddleware, gate)

			// Register tenant-specific routes if TenantService is available
			if tenantService, ok := tca.adminService.(admin.TenantAwareService); ok {
				tenantHandlers := admin.NewTenantHandlers(tenantService, tca.logger)
				tenantHandlers.RegisterRoutes(adminRouter, authMiddleware, gate)
			}

			// Create admin HTTPS server with TLS 1.3
			adminServer := &http.Server{
				Addr:         adminListenAddr,
				Handler:      active.count(adminRouter),
				TLSConfig:    adminTLSConfig,
				ConnState:    connections.track,
				ReadTimeout:  30 * time.Second,
				WriteTimeout: 30 * time.Second,
				IdleTimeout:  120 * time.Second,
			}

			// Store server reference under lock to avoid race with
			// Shutdown(). If Shutdown already ran it will never stop this
			// server, so do not start it.
			if !tca.publish(gen, func() { tca.adminServer = adminServer }) {
				errCh <- nil
				return
			}

			tca.logger.Info("starting admin HTTPS server",
				slog.String("addr", adminListenAddr),
				slog.String("tls", "1.3"))
			if err := adminServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				errCh <- caerrors.InternalServerError("admin HTTPS server error: %v", err)
				return
			}
			errCh <- nil
		}()
	}

	// Wait for context cancellation or the end of a server. Returning ends
	// the run.
	select {
	case <-ctx.Done():
		tca.logger.Info(serveContextEndedMsg)
		return nil
	case err := <-errCh:
		return err
	}
}

// derivedURL returns the URL advertised for listenAddr. A listener accepts the
// name of a service as its port, a URL only the number.
func derivedURL(ctx context.Context, listenAddr string) (string, error) {
	if host, service, err := net.SplitHostPort(listenAddr); err == nil && service != "" {
		port, err := net.DefaultResolver.LookupPort(ctx, "tcp", service)
		if err != nil {
			return "", &AdvertisedURLError{ListenAddr: listenAddr, Err: err}
		}
		listenAddr = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return AdvertisedURL("https", listenAddr)
}

// serveContextEndedMsg is logged when the context given to Serve has ended,
// before the run is shut down.
const serveContextEndedMsg = "context ended, stopping the ACME servers"

// listenerKeyAttributes returns the attributes of the key behind the
// certificate the CA holds for host, the name clients reach the listeners
// under. The CA files a certificate under its common name, so that name is
// host; the certificate tells the key's algorithm, and the CA's keystore what
// else the key is stored under (see storedListenerKey). The caller clears the
// password the attributes carry.
func (tca *TrustedCA) listenerKeyAttributes(ctx context.Context, host string) (*types.KeyAttributes, error) {
	attrs := &types.KeyAttributes{
		CN:        host,
		StoreType: types.StoreSoftware,
		KeyType:   types.KeyTypeTLS,
	}
	if identity := tca.ca.Config(); identity != nil {
		attrs.StoreType = identity.GetStoreType()
	}
	cert, err := tca.ca.Certificate(ctx, attrs)
	if errors.Is(err, ca.ErrCertificateNotFound) {
		return nil, caerrors.TLSErrorCreate("the CA holds no listener certificate for %q: %v", host, err)
	}
	if err != nil {
		return nil, caerrors.TLSErrorCreate("failed to look up the listener certificate for %q: %v", host, err)
	}
	attrs.KeyAlgorithm = cert.PublicKeyAlgorithm
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		attrs.ECCAttributes = &types.ECCAttributes{Curve: pub.Curve}
	case *rsa.PublicKey:
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: pub.N.BitLen()}
	}
	return tca.storedListenerKey(ctx, attrs, cert)
}

// storedListenerKey completes attrs with the tenant, the partition and the
// store the CA's keystore lists the key of cert under, and with the key's
// password (see listenerKeyPassword), which the caller clears. Several
// tenants may hold a key under one name: the listener's is the one whose
// public key the certificate carries. When the keystore lists no key of that
// name, attrs as they are must open the key of cert.
func (tca *TrustedCA) storedListenerKey(ctx context.Context, attrs *types.KeyAttributes, cert *x509.Certificate) (*types.KeyAttributes, error) {
	var candidates []*types.KeyAttributes
	keys := tca.ca.KeyStore()
	if keys != nil {
		// A listing that failed in part still names the keys it reached.
		listed, err := keys.ListKeys(ctx)
		if err != nil {
			tca.logger.Warn("the CA keystore could not list all keys", "error", err)
		}
		for _, key := range listed {
			if key == nil || key.CN != attrs.CN || key.KeyAlgorithm != attrs.KeyAlgorithm {
				continue
			}
			// A TPM keystore does not record what a key is for, so it lists
			// none; the public key decides below.
			if key.KeyType != 0 && key.KeyType != attrs.KeyType {
				continue
			}
			candidate := *attrs
			candidate.TenantID, candidate.Partition = key.TenantID, key.Partition
			// A keystore under a name of its own lists its keys with no known store.
			if key.StoreType != "" && key.StoreType != types.StoreUnknown {
				candidate.StoreType = key.StoreType
			}
			candidates = append(candidates, &candidate)
		}
	}
	if keys == nil {
		return attrs, nil
	}
	if len(candidates) == 0 {
		// The keystore may hold the key nonetheless: the software one lists a
		// key whose name holds colons, as an IPv6 address does, under that name
		// only while it has a record of the key.
		candidate := *attrs
		candidates = append(candidates, &candidate)
	}

	var openErrs error
	for _, candidate := range candidates {
		password, err := tca.listenerKeyPassword(ctx, candidate)
		if err != nil {
			return nil, err
		}
		candidate.Password = password
		key, err := keys.GetKey(ctx, candidate)
		if err == nil && holdsPublicKey(key, cert.PublicKey) {
			return candidate, nil
		}
		openErrs = errors.Join(openErrs, err)
		if password != nil {
			password.Clear()
		}
	}
	if openErrs != nil {
		return nil, caerrors.TLSErrorCreate("the key of the listener certificate for %q cannot be opened; "+
			"a password-protected key is opened with the software keystore password of the CA's issuing identity: %v", attrs.CN, openErrs)
	}
	return nil, caerrors.TLSErrorCreate("no key the CA holds for %q belongs to its listener certificate", attrs.CN)
}

// holdsPublicKey reports whether pub is the public half of key.
func holdsPublicKey(key crypto.PrivateKey, pub crypto.PublicKey) bool {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return false
	}
	held, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && held.Equal(pub)
}

// listenerKeyPassword returns the password of the listener key key, or nil
// when the CA's configuration holds none: the software keystore password of
// the issuing identity, which stands in for every software key without a
// password of its own. The identity's further keys are the CA's own, so their
// passwords are not tried. No error holds a password.
func (tca *TrustedCA) listenerKeyPassword(ctx context.Context, key *types.KeyAttributes) (types.Password, error) {
	if key.StoreType != types.StoreSoftware {
		return nil, nil
	}
	keystores := tca.ca.IssuingIdentity().Keystores
	if keystores == nil || keystores.Software == nil {
		return nil, nil
	}
	password, err := types.NewPasswordFromSecretValue(ctx, keystores.Software.Password)
	if err != nil {
		return nil, caerrors.TLSErrorCreate("failed to read the password of the listener key for %q: %v", key.CN, err)
	}
	return password, nil
}

// publish runs store under tca.mu if no Shutdown has run since the Serve
// that read gen started, and reports whether it did. Serve builds every
// start-up value outside the lock (opening files, listening) and calls
// publish only to store it, so Shutdown, which reads those fields under
// tca.mu, never races the store. When publish reports false the caller owns
// the unpublished value and must release it itself.
func (tca *TrustedCA) publish(gen uint64, store func()) bool {
	tca.mu.Lock()
	defer tca.mu.Unlock()
	if tca.shutdownGen != gen || tca.stopping {
		return false
	}
	store()
	return true
}

// Shutdown gracefully shuts down the servers: it stops the listeners, cancels
// the audit queries in progress and waits for the requests in progress. When
// ctx ends first it returns an error and the run goes on without listeners,
// its audit trail open, until the last handler has returned: Serve then ends
// it and returns. When ctx ends while the audit trail closes, it returns an
// error as well and the close goes on. An audit trail that does not close is
// reported by every call that waits for the end of the run, also by one that
// arrives while the trail closes.
func (tca *TrustedCA) Shutdown(ctx context.Context) error {
	tca.mu.RLock()
	gen, run := tca.shutdownGen, tca.handlers
	tca.mu.RUnlock()
	return tca.shutdownRun(ctx, gen, run)
}

// shutdownRun shuts the TrustedCA down only while gen, the generation a Serve
// run recorded when it started, is still current. run is that run, or nil if
// there was none. A run whose context is cancelled after an external Shutdown
// already ended it returns the result of that end without touching the
// replacement run (#3118): a second shutdown would stop the replacement's
// servers, or bump shutdownGen so its next publish fails and it returns
// without serving.
//
// The waits for the handlers do not hold tca.mu, so another Shutdown keeps its
// own deadline and Serve can refuse to start meanwhile. Whichever call sees
// the last handler end finishes the run, once.
func (tca *TrustedCA) shutdownRun(ctx context.Context, gen uint64, run *runHandlers) error {
	tca.mu.Lock()
	if tca.shutdownGen != gen {
		defer tca.mu.Unlock()
		return run.result()
	}
	if !tca.started {
		// No run, so no handler to wait for: at most the closed servers of an
		// earlier one.
		defer tca.mu.Unlock()
		return errors.Join(shutdownServers(ctx, tca.acmeServer, tca.adminServer), tca.endLocked(tca.detachLocked()()))
	}
	// From here on the run publishes nothing, so these are all it has.
	tca.stopping = true
	acmeServer, adminServer := tca.acmeServer, tca.adminServer
	querier, active := tca.auditQuerier, tca.handlers
	tca.mu.Unlock()

	// Before the wait for the handlers: a query scans the whole trail.
	if querier != nil {
		querier.cancelQueries()
	}

	serversErr := shutdownServers(ctx, acmeServer, adminServer)
	// A server forgets an HTTP/2 connection its client dropped while the
	// handlers of its requests still run, so they are counted here.
	if active != nil && !active.end(ctx) {
		return errors.Join(serversErr, caerrors.InternalServerError("requests still in progress: %v", ctx.Err()))
	}

	return errors.Join(serversErr, tca.finish(ctx, gen, active))
}

// finish ends run, no handler of which is left, and returns what the end failed
// with. The first call starts the end, which no call's context stops; every
// call waits for it until its own ctx ends. tca.mu is not held while the audit
// trail closes: the run stays the current one until its result is stored, so a
// Shutdown that arrives meanwhile finds it and returns the same result.
func (tca *TrustedCA) finish(ctx context.Context, gen uint64, run *runHandlers) error {
	tca.mu.Lock()
	if tca.shutdownGen != gen {
		defer tca.mu.Unlock()
		return run.result()
	}
	if run == nil {
		defer tca.mu.Unlock()
		return tca.endLocked(tca.detachLocked()())
	}
	if run.finished == nil {
		run.finished = make(chan struct{})
		release := tca.detachLocked()
		go func() {
			closeErr := release()
			tca.mu.Lock()
			defer tca.mu.Unlock()
			defer close(run.finished)
			_ = tca.endLocked(closeErr) // result returns it to every call
		}()
	}
	finished := run.finished
	tca.mu.Unlock()

	select {
	case <-finished:
	case <-ctx.Done():
		return caerrors.InternalServerError("the run is still being closed: %v", ctx.Err())
	}
	tca.mu.RLock()
	defer tca.mu.RUnlock()
	return run.result()
}

// shutdownServers stops both servers, either of which may be nil, and waits
// for their requests in progress until ctx ends. Both stop at once: a request
// one of them still handles does not keep the other's listener open.
func shutdownServers(ctx context.Context, acmeServer, adminServer *http.Server) error {
	var acmeErr, adminErr error
	var stopping sync.WaitGroup
	if acmeServer != nil {
		stopping.Add(1)
		go func() {
			defer stopping.Done()
			if err := acmeServer.Shutdown(ctx); err != nil {
				acmeErr = caerrors.InternalServerError("ACME server shutdown: %v", err)
			}
		}()
	}
	if adminServer != nil {
		stopping.Add(1)
		go func() {
			defer stopping.Done()
			if err := adminServer.Shutdown(ctx); err != nil {
				adminErr = caerrors.InternalServerError("admin server shutdown: %v", err)
			}
		}()
	}
	stopping.Wait()
	return errors.Join(acmeErr, adminErr)
}

// detachLocked takes the tenant rate limiter, the audit querier and the audit
// trail Serve published out of tca and returns the function that stops and
// closes them. The caller holds tca.mu, which the function does not need, and
// no handler of the run is left.
func (tca *TrustedCA) detachLocked() func() error {
	limiter, querier, auditLog := tca.tenantRateLimiter, tca.auditQuerier, tca.auditLog
	tca.tenantRateLimiter, tca.auditQuerier, tca.auditLog = nil, nil, nil
	return func() error {
		if limiter != nil {
			limiter.Stop()
		}
		if querier != nil {
			querier.close()
		}
		// Close the trail last so every recorded event is flushed to disk
		// before the process exits.
		if auditLog != nil {
			if err := auditLog.Close(); err != nil {
				return caerrors.InternalServerError("audit trail close: %v", err)
			}
		}
		return nil
	}
}

// endLocked starts a new generation and returns closeErr, what closing the run
// failed with. It stays with the run that ended, for its other callers. The
// caller holds tca.mu.
func (tca *TrustedCA) endLocked(closeErr error) error {
	if tca.handlers != nil {
		tca.handlers.closeErr = closeErr
		tca.handlers = nil
	}
	tca.started = false
	tca.stopping = false
	tca.shutdownGen++
	return closeErr
}

// Close releases all resources.
func (tca *TrustedCA) Close() error {
	return tca.Shutdown(context.Background())
}

// adminAuthMiddleware selects the authentication middleware for the admin API.
// A configured auth client yields JWT authentication; otherwise the admin
// listener authenticates with mTLS client certificates, which is the
// passwordless default for the ACME admin surface; Serve then has the
// handshake require and verify one (requireClientCert). There is no "no
// authentication" branch: the admin API always identifies its caller, and the
// qrdb-backed PermissionGate then decides what that caller may do.
func (tca *TrustedCA) adminAuthMiddleware() admin.AuthHandler {
	if tca.authClient != nil {
		// The token's roles are those of the go-qrdb user it binds to (with
		// WithQRDB); without a go-qrdb client no token binds and the admin
		// API refuses every JWT caller.
		var users admin.UserResolver
		if tca.qrdbClient != nil {
			users = xkmsauth.NewQRDBUserResolver(tca.qrdbClient.Users())
		}
		return admin.NewAuthMiddleware(tca.authClient, users)
	}
	// The caller's tenant is the one qrdbsdk.TenantFromClientCert names and its
	// roles are those of the go-qrdb user the certificate binds to (with
	// WithQRDB); the certificate's OU never grants a role. TrustedCA configures
	// no SPIFFE trust domain, so none is pinned here.
	mtlsConfig := &xkmsauth.MTLSConfig{}
	if tca.qrdbClient != nil {
		mtlsConfig.UserStore = xkmsauth.NewQRDBUserStore(tca.qrdbClient.Users())
	}
	return admin.NewMTLSAuthHandler(xkmsauth.NewMTLSAuthenticator(mtlsConfig), "")
}

// boundTLS13 returns a private clone of cfg limited to TLS 1.3, for every
// connection (see overrideTLS).
func boundTLS13(cfg *tls.Config) *tls.Config {
	return overrideTLS(cfg, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS13
		c.MaxVersion = tls.VersionTLS13
	})
}

// requireClientCert returns a private clone of cfg that requires a client
// certificate and verifies it against root, for every connection (see
// overrideTLS). root is the only trust anchor: a client whose certificate an
// intermediate issued sends the intermediate with it. No session is resumed,
// so every connection's certificate is verified in its own handshake.
func requireClientCert(cfg *tls.Config, root *x509.Certificate) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return overrideTLS(cfg, func(c *tls.Config) {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = roots
		c.SessionTicketsDisabled = true
	})
}

// overrideTLS returns a private clone of cfg with apply's settings. A
// GetConfigForClient callback cfg carries stays in use, but each non-nil
// configuration it returns for a connection is replaced by a private clone
// with the same settings: the callback's configuration is the one the
// handshake uses, so the settings hold for it too. Nothing the CA holds is
// written.
func overrideTLS(cfg *tls.Config, apply func(*tls.Config)) *tls.Config {
	overridden := cfg.Clone()
	apply(overridden)
	if getConfig := overridden.GetConfigForClient; getConfig != nil {
		overridden.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			perConn, err := getConfig(hello)
			if err != nil || perConn == nil {
				return perConn, err
			}
			perConn = perConn.Clone()
			apply(perConn)
			return perConn, nil
		}
	}
	return overridden
}

// runQuerier is the audit querier of one Serve run. Once the run has ended it
// reads the trail no more: close cancels the queries in progress and waits
// for them, and every later query is refused.
type runQuerier struct {
	audit.Querier

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	queries sync.WaitGroup
}

// newRunQuerier returns an open runQuerier that reads through querier.
func newRunQuerier(querier audit.Querier) *runQuerier {
	ctx, cancel := context.WithCancel(context.Background())
	return &runQuerier{Querier: querier, ctx: ctx, cancel: cancel}
}

// Query answers q while the run lasts, and returns
// audit.ErrQueryUnavailable after it.
func (q *runQuerier) Query(ctx context.Context, query audit.Query) (*audit.QueryResult, error) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return nil, audit.ErrQueryUnavailable
	}
	q.queries.Add(1)
	q.mu.Unlock()
	defer q.queries.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(q.ctx, cancel)()
	return q.Querier.Query(ctx, query)
}

// cancelQueries refuses every later query and cancels those in progress,
// without waiting for them.
func (q *runQuerier) cancelQueries() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cancel()
}

// close refuses every later query, cancels those in progress and returns
// once they have ended.
func (q *runQuerier) close() {
	q.cancelQueries()
	q.queries.Wait()
}

// openConnections counts the connections of one Serve run on both listeners,
// from before their TLS handshake until net/http is done with them.
type openConnections struct{ open sync.WaitGroup }

// track is the http.Server.ConnState hook of both servers. A server reports a
// new connection before its accept loop can return, so every connection is
// counted once the server goroutines have ended.
func (c *openConnections) track(_ net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		c.open.Add(1)
	case http.StateClosed, http.StateHijacked:
		c.open.Done()
	}
}

// wait returns once every connection has ended. It is called when both server
// goroutines have.
func (c *openConnections) wait() { c.open.Wait() }

// runHandlers counts the requests one Serve run is handling, on both
// listeners, so that the run outlives the last of them.
type runHandlers struct {
	mu     sync.Mutex
	active int
	ended  bool
	// idle is closed when active falls to zero. Each rise from zero makes a
	// new one.
	idle chan struct{}

	// closeErr is what the end of the run failed with. finished is set once a
	// call closes what the run holds, and closed when closeErr is stored.
	// TrustedCA.mu guards both.
	closeErr error
	finished chan struct{}
}

// result returns what the end of the run failed with, nil if there was no
// run. The caller holds TrustedCA.mu.
func (h *runHandlers) result() error {
	if h == nil {
		return nil
	}
	return h.closeErr
}

// count returns next with its requests counted. A request that arrives after
// the run ended, on a connection its server still had open, is refused.
func (h *runHandlers) count(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.enter() {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		defer h.leave()
		next.ServeHTTP(w, r)
	})
}

// enter counts a request, or reports false once the run has ended.
func (h *runHandlers) enter() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ended {
		return false
	}
	if h.active == 0 {
		h.idle = make(chan struct{})
	}
	h.active++
	return true
}

// leave ends a request enter counted.
func (h *runHandlers) leave() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.active--
	if h.active == 0 {
		close(h.idle)
	}
}

// end waits until no request is in progress, then refuses every later one and
// reports true. It reports false, refusing nothing, when ctx ends first.
func (h *runHandlers) end(ctx context.Context) bool {
	for {
		h.mu.Lock()
		if h.active == 0 {
			h.ended = true
			h.mu.Unlock()
			return true
		}
		idle := h.idle
		h.mu.Unlock()
		select {
		case <-idle:
		case <-ctx.Done():
			return false
		}
	}
}
