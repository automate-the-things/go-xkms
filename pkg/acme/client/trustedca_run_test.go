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

package client

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/test/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// auditTrailEnabledMsg is logged by Serve right after it published the run's
// audit trail.
const auditTrailEnabledMsg = "audit trail enabled"

// runTrail holds the audit logger and querier one Serve run published.
type runTrail struct {
	log     audit.AuditLogger
	querier *runQuerier
}

// captureTrail returns a runTrail that every Serve run of tca fills once it
// has published its own. Read it after that run returned or listens.
func captureTrail(tca *TrustedCA) *runTrail {
	trail := &runTrail{}
	setLogHook(tca, auditTrailEnabledMsg, func() {
		tca.mu.RLock()
		defer tca.mu.RUnlock()
		trail.log, trail.querier = tca.auditLog, tca.auditQuerier
	})
	return trail
}

// requireRunEnded requires that tca holds nothing of a finished run and that
// the trail the run published is closed.
func requireRunEnded(t *testing.T, tca *TrustedCA, trail *runTrail) {
	t.Helper()
	tca.mu.RLock()
	defer tca.mu.RUnlock()
	require.False(t, tca.started, "the run is still marked as started")
	require.Nil(t, tca.tenantRateLimiter, "the tenant rate limiter was left running")
	require.Nil(t, tca.auditLog, "the audit trail was left open")
	require.Nil(t, tca.auditQuerier, "the audit querier was left open")
	if trail.log != nil {
		require.Error(t, trail.log.Log(context.Background(), &audit.AuditEvent{
			EventType: audit.EventAccountCreated,
			Actor:     "late",
			Resource:  "account:late",
			Action:    "create",
			Result:    audit.ResultSuccess,
		}), "the audit trail still records")
	}
}

// TestServe_FailureReleasesResources proves a Serve that fails, in its
// start-up or in one of its servers, returns the failure, leaves nothing of
// the run open, and can be followed by a Serve that succeeds.
func TestServe_FailureReleasesResources(t *testing.T) {
	t.Run("TLS configuration", func(t *testing.T) {
		tlsErr := errors.New("TLS config error")
		ca := &mocks.MockCertificateAuthority{}
		ca.On("Identity").Return("test-ca").Maybe()
		ca.On("IsInitialized").Return(true).Maybe()
		holdListenerCert(ca)
		ca.On("TLSConfig", mock.Anything).Return(nil, tlsErr).Once()
		ca.On("TLSConfig", mock.Anything).Return(adminServerTLS(t, tls.NoClientCert), nil)

		cfg := validConfig()
		cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
		tca, err := New(WithCA(ca), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
		require.NoError(t, err)

		require.ErrorContains(t, tca.Serve(context.Background()), tlsErr.Error())
		requireRunEnded(t, tca, &runTrail{})
		serveOnce(t, tca, cfg.ACME.HTTPSAddr)
	})

	// Either listener's address is taken. The failing server starts once the
	// other one listens, so the limiter, the trail and a listener are up.
	for _, taken := range []string{"ACME", "admin"} {
		t.Run(taken+" listener", func(t *testing.T) {
			acmePort, adminPort := getTwoDifferentPorts(t)
			cfg := validConfig()
			cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
			cfg.Admin.Enabled = true
			cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)
			cfg.Audit.Enabled = true
			cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
			takenAddr, otherAddr := cfg.ACME.HTTPSAddr, cfg.Admin.HTTPSAddr
			if taken == "admin" {
				takenAddr, otherAddr = otherAddr, takenAddr
			}

			tca, err := New(
				WithCA(newMockCAWithTLSConfig(adminServerTLS(t, tls.NoClientCert))),
				WithStorageFactory(newMockStorageFactory()),
				WithConfig(cfg),
				WithQRDB(newTestQRDB(t)),
				WithMultiTenant(),
				WithTenantRateLimit(10, time.Minute),
			)
			require.NoError(t, err)
			trail := captureTrail(tca)
			other := "admin"
			if taken == "admin" {
				other = "ACME"
			}
			listening := onListening(tca, other)
			setLogHook(tca, startingMsg(taken), func() { <-listening })

			holder, err := net.Listen("tcp", takenAddr)
			require.NoError(t, err)
			defer func() { _ = holder.Close() }()

			require.ErrorContains(t, tca.Serve(context.Background()), taken+" HTTPS server error")
			require.NotNil(t, trail.log, "the run published no audit trail")
			requireRunEnded(t, tca, trail)

			// The other listener's address is free again.
			freed, err := net.Listen("tcp", otherAddr)
			require.NoError(t, err)
			require.NoError(t, freed.Close())

			require.NoError(t, holder.Close())
			serveOnce(t, tca, takenAddr)
		})
	}
}

// startingMsg is what the goroutine of the server called name, "ACME" or
// "admin", logs before it listens.
func startingMsg(name string) string { return "starting " + name + " HTTPS server" }

// onListening returns a channel that is closed once the server called name
// listens, in the first run of tca that gets so far.
func onListening(tca *TrustedCA, name string) <-chan struct{} {
	listening := make(chan struct{})
	var once sync.Once
	setLogHook(tca, startingMsg(name), func() {
		tca.mu.RLock()
		defer tca.mu.RUnlock()
		server := tca.acmeServer
		if name == "admin" {
			server = tca.adminServer
		}
		// net/http asks for the base context of an open listener.
		server.BaseContext = func(net.Listener) context.Context {
			once.Do(func() { close(listening) })
			return context.Background()
		}
	})
	return listening
}

// closeSignalLogger closes closed when the audit logger it wraps is closed.
type closeSignalLogger struct {
	audit.AuditLogger
	closed chan struct{}
}

func (l *closeSignalLogger) Close() error {
	defer close(l.closed)
	return l.AuditLogger.Close()
}

// TestServe_WaitsForTheSiblingGoroutine proves a Serve whose one server
// failed returns only after the goroutine of the other server has ended.
func TestServe_WaitsForTheSiblingGoroutine(t *testing.T) {
	for failing, sibling := range map[string]string{"ACME": "admin", "admin": "ACME"} {
		t.Run(failing+" fails", func(t *testing.T) {
			acmePort, adminPort := getTwoDifferentPorts(t)
			cfg := validConfig()
			cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
			cfg.Admin.Enabled = true
			cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)
			cfg.Audit.Enabled = true
			cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
			takenAddr := cfg.ACME.HTTPSAddr
			if failing == "admin" {
				takenAddr = cfg.Admin.HTTPSAddr
			}
			holder, err := net.Listen("tcp", takenAddr)
			require.NoError(t, err)
			defer func() { _ = holder.Close() }()

			tca, err := New(WithCA(newMockCA()), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
			require.NoError(t, err)
			held, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			setLogHook(tca, auditTrailEnabledMsg, func() {
				tca.mu.Lock()
				defer tca.mu.Unlock()
				tca.auditLog = &closeSignalLogger{AuditLogger: tca.auditLog, closed: closed}
			})
			setLogHook(tca, startingMsg(sibling), func() {
				close(held)
				<-release
			})
			setLogHook(tca, startingMsg(failing), func() { <-held })

			done := make(chan error, 1)
			go func() { done <- tca.Serve(context.Background()) }()
			// The trail is the last thing the run closes: only the sibling's
			// goroutine is left to wait for.
			<-closed
			select {
			case err := <-done:
				close(release)
				t.Fatalf("Serve returned while the %s goroutine ran: %v", sibling, err)
			case <-time.After(200 * time.Millisecond):
			}
			close(release)
			require.ErrorContains(t, <-done, failing+" HTTPS server error")
		})
	}
}

// serveOnce runs tca until addr listens, then ends its context and requires a
// clean return.
func serveOnce(t *testing.T, tca *TrustedCA, addr string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- tca.Serve(ctx) }()
	waitForListener(t, addr)
	cancel()
	require.NoError(t, <-done)
}

// TestServe_ClosesItsAuditQuerier proves the audit querier belongs to its
// run: it answers while Serve runs and refuses every query once Serve has
// returned, also while a later run's querier answers.
func TestServe_ClosesItsAuditQuerier(t *testing.T) {
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
	seeded := seedAuditTrail(t, cfg.Audit.LogPath)

	tca, err := New(WithCA(newMockCA()), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
	require.NoError(t, err)

	var earlier *runQuerier
	for run := range 2 {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- tca.Serve(ctx) }()
		waitForListener(t, cfg.ACME.HTTPSAddr)

		tca.mu.RLock()
		querier := tca.auditQuerier
		tca.mu.RUnlock()
		require.NotNil(t, querier, "run %d", run)
		result, err := querier.Query(context.Background(), audit.Query{Actor: seeded.Actor})
		require.NoError(t, err, "run %d", run)
		assert.Len(t, result.Events, 1, "run %d", run)
		if earlier != nil {
			_, err = earlier.Query(context.Background(), audit.Query{})
			require.ErrorIs(t, err, audit.ErrQueryUnavailable)
		}

		cancel()
		require.NoError(t, <-done)
		_, err = querier.Query(context.Background(), audit.Query{})
		require.ErrorIs(t, err, audit.ErrQueryUnavailable, "run %d ended", run)
		earlier = querier
	}
}

// blockingQuerier answers a query only when its context ends.
type blockingQuerier struct{ entered chan struct{} }

func (q *blockingQuerier) Query(ctx context.Context, _ audit.Query) (*audit.QueryResult, error) {
	close(q.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestRunQuerier_CloseEndsQueriesInProgress proves close cancels a running
// query and returns only after it ended.
func TestRunQuerier_CloseEndsQueriesInProgress(t *testing.T) {
	blocking := &blockingQuerier{entered: make(chan struct{})}
	querier := newRunQuerier(blocking)
	done := make(chan error, 1)
	go func() {
		_, err := querier.Query(context.Background(), audit.Query{})
		done <- err
	}()
	<-blocking.entered
	querier.close()
	require.ErrorIs(t, <-done, context.Canceled)
}

// startAdmin runs a TrustedCA with both listeners and the audit trail enabled
// and returns it, its trail, the admin address and the channel Serve's result
// arrives on. prepare, unless nil, runs before Serve.
func startAdmin(t *testing.T, prepare func(*TrustedCA), opts ...Option) (*TrustedCA, *runTrail, string, <-chan error) {
	t.Helper()
	acmePort, adminPort := getTwoDifferentPorts(t)
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", acmePort)
	cfg.Admin.Enabled = true
	cfg.Admin.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)
	cfg.Audit.Enabled = true
	cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
	tca, err := New(append([]Option{
		WithCA(newMockCAWithTLSConfig(adminServerTLS(t, tls.NoClientCert))),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
	}, opts...)...)
	require.NoError(t, err)
	trail := captureTrail(tca)
	if prepare != nil {
		prepare(tca)
	}
	done := make(chan error, 1)
	go func() { done <- tca.Serve(context.Background()) }()
	waitForListener(t, cfg.Admin.HTTPSAddr)
	return tca, trail, cfg.Admin.HTTPSAddr, done
}

// adminAnswer is what requestAdmin returned.
type adminAnswer struct {
	status int
	err    error
}

// heldAuthClient is a token client that holds each request until release is
// closed.
type heldAuthClient struct {
	fakeAuthClient
	entered, release chan struct{}
}

func (c *heldAuthClient) ValidateToken(ctx context.Context, token string) (*auth.TokenClaims, error) {
	close(c.entered)
	<-c.release
	return c.fakeAuthClient.ValidateToken(ctx, token)
}

// TestShutdown_DeadlineKeepsTheRun proves a Shutdown whose deadline passes
// with a request in progress leaves the run in place: the audit trail records
// and no new run starts until the handler has returned. Serve returns then.
func TestShutdown_DeadlineKeepsTheRun(t *testing.T) {
	held := &heldAuthClient{entered: make(chan struct{}), release: make(chan struct{})}
	tca, trail, addr, done := startAdmin(t, nil, WithAuthClient(held))

	answer := make(chan adminAnswer, 1)
	go func() {
		status, err := requestAdmin(t, addr, "token")
		answer <- adminAnswer{status, err}
	}()
	<-held.entered

	expired, cancel := context.WithDeadline(context.Background(), time.Now())
	defer cancel()
	require.ErrorContains(t, tca.Shutdown(expired), context.DeadlineExceeded.Error())

	assert.NoError(t, trail.log.Log(context.Background(), &audit.AuditEvent{
		EventType: audit.EventAccountCreated,
		Actor:     "in-flight",
		Resource:  "account:in-flight",
		Action:    "create",
		Result:    audit.ResultSuccess,
	}), "the audit trail was closed under a request in progress")
	// A Serve that starts nonetheless ends with this context.
	second, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	assert.ErrorIs(t, tca.Serve(second), ErrAlreadyStarted)
	select {
	case err := <-done:
		t.Errorf("Serve returned with a request in progress: %v", err)
		done = nil
	default:
	}

	close(held.release)
	got := <-answer
	require.NoError(t, got.err, "the request in progress was not answered")
	assert.Equal(t, http.StatusUnauthorized, got.status)
	if done != nil {
		require.NoError(t, <-done)
	}
	requireRunEnded(t, tca, trail)
	serveOnce(t, tca, addr)
}

// TestShutdown_WaitsForHandlersNoServerKnows proves the run counts the
// requests of its ACME listener itself: net/http forgets an HTTP/2 connection
// whose client left, so its Shutdown returns while the handler goes on. The
// audit trail records and no new run starts until that handler has returned.
func TestShutdown_WaitsForHandlersNoServerKnows(t *testing.T) {
	var entered, release chan struct{}
	var forgotten sync.Map // the remote addresses of the connections the server closed
	tca, trail, addr, done := startAdmin(t, func(tca *TrustedCA) {
		entered, release = holdNonce(tca)
		setLogHook(tca, startingMsg("ACME"), func() {
			tca.mu.RLock()
			defer tca.mu.RUnlock()
			tca.acmeServer.ConnState = func(conn net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					forgotten.Store(conn.RemoteAddr().String(), true)
				}
			}
		})
	})
	waitForListener(t, tca.config.ACME.HTTPSAddr)

	conns := make(chan net.Conn, 1)
	client := acmeClient(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			conns <- conn
		}
		return conn, err
	})
	resp, err := getACME(t, client, tca, "/ready")
	require.NoError(t, err)
	require.Equal(t, 2, resp.ProtoMajor, "the client does not speak HTTP/2")
	answer := make(chan error, 1)
	go func() {
		_, err := getACME(t, client, tca, "/acme/new-nonce")
		answer <- err
	}()
	<-entered
	conn := <-conns
	require.NoError(t, conn.Close())
	require.Error(t, <-answer, "the client got an answer")
	waitFor(t, "the server to forget the connection", func() bool {
		_, ok := forgotten.Load(conn.LocalAddr().String())
		return ok
	})

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	err = tca.Shutdown(expired)
	require.ErrorContains(t, err, "requests still in progress")
	require.NotContains(t, err.Error(), "server shutdown", "a server still knows the request")
	assert.NoError(t, trail.log.Log(context.Background(), &audit.AuditEvent{
		EventType: audit.EventAccountCreated,
		Actor:     "in-flight",
		Resource:  "account:in-flight",
		Action:    "create",
		Result:    audit.ResultSuccess,
	}), "the audit trail was closed under a request in progress")
	// A Serve that starts nonetheless ends with this context.
	second, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	assert.ErrorIs(t, tca.Serve(second), ErrAlreadyStarted)
	assert.Empty(t, done, "Serve returned with a request in progress")

	close(release)
	require.NoError(t, <-done)
	requireRunEnded(t, tca, trail)
	serveOnce(t, tca, addr)
}

// TestShutdown_RefusesRequestsAfterTheRun proves a request that arrives after
// the end of the run, on a connection its server still had open, is refused.
func TestShutdown_RefusesRequestsAfterTheRun(t *testing.T) {
	tca, err := New(WithCA(newMockCA()), WithStorageFactory(newMockStorageFactory()), WithConfig(validConfig()))
	require.NoError(t, err)
	active := &runHandlers{}
	tca.started, tca.handlers = true, active

	entered, release, left := make(chan struct{}), make(chan struct{}), make(chan struct{})
	handler := active.count(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	go func() {
		defer close(left)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	<-entered

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorContains(t, tca.Shutdown(expired), "requests still in progress")
	require.True(t, tca.started)

	close(release)
	require.NoError(t, tca.Shutdown(context.Background()))
	require.False(t, tca.started)
	<-left

	late := httptest.NewRecorder()
	handler.ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusServiceUnavailable, late.Code)
}

// holdNonce makes the first new-nonce request on tca's ACME listener close
// entered and wait for release in its handler. It is called before Serve.
func holdNonce(tca *TrustedCA) (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	setLogHook(tca, "NewNonceHandler", func() {
		if held.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	})
	return entered, release
}

// acmeClient returns a client of tca's ACME listener that speaks HTTP/2 and
// opens its connections with dial.
func acmeClient(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	t.Helper()
	transport := &http.Transport{
		DialContext:       dial,
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			RootCAs:    adminServerRoots(t),
			ServerName: "localhost",
			MinVersion: tls.VersionTLS13,
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// getACME requests path on tca's ACME listener and returns the answer with
// its body closed.
func getACME(t *testing.T, client *http.Client, tca *TrustedCA, path string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+tca.config.ACME.HTTPSAddr+path, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, resp.Body.Close()
}

// TestShutdown_ClosesBothListenersAtOnce proves a request one listener still
// handles does not keep the other listener open, and that a Shutdown which
// runs out of time reports both.
func TestShutdown_ClosesBothListenersAtOnce(t *testing.T) {
	var entered, release chan struct{}
	adminHeld := &heldAuthClient{entered: make(chan struct{}), release: make(chan struct{})}
	tca, trail, adminAddr, done := startAdmin(t, func(tca *TrustedCA) {
		entered, release = holdNonce(tca)
	}, WithAuthClient(adminHeld))
	waitForListener(t, tca.config.ACME.HTTPSAddr)

	answers := make(chan error, 2)
	client := acmeClient(t, (&net.Dialer{}).DialContext)
	go func() {
		_, err := getACME(t, client, tca, "/acme/new-nonce")
		answers <- err
	}()
	go func() {
		_, err := requestAdmin(t, adminAddr, "token")
		answers <- err
	}()
	<-entered
	<-adminHeld.entered

	ended := make(chan error, 1)
	go func() { ended <- tca.Shutdown(context.Background()) }()
	for _, addr := range []string{tca.config.ACME.HTTPSAddr, adminAddr} {
		waitFor(t, "no listener on "+addr, func() bool {
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				return true
			}
			_ = conn.Close()
			return false
		})
	}

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	err := tca.Shutdown(expired)
	require.ErrorContains(t, err, "ACME server shutdown")
	require.ErrorContains(t, err, "admin server shutdown")

	close(release)
	close(adminHeld.release)
	require.NoError(t, <-answers)
	require.NoError(t, <-answers)
	require.NoError(t, <-ended)
	require.NoError(t, <-done)
	requireRunEnded(t, tca, trail)
}

// unclosableLogger is an audit logger whose Close fails after it closed the
// logger it wraps.
type unclosableLogger struct{ audit.AuditLogger }

func (l *unclosableLogger) Close() error {
	return errors.Join(l.AuditLogger.Close(), errors.New("no space left"))
}

// heldCloseLogger is an audit logger whose Close closes entered, waits for
// release and then fails.
type heldCloseLogger struct {
	unclosableLogger
	entered, release chan struct{}
}

func (l *heldCloseLogger) Close() error {
	close(l.entered)
	<-l.release
	return l.unclosableLogger.Close()
}

// TestShutdown_WaitsForTheTrailClose proves a Shutdown that arrives while
// another one closes the audit trail waits for that close and returns its
// failure too, and that its own deadline still ends the wait.
func TestShutdown_WaitsForTheTrailClose(t *testing.T) {
	const closeFailed = "audit trail close: no space left"
	entered, release := make(chan struct{}), make(chan struct{})
	tca, trail, addr, done := startAdmin(t, func(tca *TrustedCA) {
		var once sync.Once
		setLogHook(tca, auditTrailEnabledMsg, func() {
			once.Do(func() {
				tca.mu.Lock()
				defer tca.mu.Unlock()
				tca.auditLog = &heldCloseLogger{unclosableLogger{tca.auditLog}, entered, release}
			})
		})
	})

	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- tca.Shutdown(context.Background()) }()
	<-entered

	// This call must not wait for the close that outlives its deadline.
	expired, cancel := context.WithDeadline(context.Background(), time.Now())
	defer cancel()
	late := make(chan error, 1)
	go func() { late <- tca.Shutdown(expired) }()
	select {
	case err := <-late:
		assert.ErrorContains(t, err, context.DeadlineExceeded.Error())
	case <-time.After(3 * time.Second):
		t.Error("a Shutdown outlived its deadline while the trail was closing")
	}

	go func() { second <- tca.Shutdown(context.Background()) }()
	select {
	case err := <-second:
		t.Errorf("a Shutdown returned while the trail was closing: %v", err)
		second <- err
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	assert.ErrorContains(t, <-first, closeFailed)
	assert.ErrorContains(t, <-second, closeFailed)
	assert.ErrorContains(t, <-done, closeFailed)
	requireRunEnded(t, tca, trail)
	serveOnce(t, tca, addr)
}

// TestShutdown_KeepsItsDeadlineWhileTheTrailCloses proves the call that starts
// the close of the audit trail and one that waits for it both return when their
// context ends, that the close goes on without them, and that no Serve starts
// until it is done.
func TestShutdown_KeepsItsDeadlineWhileTheTrailCloses(t *testing.T) {
	const closeFailed = "audit trail close: no space left"
	entered, release := make(chan struct{}), make(chan struct{})
	tca, trail, addr, done := startAdmin(t, func(tca *TrustedCA) {
		var once sync.Once
		setLogHook(tca, auditTrailEnabledMsg, func() {
			once.Do(func() {
				tca.mu.Lock()
				defer tca.mu.Unlock()
				tca.auditLog = &heldCloseLogger{unclosableLogger{tca.auditLog}, entered, release}
			})
		})
	})
	letClose := sync.OnceFunc(func() { close(release) })
	defer letClose()

	// shutdown runs a Shutdown whose deadline passes when expire is called.
	shutdown := func() (ended <-chan error, expire func()) {
		ctx := &manualDeadline{Context: context.Background(), passed: make(chan struct{})}
		result := make(chan error, 1)
		go func() { result <- tca.Shutdown(ctx) }()
		return result, func() { close(ctx.passed) }
	}
	requireDeadline := func(call string, ended <-chan error) {
		t.Helper()
		select {
		case err := <-ended:
			require.ErrorContains(t, err, context.DeadlineExceeded.Error(), call)
		case <-time.After(10 * time.Second):
			require.FailNow(t, "a Shutdown outlived its deadline", call)
		}
	}

	starting, expireStarting := shutdown()
	<-entered
	expireStarting()
	requireDeadline("the call that started the close", starting)

	waiting, expireWaiting := shutdown()
	expireWaiting()
	requireDeadline("a call that waited for the close", waiting)
	require.ErrorIs(t, tca.Serve(context.Background()), ErrAlreadyStarted)

	// This call has found the run before the close ends.
	gate := &gatedContext{Context: context.Background(), waiting: make(chan struct{}), proceed: make(chan struct{})}
	last := make(chan error, 1)
	go func() { last <- tca.Shutdown(gate) }()
	<-gate.waiting
	letClose()
	close(gate.proceed)
	assert.ErrorContains(t, <-last, closeFailed)
	assert.ErrorContains(t, <-done, closeFailed)
	requireRunEnded(t, tca, trail)
	serveOnce(t, tca, addr)
}

// manualDeadline is a context whose deadline passes when passed is closed.
type manualDeadline struct {
	context.Context
	passed chan struct{}
}

func (c *manualDeadline) Done() <-chan struct{} { return c.passed }

func (c *manualDeadline) Err() error {
	select {
	case <-c.passed:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// failFirstTrailClose makes closing the audit trail of tca's first run fail.
func failFirstTrailClose(tca *TrustedCA) {
	var once sync.Once
	setLogHook(tca, auditTrailEnabledMsg, func() {
		once.Do(func() {
			tca.mu.Lock()
			defer tca.mu.Unlock()
			tca.auditLog = &unclosableLogger{tca.auditLog}
		})
	})
}

// gatedContext is a context whose first Done call closes waiting, and whose
// Done calls all wait for proceed: it holds a Shutdown in its wait.
type gatedContext struct {
	context.Context
	once             sync.Once
	waiting, proceed chan struct{}
}

func (c *gatedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	<-c.proceed
	return c.Context.Done()
}

// TestShutdown_ReportsTheTrailCloseOfItsRun proves that a failure to close the
// audit trail reaches Serve and Shutdown alike, whichever of them ended the
// run, and stays out of the next run.
func TestShutdown_ReportsTheTrailCloseOfItsRun(t *testing.T) {
	const closeFailed = "audit trail close: no space left"

	t.Run("Serve ends the run", func(t *testing.T) {
		var entered, release chan struct{}
		tca, trail, addr, done := startAdmin(t, func(tca *TrustedCA) {
			failFirstTrailClose(tca)
			entered, release = holdNonce(tca)
		})
		waitForListener(t, tca.config.ACME.HTTPSAddr)
		answer := make(chan error, 1)
		client := acmeClient(t, (&net.Dialer{}).DialContext)
		go func() {
			_, err := getACME(t, client, tca, "/acme/new-nonce")
			answer <- err
		}()
		<-entered

		gate := &gatedContext{Context: context.Background(), waiting: make(chan struct{}), proceed: make(chan struct{})}
		ended := make(chan error, 1)
		go func() { ended <- tca.Shutdown(gate) }()
		<-gate.waiting
		close(release)
		require.NoError(t, <-answer)
		require.ErrorContains(t, <-done, closeFailed)
		close(gate.proceed)
		require.ErrorContains(t, <-ended, closeFailed)

		requireRunEnded(t, tca, trail)
		require.NoError(t, tca.Shutdown(context.Background()), "a run that is over is reported again")
		serveOnce(t, tca, addr)
	})

	t.Run("Shutdown ends the run", func(t *testing.T) {
		cfg := validConfig()
		cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
		cfg.Audit.Enabled = true
		cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
		tca, err := New(WithCA(newMockCA()), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
		require.NoError(t, err)
		trail := captureTrail(tca)
		failFirstTrailClose(tca)
		stopped, proceed := make(chan struct{}), make(chan struct{})
		var held atomic.Bool
		setServeStopHook(tca, func() {
			if held.CompareAndSwap(false, true) {
				close(stopped)
				<-proceed
			}
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- tca.Serve(ctx) }()
		waitForListener(t, cfg.ACME.HTTPSAddr)
		cancel()
		<-stopped
		require.ErrorContains(t, tca.Shutdown(context.Background()), closeFailed)
		requireRunEnded(t, tca, trail)

		// The next run starts and ends while the first Serve has not returned.
		serveOnce(t, tca, cfg.ACME.HTTPSAddr)
		close(proceed)
		require.ErrorContains(t, <-done, closeFailed)
		require.NoError(t, tca.Shutdown(context.Background()))
	})
}

// TestShutdown_CancelsAuditQueries proves a Shutdown ends the audit query an
// admin request is waiting for, rather than waiting for the whole scan.
func TestShutdown_CancelsAuditQueries(t *testing.T) {
	blocking := &blockingQuerier{entered: make(chan struct{})}
	tca, trail, addr, done := startAdmin(t, func(tca *TrustedCA) {
		setLogHook(tca, auditTrailEnabledMsg, func() {
			tca.mu.RLock()
			defer tca.mu.RUnlock()
			tca.auditQuerier.Querier = blocking
		})
	})

	answer := make(chan adminAnswer, 1)
	go func() {
		status, err := requestAdmin(t, addr, "", generateSystemTenantClientCert(t, testRoot()))
		answer <- adminAnswer{status, err}
	}()
	<-blocking.entered

	// The deadline only bounds a failure.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	require.NoError(t, tca.Shutdown(ctx))
	got := <-answer
	require.NoError(t, got.err)
	assert.Equal(t, http.StatusInternalServerError, got.status)
	require.NoError(t, <-done)
	requireRunEnded(t, tca, trail)
}

// newConcreteCA returns an initialized *ca.CA with its keys and certificates
// in memory. Each prepare runs on the parameters the CA is built from.
func newConcreteCA(t *testing.T, prepare ...func(*ca.MultiIdentityParams)) *ca.CA {
	t.Helper()
	keys, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: keys, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)

	config := ca.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Embedded Authority Test CA"
	config.Identity[0].Keys[0].KeyType = "CA"
	params := &ca.MultiIdentityParams{
		Config:   config,
		KeyStore: backend,
		BackendForStore: func(string, types.StoreType) (xkms.Backend, error) {
			return backend, nil
		},
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certs,
		Profiles:         ca.NewDefaultProfileRegistry(),
	}
	for _, apply := range prepare {
		apply(params)
	}
	authority, err := ca.NewHierarchicalCA(params)
	require.NoError(t, err)
	require.NoError(t, authority.Init(context.Background()))
	concrete, ok := authority.(*ca.CA)
	require.True(t, ok, "the CA is a %T", authority)
	return concrete
}

// unreadableCertBackend is a keystore whose certificates cannot be read once
// err is set.
type unreadableCertBackend struct {
	xkms.Backend
	err error
}

func (b *unreadableCertBackend) GetCert(ctx context.Context, keyID string) (*x509.Certificate, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.Backend.GetCert(ctx, keyID)
}

// TestServe_FailedCertificateLookup proves Serve tells a certificate the CA
// could not look up from one it does not hold.
func TestServe_FailedCertificateLookup(t *testing.T) {
	keys := &unreadableCertBackend{}
	authority := newConcreteCA(t, func(params *ca.MultiIdentityParams) {
		keys.Backend, params.KeyStore = params.KeyStore, keys
	})
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
	cfg.ACME.ExternalURL = "https://acme.example.test"
	tca, err := New(WithCA(authority), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
	require.NoError(t, err)
	require.ErrorContains(t, tca.Serve(context.Background()), "the CA holds no listener certificate")

	keys.err = errors.New("keystore offline")
	err = tca.Serve(context.Background())
	require.ErrorContains(t, err, "failed to look up the listener certificate for \"acme.example.test\"")
	assert.ErrorContains(t, err, "keystore offline")
	assert.NotContains(t, err.Error(), "holds no listener certificate")
}

// passwordSigningCA is a CA whose keystore reads the listener key's password
// for each signature. Its first signature closes entered and waits for proceed
// before it does.
type passwordSigningCA struct {
	*ca.CA
	password         types.Password
	entered, proceed chan struct{}
}

func (c *passwordSigningCA) TLSConfig(ctx context.Context, attrs *types.KeyAttributes) (*tls.Config, error) {
	cert, err := c.TLSCertificate(ctx, attrs)
	if err != nil {
		return nil, err
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the listener key is a %T", cert.PrivateKey)
	}
	c.password = attrs.Password
	cert.PrivateKey = &passwordSigner{Signer: signer, authority: c}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, nil
}

type passwordSigner struct {
	crypto.Signer
	authority *passwordSigningCA
	once      sync.Once
}

func (s *passwordSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.once.Do(func() {
		close(s.authority.entered)
		<-s.authority.proceed
	})
	if string(s.authority.password.Bytes()) != "listener-key-s3cret" {
		return nil, errors.New("the password of the listener key is gone")
	}
	return s.Signer.Sign(rand, digest, opts)
}

// TestServe_KeepsThePasswordForHandshakes proves the password of the listener
// key outlives a handshake that an external Shutdown ran out of time for: the
// handshake still signs, and Serve returns, the password cleared, after its
// connection has ended.
func TestServe_KeepsThePasswordForHandshakes(t *testing.T) {
	const host, password = "acme.example.test", "listener-key-s3cret"
	concrete := newConcreteCA(t, func(params *ca.MultiIdentityParams) {
		sealed, err := types.NewLiteralSecretValue(context.Background(), []byte(password))
		require.NoError(t, err)
		params.Config.Identity[0].Keystores = &ca.CAKeystoresConfig{Software: &ca.CAKeystoreSoftwareConfig{Password: sealed}}
	})
	storeListenerCert(t, concrete, host, &types.KeyAttributes{
		CN: host, KeyType: types.KeyTypeTLS, StoreType: types.StoreSoftware,
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}, Hash: crypto.SHA256,
	})
	authority := &passwordSigningCA{CA: concrete, entered: make(chan struct{}), proceed: make(chan struct{})}

	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
	cfg.ACME.ExternalURL = "https://" + host
	tca, err := New(WithCA(authority), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
	require.NoError(t, err)
	// Serve is held at its end, so that the external Shutdown ends the run.
	stopped, goOn := make(chan struct{}), make(chan struct{})
	setServeStopHook(tca, func() {
		close(stopped)
		<-goOn
	})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	listening := onListening(tca, "ACME")
	go func() { done <- tca.Serve(ctx) }()
	select {
	case <-listening:
	case err := <-done:
		t.Fatalf("Serve did not start: %v", err)
	}

	root, err := concrete.TrustedRoot()
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	handshake := make(chan error, 1)
	go func() {
		conn, err := tls.Dial("tcp", cfg.ACME.HTTPSAddr, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13})
		if err == nil {
			err = conn.Close()
		}
		handshake <- err
	}()
	<-authority.entered
	stop()
	<-stopped

	expired, cancel := context.WithDeadline(context.Background(), time.Now())
	defer cancel()
	require.ErrorContains(t, tca.Shutdown(expired), context.DeadlineExceeded.Error())
	close(goOn)
	select {
	case err := <-done:
		t.Errorf("Serve returned with a handshake in progress: %v", err)
		done = nil
	case <-time.After(300 * time.Millisecond):
	}
	close(authority.proceed)
	require.NoError(t, <-handshake)
	if done != nil {
		require.NoError(t, <-done)
	}
	assert.Empty(t, authority.password.Bytes(), "the password outlived the run")
}

// purposelessBackend is a keystore that lists its keys without their purpose,
// as a TPM does.
type purposelessBackend struct{ xkms.Backend }

func (b *purposelessBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	listed, err := b.Backend.ListKeys(ctx)
	keys := make([]*types.KeyAttributes, 0, len(listed))
	for _, key := range listed {
		unstated := *key
		unstated.KeyType = 0
		keys = append(keys, &unstated)
	}
	return keys, err
}

// TestServe_ResolvesTheStoredListenerKey proves Serve opens the listener key
// the certificate belongs to under the tenant, the partition and the password
// it was stored with, and serves a verified handshake with it.
func TestServe_ResolvesTheStoredListenerKey(t *testing.T) {
	const defaultHost, password = "acme.example.test", "listener-key-s3cret"
	for _, tt := range []struct {
		name      string
		tenant    string
		partition types.Partition
		protected bool
		keystore  string          // the software keystore password the CA is configured with
		unstated  bool            // the keystore lists no purpose
		beside    types.Partition // the partition of another tenant's key of the same name
		host      string          // the listener's name when it is not the constant one
		wantErr   string
	}{
		{name: "tenant", tenant: "tenant-a"},
		{name: "partition", partition: "listeners"},
		{name: "keystore that lists no purpose", tenant: "tenant-a", unstated: true},
		{name: "protected key", protected: true, keystore: password},
		{name: "protected key of a tenant and partition", tenant: "tenant-a", partition: "listeners", protected: true, keystore: password},
		{name: "IPv6 key", host: "::1"},
		{name: "protected IPv6 key", host: "::1", protected: true, keystore: password},
		{name: "protected IPv6 key of a tenant", host: "::1", tenant: "tenant-a", protected: true, keystore: password},
		{name: "protected IPv6 key of a partition", host: "::1", partition: "listeners", protected: true, keystore: password},
		{name: "protected IPv6 key of a tenant and partition", host: "::1", tenant: "tenant-a", partition: "listeners", protected: true, keystore: password},
		{name: "protected IPv6 key beside one of a tenant and partition", host: "::1", protected: true, keystore: password, beside: "listeners"},
		{name: "wrong password for an IPv6 key", host: "::1", protected: true, keystore: "another-s3cret", wantErr: "a password-protected key is opened with"},
		{name: "no password configured", protected: true, wantErr: "a password-protected key is opened with"},
		{name: "wrong password configured", protected: true, keystore: "another-s3cret", wantErr: "a password-protected key is opened with"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			host := cmp.Or(tt.host, defaultHost)
			authority := newConcreteCA(t, func(params *ca.MultiIdentityParams) {
				if tt.keystore != "" {
					sealed, err := types.NewLiteralSecretValue(context.Background(), []byte(tt.keystore))
					require.NoError(t, err)
					params.Config.Identity[0].Keystores = &ca.CAKeystoresConfig{Software: &ca.CAKeystoreSoftwareConfig{Password: sealed}}
				}
				if tt.unstated {
					params.KeyStore = &purposelessBackend{params.KeyStore}
				}
			})
			newKey := func(tenant string) *types.KeyAttributes {
				return &types.KeyAttributes{
					CN: host, TenantID: tenant, KeyType: types.KeyTypeTLS, StoreType: types.StoreSoftware,
					KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}, Hash: crypto.SHA256,
				}
			}
			key := newKey(tt.tenant)
			key.Partition = tt.partition
			if tt.protected {
				keyPassword, err := types.NewPasswordFromString(password)
				require.NoError(t, err)
				key.Password = keyPassword
			}
			// Another tenant's key under the same name is not the listener's.
			other := newKey("tenant-other")
			other.Partition = tt.beside
			_, err := authority.KeyStore().GenerateECDSA(context.Background(), other)
			require.NoError(t, err)
			issued := storeListenerCert(t, authority, host, key)

			var logs bytes.Buffer
			cfg := validConfig()
			cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
			cfg.ACME.ExternalURL = "https://" + net.JoinHostPort(host, "8443")
			tca, err := New(WithCA(authority), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg),
				WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
			require.NoError(t, err)
			if tt.wantErr != "" {
				err = tca.Serve(context.Background())
				require.ErrorContains(t, err, tt.wantErr)
				assert.NotContains(t, err.Error(), "s3cret")
			} else {
				requireServesCert(t, tca, authority, host, issued)
			}
			assert.NotContains(t, logs.String(), "s3cret")
		})
	}
}

// storeListenerCert has authority issue a certificate for host with the key
// key names, stores it and returns it.
func storeListenerCert(t *testing.T, authority *ca.CA, host string, key *types.KeyAttributes) *x509.Certificate {
	t.Helper()
	names := &ca.SubjectAlternativeNames{DNS: []string{host}}
	if net.ParseIP(host) != nil {
		names = &ca.SubjectAlternativeNames{IPs: []string{host}}
	}
	issued, err := authority.IssueCertificate(context.Background(), &ca.CertificateRequest{
		TenantID:      "tenant-listener",
		KeyAttributes: key,
		Subject:       ca.Subject{CommonName: host},
		SANS:          names,
		Valid:         1,
	})
	require.NoError(t, err)
	require.NoError(t, authority.ImportCertificate(context.Background(), issued.Certificate))
	return issued.Certificate
}

// requireServesCert runs tca until a client that trusts only authority's root
// has verified the ACME listener under host, and requires that it presented
// cert and that Serve returns cleanly.
func requireServesCert(t *testing.T, tca *TrustedCA, authority *ca.CA, host string, cert *x509.Certificate) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	listening := onListening(tca, "ACME")
	go func() { done <- tca.Serve(ctx) }()
	select {
	case <-listening:
	case err := <-done:
		t.Fatalf("Serve did not start: %v", err)
	}

	root, err := authority.TrustedRoot()
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	conn, err := tls.Dial("tcp", tca.config.ACME.HTTPSAddr, &tls.Config{
		RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13,
	})
	require.NoError(t, err)
	assert.True(t, cert.Equal(conn.ConnectionState().PeerCertificates[0]))
	require.NoError(t, conn.Close())
	cancel()
	require.NoError(t, <-done)
}

// TestServe_WithAConcreteCA proves the authority starts on an initialized
// *ca.CA and presents the certificate that CA holds for the advertised host,
// whatever its key algorithm, and that it names the host when there is none.
func TestServe_WithAConcreteCA(t *testing.T) {
	const host = "acme.example.test"
	for name, key := range map[string]*types.KeyAttributes{
		"ECDSA": {KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}},
		"RSA":   {KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048}},
	} {
		t.Run(name, func(t *testing.T) {
			authority := newConcreteCA(t)
			cfg := validConfig()
			cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
			cfg.ACME.ExternalURL = "https://" + host + ":8443"
			tca, err := New(WithCA(authority), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
			require.NoError(t, err)
			require.ErrorContains(t, tca.Serve(context.Background()), "no listener certificate for \""+host+"\"")

			key.CN, key.KeyType, key.StoreType, key.Hash = host, types.KeyTypeTLS, types.StoreSoftware, crypto.SHA256
			issued := storeListenerCert(t, authority, host, key)
			requireServesCert(t, tca, authority, host, issued)
		})
	}
}
