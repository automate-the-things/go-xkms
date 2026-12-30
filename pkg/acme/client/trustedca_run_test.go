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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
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

	// Either listener's address is taken: the other server, the limiter and
	// the trail are up by then.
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

			holder, err := net.Listen("tcp", takenAddr)
			require.NoError(t, err)
			defer func() { _ = holder.Close() }()

			require.ErrorContains(t, tca.Serve(context.Background()), taken+" HTTPS server error")
			require.NotNil(t, trail.log, "the run published no audit trail")
			requireRunEnded(t, tca, trail)

			// The other listener's address is free again.
			other, err := net.Listen("tcp", otherAddr)
			require.NoError(t, err)
			require.NoError(t, other.Close())

			require.NoError(t, holder.Close())
			serveOnce(t, tca, takenAddr)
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
