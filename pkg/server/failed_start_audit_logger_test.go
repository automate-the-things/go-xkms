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

package server

import (
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestNew_FailedStartClosesItsOwnAuditLogger pins that a New that fails
// after it opened its own audit file closes that file: go-qrdb's file logger
// holds an exclusive lock until Close, so an open one refuses the next New
// in the same process and hides the first cause (#3982).
//
// The step that fails is the attestation result issuer: only the key store
// knows that the named key does not exist, so config validation passes.
func TestNew_FailedStartClosesItsOwnAuditLogger(t *testing.T) {
	// In FIPS mode go-qrdb separates duties and its admin cannot create an index.
	if !fipstest.OutsideFIPS(t) {
		return
	}
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	auditDir := cfg.Datastore.Path
	cfg.Datastore = startRemoteQRDB(t).cfg
	cfg.Datastore.Path = auditDir
	cfg.Protocols = config.ProtocolsConfig{Noise: true}
	cfg.Server.NoisePort = 19443
	cfg.TLS = config.TLSConfig{}
	cfg.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer:             "https://xkms.example.com",
		KeyID:              "no-such-key",
		SignatureAlgorithm: "ECDSA-SHA256",
	}}

	srv, err := newServerWithCleanup(t, cfg)
	require.ErrorIs(t, err, config.ErrAttestationResults)
	require.ErrorContains(t, err, "no-such-key")
	require.Nil(t, srv)

	auditPath := filepath.Join(auditDir, "audit-events.ndjson")
	require.FileExists(t, auditPath, "the start failed after it opened the audit file")
	trail, err := qrdbsdk.NewAuditFileLogger(auditPath)
	require.NoError(t, err, "a failed start leaves its audit file unlocked")
	require.NoError(t, trail.Close())

	srv, err = newServerWithCleanup(t, cfg)
	require.ErrorIs(t, err, config.ErrAttestationResults, "a retry reports the same cause")
	require.Nil(t, srv)
}

// closeCountingAuditLogger counts the Close calls it gets.
type closeCountingAuditLogger struct {
	qrdbsdk.NodeAuditLogger
	closes int
}

func (l *closeCountingAuditLogger) Close() error {
	l.closes++
	return nil
}

// TestCloseBackendsThenShutdown_ClosesTheOwnedAuditLoggerOnce pins that the
// two paths that close the owned audit logger can both run.
func TestCloseBackendsThenShutdown_ClosesTheOwnedAuditLoggerOnce(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	srv, err := New(createMinimalConfig(t))
	require.NoError(t, err)
	logger := &closeCountingAuditLogger{}
	srv.ownedAuditLogger = logger

	srv.closeBackends()
	assert.Equal(t, 1, logger.closes)
	assert.Nil(t, srv.ownedAuditLogger)

	require.NoError(t, srv.Shutdown())
	assert.Equal(t, 1, logger.closes)
}
