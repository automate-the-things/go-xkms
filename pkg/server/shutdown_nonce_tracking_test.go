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
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
	"time"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// encryptingProvider is a key provider whose key encrypts one last time as
// the provider closes. It claims the nonce as the PKCS#11 provider does, for
// a key that never leaves its token.
type encryptingProvider struct {
	types.KeyProvider
	keyID string
	gcm   cipher.AEAD

	closes     int
	nonce      []byte
	ciphertext []byte
	encryptErr error
}

func newEncryptingProvider(t *testing.T) *encryptingProvider {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, gcm.NonceSize())
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	return &encryptingProvider{keyID: t.Name(), gcm: gcm, nonce: nonce}
}

func (p *encryptingProvider) claim() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return backend.ClaimAEADNonce(ctx, nil, backend.ErrNotSupported, p.keyID, p.nonce)
}

func (p *encryptingProvider) Close() error {
	p.closes++
	if p.encryptErr = p.claim(); p.encryptErr == nil {
		p.ciphertext = p.gcm.Seal(nil, p.nonce, []byte("late"), nil)
	}
	return nil
}

// requireRefused asserts that the encryption at Close was refused because the
// attached store could not record its nonce.
func (p *encryptingProvider) requireRefused(t *testing.T) {
	t.Helper()
	require.Equal(t, 1, p.closes, "the provider closes once")
	require.Error(t, p.encryptErr, "a nonce the store cannot record must not be used")
	require.NotErrorIs(t, p.encryptErr, aead.ErrNonceReuse)
	require.NotErrorIs(t, p.encryptErr, aead.ErrNonceTrackerFull)
	require.Empty(t, p.ciphertext)
}

// withEncryptingProvider registers p as the PKCS#11 provider where
// openPreNodePKCS11Backend does, before the node is built.
func withEncryptingProvider(p *encryptingProvider) Option {
	return func(s *Server) {
		s.nodeOptionsObserver = func([]qrdbserver.ServerOption, []qrdbnode.NodeOption) {
			s.keyProviders[string(xkms.BackendPKCS11)] = p
		}
	}
}

// countingNonceStore is the store of a later server. It accepts every claim.
type countingNonceStore struct{ claims int }

func (c *countingNonceStore) ClaimNonce(context.Context, []byte) (bool, error) {
	c.claims++
	return true, nil
}

// claimTwice claims one fresh pair twice and has the guard forget it in
// between, so only an attached store can refuse the second claim.
func claimTwice(t *testing.T) (first, second error) {
	t.Helper()
	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)
	nonce := []byte("twelve bytes")
	first = guard.UseContext(t.Context(), key, nonce)
	guard.Reset()
	second = guard.UseContext(t.Context(), key, nonce)
	return first, second
}

// requireNonceStoreDetached asserts that no store is left on the guard: a
// closed one would fail the first claim, an open one refuse the second.
func requireNonceStoreDetached(t *testing.T) {
	t.Helper()
	first, second := claimTwice(t)
	require.NoError(t, first, "the guard still has the store of a stopped server")
	require.NoError(t, second, "the guard still has a store")
}

// resetNonceTracking isolates a test from the process-wide service and guard.
func resetNonceTracking(t *testing.T) {
	t.Helper()
	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	t.Cleanup(func() { guard.SetPersistentStore(nil) })
}

// TestShutdown_TracksNoncesUntilTheProviderCloses covers a normal shutdown.
// A key that encrypts before the node closes has its nonce recorded, one that
// encrypts after it is refused, and the store is detached at the end.
func TestShutdown_TracksNoncesUntilTheProviderCloses(t *testing.T) {
	resetNonceTracking(t)
	token := newEncryptingProvider(t)
	srv, err := newServerWithCleanup(t, qrdbBarrierConfig(t), withEncryptingProvider(token))
	require.NoError(t, err)
	first, second := claimTwice(t)
	require.NoError(t, first)
	require.ErrorIs(t, second, aead.ErrNonceReuse, "a running server has its store attached")

	// Every provider but the PKCS#11 one closes before the node.
	early := newEncryptingProvider(t)
	early.keyID += "/early"
	var replayErr error
	srv.keyProviders["early"] = &replayingProvider{encryptingProvider: early, replayErr: &replayErr}

	require.NoError(t, srv.Shutdown())
	require.NoError(t, early.encryptErr)
	require.NotEmpty(t, early.ciphertext)
	require.ErrorIs(t, replayErr, aead.ErrNonceReuse, "the nonce is in the durable record")
	token.requireRefused(t)
	requireNonceStoreDetached(t)
}

// replayingProvider encrypts at Close, then claims the same nonce again once
// the guard's own memory of it is gone.
type replayingProvider struct {
	*encryptingProvider
	replayErr *error
}

func (p *replayingProvider) Close() error {
	if err := p.encryptingProvider.Close(); err != nil {
		return err
	}
	guard, err := aead.SharedAEADNonceGuard()
	if err != nil {
		return err
	}
	guard.Reset()
	*p.replayErr = p.claim()
	return nil
}

// TestShutdown_TimeLimitDetachesTheNonceStore covers a shutdown that gives up
// waiting for a goroutine: the order and the detach are the same.
func TestShutdown_TimeLimitDetachesTheNonceStore(t *testing.T) {
	resetNonceTracking(t)
	token := newEncryptingProvider(t)
	srv, err := newServerWithCleanup(t, qrdbBarrierConfig(t), withEncryptingProvider(token))
	require.NoError(t, err)
	srv.shutdownLimit = 50 * time.Millisecond
	srv.wg.Add(1)
	defer srv.wg.Done()

	require.ErrorIs(t, srv.Shutdown(), ErrShutdownIncomplete)
	token.requireRefused(t)
	requireNonceStoreDetached(t)
}

// TestNew_LateFailureDetachesTheNonceStore covers a New that fails after it
// attached the store: the caller gets no server to shut down.
func TestNew_LateFailureDetachesTheNonceStore(t *testing.T) {
	resetNonceTracking(t)
	cfg := qrdbBarrierConfig(t)
	cfg.Invite = &config.InviteConfig{DefaultTTL: "not-a-duration"}
	token := newEncryptingProvider(t)

	srv, err := newServerWithCleanup(t, cfg, withEncryptingProvider(token))
	require.Nil(t, srv)
	var parseErr *InviteConfigParseError
	require.ErrorAs(t, err, &parseErr)
	token.requireRefused(t)
	requireNonceStoreDetached(t)
}

// TestShutdown_SecondCallLeavesTheNextNonceStore covers a second shutdown:
// the store is detached once, so the one a later server attached stays.
func TestShutdown_SecondCallLeavesTheNextNonceStore(t *testing.T) {
	resetNonceTracking(t)
	srv, err := newServerWithCleanup(t, qrdbBarrierConfig(t))
	require.NoError(t, err)
	require.NoError(t, srv.Shutdown())
	requireNonceStoreDetached(t)

	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	next := &countingNonceStore{}
	guard.SetPersistentStore(next)

	require.NoError(t, srv.Shutdown())
	srv.closeBackends()
	first, second := claimTwice(t)
	require.NoError(t, first)
	require.NoError(t, second)
	assert.Equal(t, 2, next.claims, "the next server's store is still attached")
}
