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
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/pinselect"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// countedProvider is a key provider that counts its closes, each of which
// takes closeTime.
type countedProvider struct {
	types.KeyProvider
	closes    atomic.Int32
	closeTime time.Duration
}

func (p *countedProvider) Close() error {
	p.closes.Add(1)
	time.Sleep(p.closeTime)
	return nil
}

// countedKeystore is a keystore over provider that counts its own closes and
// leaves the provider open.
type countedKeystore struct {
	xkms.Backend
	provider types.KeyProvider
	closes   atomic.Int32
}

func (k *countedKeystore) KeyProvider() types.KeyProvider { return k.provider }

func (k *countedKeystore) Close() error {
	k.closes.Add(1)
	return nil
}

// TestShutdown_KeyProvidersChangeMeanwhile proves a shutdown closes each key
// provider once while phones connect and disconnect, and that none stays
// registered. Under -race it also proves the registry is never read without
// the lock.
func TestShutdown_KeyProvidersChangeMeanwhile(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	s.shutdownCh = make(chan struct{})
	// The registry changes while the shutdown closes this provider.
	static := &countedProvider{closeTime: 20 * time.Millisecond}
	s.keyProviders = map[string]types.KeyProvider{"software": static}
	s.backends = map[string]xkms.Backend{"vault": &countedKeystore{provider: &countedProvider{}}}

	var phones []*countedProvider
	started, stop, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; ; i++ {
			phone := &countedProvider{}
			phones = append(phones, phone)
			s.mu.Lock()
			s.keyProviders["phone"] = phone
			s.mu.Unlock()
			assert.NoError(t, s.UnregisterPhoneBackend())
			if i == 0 {
				close(started)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	<-started
	require.NoError(t, s.Shutdown())
	close(stop)
	<-stopped

	assert.Equal(t, int32(1), static.closes.Load())
	for _, phone := range phones {
		require.Equal(t, int32(1), phone.closes.Load())
	}
	assert.Empty(t, s.keyProviders)
}

// TestShutdown_FindsTheHeldTPMByItsKeystore proves a shutdown leaves the
// keystore over the held TPM open for the node, whatever the registry of key
// providers holds under its name by then.
func TestShutdown_FindsTheHeldTPMByItsKeystore(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	s.shutdownCh = make(chan struct{})
	tpm := &tpm2backend.Backend{}
	s.heldTPM.hold(tpm)
	held := &countedKeystore{provider: tpm}
	other := &countedKeystore{provider: &countedProvider{}}
	s.keyProviders = map[string]types.KeyProvider{}
	s.backends = map[string]xkms.Backend{"tpm2": held, "software": other}

	require.NoError(t, s.Shutdown())
	assert.Zero(t, held.closes.Load(), "the node can still read over the held TPM")
	assert.Equal(t, int32(1), other.closes.Load())
}

// TestShutdown_RefusesALateKeyProvider proves that neither a phone nor the
// PKCS#11 token registers once a shutdown has begun: nothing would close it.
func TestShutdown_RefusesALateKeyProvider(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	s.shutdownCh = make(chan struct{})
	s.keyProviders = map[string]types.KeyProvider{}
	token := &countedProvider{}
	s.pkcs11PINOpener = func([]byte) (types.KeyProvider, error) { return token, nil }
	s.backendPIN = pinselect.NewBackendPIN(pinselect.BackendPINManual, nil)
	require.NoError(t, s.Shutdown())

	require.ErrorIs(t, s.RegisterPhoneBackend(&mockPhoneSender{}), ErrServerShutdown)
	require.ErrorIs(t, s.UnsealBackendPIN(context.Background(), []byte("123456")), ErrServerShutdown)
	assert.Equal(t, int32(1), token.closes.Load())
	assert.Empty(t, s.keyProviders)
}
