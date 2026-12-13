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

package gui

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/gui/events"
)

// caSubject returns the subject of the CA the CAService currently reaches.
func caSubject(t *testing.T, a *App) string {
	t.Helper()
	info, err := a.caService.GetCAInfo()
	require.NoError(t, err)
	return info.Subject
}

// SPEC row ca (#2627): a server that connects while the local CA opens keeps
// the CAService. The connection service reports no client here, which is the
// window in which the local CA used to overwrite the server binding.
func TestPublishLocalCA_ServerConnectedFirstWins(t *testing.T) {
	a := newConnectionWiringApp()
	require.Nil(t, a.connectionService.GetClient())

	a.applyConnectionEvent(events.EventServerConnected, caClient{})
	a.publishLocalCA(localCAClient{})
	assert.Equal(t, "CN=Remote CA", caSubject(t, a), "a connected server wins over a later local CA")

	a.applyConnectionEvent(events.EventServerDisconnected, nil)
	assert.Equal(t, "CN=Local CA", caSubject(t, a), "the disconnect falls back to the published local CA")
}

// The connect transition issued while publication holds the selection lock
// runs after it, so the server binding is the last one whatever the
// scheduler does.
func TestPublishLocalCA_ConnectDuringPublicationWins(t *testing.T) {
	a := newConnectionWiringApp()
	entered := make(chan struct{})
	release := make(chan struct{})
	a.caSelectionHook = func() {
		close(entered)
		<-release
	}

	published := make(chan struct{})
	go func() {
		defer close(published)
		a.publishLocalCA(localCAClient{})
	}()
	<-entered

	connected := make(chan struct{})
	go func() {
		defer close(connected)
		a.applyConnectionEvent(events.EventServerConnected, caClient{})
	}()
	close(release)
	<-published
	<-connected

	assert.Equal(t, "CN=Remote CA", caSubject(t, a), "the connected server wins")

	a.applyConnectionEvent(events.EventServerError, nil)
	assert.Equal(t, "CN=Local CA", caSubject(t, a), "the disconnect reads the published local CA")
}

// A disconnect concurrent with publication reads the local CA client under
// the same lock (run with -race), and ends with the local CA bound.
func TestPublishLocalCA_DisconnectDuringPublication(t *testing.T) {
	a := newConnectionWiringApp()
	a.applyConnectionEvent(events.EventServerConnected, caClient{})
	entered := make(chan struct{})
	release := make(chan struct{})
	a.caSelectionHook = func() {
		close(entered)
		<-release
	}

	published := make(chan struct{})
	go func() {
		defer close(published)
		a.publishLocalCA(localCAClient{})
	}()
	<-entered

	disconnected := make(chan struct{})
	go func() {
		defer close(disconnected)
		a.applyConnectionEvent(events.EventServerDisconnected, nil)
	}()
	close(release)
	<-published
	<-disconnected

	assert.Equal(t, "CN=Local CA", caSubject(t, a), "with the server gone the local CA serves")
}

// Before the local CA is published a disconnect leaves no CA bound.
func TestSelectCA_DisconnectWithoutLocalCA(t *testing.T) {
	a := newConnectionWiringApp()
	a.applyConnectionEvent(events.EventServerConnected, caClient{})
	a.applyConnectionEvent(events.EventServerDisconnected, nil)
	_, err := a.caService.GetCAInfo()
	assert.Error(t, err, "no local CA, no server: no CA")
}
