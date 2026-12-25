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

package hostnode_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	xkmsserver "github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/sdk/go/hostnode"
)

const (
	sealedPassphrase  = "host-node-barrier-passphrase"
	sealedStepTimeout = 2 * time.Minute
)

// provisionBarrier sets the passphrase of a new store's barrier the way
// `xkmsd init` does. It goes around the SDK because hostnode has no ceremony
// yet: a node never initialised refuses the barrier verb initialize.
func provisionBarrier(t *testing.T, settings *hostnode.Settings) {
	t.Helper()
	ctx := context.Background()
	registry, err := xkmsserver.NewNodeFactorRegistry()
	require.NoError(t, err)
	node, _, err := embeddednode.OpenEmbeddedNode(ctx, embeddednode.EmbeddedNodeOptions{
		Config:         settings,
		Logger:         slog.New(slog.DiscardHandler),
		FactorRegistry: registry,
	})
	require.NoError(t, err)
	creds, err := seal.CredentialsFor(ctx, []byte(sealedPassphrase))
	require.NoError(t, err)
	unsealErr := node.Unseal(ctx, creds)
	require.NoError(t, node.Close())
	require.NoError(t, unsealErr)
}

// startResult is what hostnode.Start returned.
type startResult struct {
	node *hostnode.Node
	err  error
}

// startSealed starts a node whose barrier waits for an operator, calls the
// host's route while the node is sealed, unseals the barrier over REST, and
// returns the node Start gives once the barrier is open.
func startSealed(t *testing.T, settings *hostnode.Settings) *hostnode.Node {
	t.Helper()
	bootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan startResult, 1)
	go func() {
		hn, err := hostnode.Start(hostnode.Config{
			Config:      settings,
			Modules:     []qrdbserver.ServiceModule{hostModule{}},
			BootContext: bootCtx,
		})
		started <- startResult{node: hn, err: err}
	}()

	base := "https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(settings.Server.RESTPort))
	client := sealedWindowClient(t, settings, base, started)
	defer client.CloseIdleConnections()

	code, body := call(t, client, http.MethodGet, base+hostModulePath, nil)
	assert.Equal(t, http.StatusServiceUnavailable, code, "a host route must be refused while the node is sealed: %s", body)
	assert.NotContains(t, body, hostModuleBody)

	secret, err := json.Marshal(map[string][]byte{"secret": []byte(sealedPassphrase)})
	require.NoError(t, err)
	code, body = call(t, client, http.MethodPost, base+"/v1/barrier/unseal", secret)
	require.Equal(t, http.StatusNoContent, code, body)

	select {
	case r := <-started:
		require.NoError(t, r.err)
		return r.node
	case <-time.After(sealedStepTimeout):
		cancel()
		t.Fatal("Start did not return after the unseal")
		return nil
	}
}

// sealedWindowClient waits until the sealed node reports a sealed barrier and
// returns a client that trusts only the certificate the node made for itself.
func sealedWindowClient(t *testing.T, settings *hostnode.Settings, base string, started <-chan startResult) *http.Client {
	t.Helper()
	certFile := filepath.Join(settings.Datastore.Path, "unified-tls", "cert.pem")
	var last string
	deadline := time.Now().Add(sealedStepTimeout)
	for time.Now().Before(deadline) {
		select {
		case r := <-started:
			t.Fatalf("Start returned while the barrier was sealed: %v", r.err)
		case <-time.After(50 * time.Millisecond):
		}
		certPEM, err := os.ReadFile(certFile) //nolint:gosec // test-owned temp dir
		if err != nil {
			last = err.Error()
			continue
		}
		roots := x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(certPEM))
		client := &http.Client{
			Timeout: sealedStepTimeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12},
			},
		}
		resp, err := client.Get(base + "/v1/barrier/status")
		if err != nil {
			client.CloseIdleConnections()
			last = err.Error()
			continue
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		var state struct {
			Sealed bool `json:"sealed"`
		}
		if resp.StatusCode == http.StatusOK && json.Unmarshal(raw, &state) == nil && state.Sealed {
			return client
		}
		client.CloseIdleConnections()
		last = resp.Status + " " + string(raw)
	}
	t.Fatalf("the sealed node never reported a sealed barrier: %s", last)
	return nil
}

// call sends one request and returns the status and the body.
func call(t *testing.T, client *http.Client, method, url string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}

// TestStart_SealedNodeKeepsItsCAOverARestart starts a passphrase-sealed node
// with hostnode.Start, twice on the same store. While sealed, the host's
// route is refused; once open it answers on a certificate the node's CA
// issued. The restart loads the CA the first start made.
func TestStart_SealedNodeKeepsItsCAOverARestart(t *testing.T) {
	settings := hostSettings(t, t.TempDir())
	settings.Barrier.Strategy = "passphrase"

	provisionBarrier(t, settings)

	var firstCA []byte
	for range 2 {
		hn := startSealed(t, settings)
		stopped := false
		t.Cleanup(func() {
			if !stopped {
				_ = hn.Server.Shutdown()
			}
		})
		assert.False(t, hn.Node.IsSealed())

		root, err := hn.CA.CACertificate()
		require.NoError(t, err)
		if firstCA == nil {
			firstCA = root.Raw
		}
		assert.Equal(t, firstCA, root.Raw, "the restart must load the CA the first start made")

		roots, err := hn.CA.CABundleCertPool()
		require.NoError(t, err)
		code, body := getHostRoute(t, settings.Server.RESTPort, roots)
		assert.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, hostModuleBody, body)

		stopped = true
		require.NoError(t, hn.Server.Shutdown())
	}
}
