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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestUnifiedAPIServer_ParallelTLSWrites sends generate, encrypt and rotate
// requests in parallel through the unified listener: over HTTP/1.1 and HTTP/2,
// on kept and on fresh connections, while other clients drop their connections
// in the middle of a request. Every request that is not dropped must be
// answered; none may end in a TLS error (#4159).
func TestUnifiedAPIServer_ParallelTLSWrites(t *testing.T) {
	tempDir := t.TempDir()
	ports := reserveLoopbackPorts(t, 4)
	certFile, keyFile, caFile := createTestTLSFiles(t)

	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: ports.port(0),
			GRPCPort: ports.port(1),
			QUICPort: ports.port(2),
			MCPPort:  ports.port(3),
		},
		Protocols: config.ProtocolsConfig{REST: true},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		TLS:       config.TLSConfig{Enabled: true, CertFile: certFile, KeyFile: keyFile, CAFile: caFile},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Path: tempDir},
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(tempDir, "software")},
		},
		CA: &ca.MultiIdentityCAConfig{
			DefaultValidityDays: 365,
			Identity: []ca.Identity{{
				IsRoot:  true,
				Valid:   1,
				Subject: ca.Subject{CommonName: "Parallel TLS Root CA", Organization: "Test Org", Country: "US"},
				Keys: []*types.KeyConfig{
					{KeyAlgorithm: types.AlgorithmECDSA, ECCConfig: &types.ECCConfig{Curve: types.CurveP256}},
				},
			}},
		},
	}
	base := fmt.Sprintf("https://localhost:%d", ports.port(0))
	ports.Release(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Shutdown() })

	caPEM, err := os.ReadFile(caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	session := mintTestSessionJWT(t, server)

	newClient := func(h2, fresh bool) *http.Client {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(!h2)
		protocols.SetHTTP2(h2)
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			Protocols:         protocols,
			DisableKeepAlives: fresh,
		}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr}
	}
	post := func(ctx context.Context, c *http.Client, path string, body any) (int, string, error) {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+session)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		answer, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(answer), err
	}

	probe := newClient(false, true)
	require.Eventually(t, func() bool {
		resp, err := probe.Get(base + "/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 30*time.Second, 100*time.Millisecond, "the unified server never became reachable")

	const workers, rounds = 3, 3
	var wg, droppers sync.WaitGroup
	var sent, dropped atomic.Int32
	for _, h2 := range []bool{false, true} {
		for _, fresh := range []bool{false, true} {
			form := fmt.Sprintf("h2-%t-fresh-%t", h2, fresh)
			client := newClient(h2, fresh)
			for worker := range workers {
				wg.Go(func() {
					keyID := fmt.Sprintf("tls-%s-%d", form, worker)
					key := "/api/v1/keys/" + keyID
					send := func(path string, body any) bool {
						sent.Add(1)
						status, answer, err := post(t.Context(), client, path, body)
						return assert.NoError(t, err, "%s %s", form, path) &&
							assert.Less(t, status, http.StatusMultipleChoices, "%s %s: %s", form, path, answer)
					}
					if !send("/api/v1/keys", map[string]any{
						"key_id": keyID, "backend": "software", "key_type": "symmetric", "algorithm": "aes-256-gcm",
					}) {
						return
					}
					for range rounds {
						send(key+"/encrypt", map[string]any{"backend": "software", "plaintext": []byte("parallel")})
						send(key+"/rotate?backend=software", nil)
					}
				})
			}
		}
	}

	// Clients that go away in the middle of a request, for as long as the
	// others work.
	stopDropping := make(chan struct{})
	for _, h2 := range []bool{false, true} {
		client := newClient(h2, true)
		droppers.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stopDropping:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Duration(5+i%20)*time.Millisecond)
				if _, _, err := post(ctx, client, "/api/v1/keys/tls-absent/encrypt",
					map[string]any{"backend": "software", "plaintext": []byte("dropped")}); err != nil {
					dropped.Add(1)
				}
				cancel()
			}
		})
	}
	wg.Wait()
	close(stopDropping)
	droppers.Wait()

	t.Logf("%d requests sent, %d more dropped by their client", sent.Load(), dropped.Load())
	assert.Positive(t, dropped.Load(), "no connection was dropped in the middle of a request")
}
