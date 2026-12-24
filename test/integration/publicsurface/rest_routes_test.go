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

//go:build integration && publicsurface

// Package publicsurface drives the public-surface-stability guards
// (docs/SPEC.md row public-surface-stability) against a running xkmsd: the
// REST route golden must describe the surface the server actually serves.
package publicsurface

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// restRoutesGolden is the REST route golden of pkg/api/rest, relative to
// this package.
var restRoutesGolden = filepath.Join("..", "..", "..", "pkg", "api", "rest", "testdata", "rest-routes.golden")

// goldenRoute is one route line of the golden.
type goldenRoute struct {
	method, path, line string
}

func readGolden(t *testing.T) []goldenRoute {
	t.Helper()
	f, err := os.Open(restRoutesGolden)
	require.NoError(t, err, "open the REST route golden")
	defer func() { _ = f.Close() }()
	var routes []goldenRoute
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		require.GreaterOrEqual(t, len(fields), 3, "golden line %q", line)
		routes = append(routes, goldenRoute{method: fields[0], path: fields[1], line: line})
	}
	require.NoError(t, sc.Err(), "read the REST route golden")
	require.NotEmpty(t, routes, "the REST route golden lists no route")
	return routes
}

func startServer(t *testing.T) (*xkmsdtest.Server, *http.Client) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	require.NoError(t, err)
	work := t.TempDir()
	bin := filepath.Join(work, "xkmsd")
	require.NoError(t, xkmsdtest.Build(root, "codec_cbor codec_json codec_msgpack", bin, "./cmd/xkmsd"))

	server, err := xkmsdtest.Start(bin, filepath.Join(work, "server"))
	require.NoError(t, err, "start xkmsd")
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("xkmsd log tail:\n" + server.LogTail(60))
		}
		if err := server.Close(); err != nil {
			t.Errorf("stop xkmsd: %v", err)
		}
	})
	client, err := server.HTTPClient(server.AdminCert, server.AdminKey)
	require.NoError(t, err, "admin mTLS client")
	return server, client
}

// probe sends a GET to path and returns the status. Only GET is sent: it
// never changes the server's state, so every listed GET route can be
// probed in one run.
func probe(t *testing.T, client *http.Client, base, path string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err, "GET %s", path)
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode
}

// TestRESTRouteGolden_ServedByXkmsd checks every GET route of the golden
// with no path parameter is mounted on a running xkmsd: the server answers
// it with neither 404 nor 405, whatever the handler then decides. A path the
// golden does not list is answered 404, so the probe can tell the two apart.
func TestRESTRouteGolden_ServedByXkmsd(t *testing.T) {
	routes := readGolden(t)
	server, client := startServer(t)

	require.Equal(t, http.StatusNotFound, probe(t, client, server.URL, "/api/v1/no-such-public-surface"),
		"a path the golden does not list must be answered 404, or the probe below proves nothing")

	probed := 0
	var missing []string
	for _, r := range routes {
		if r.method != http.MethodGet || strings.Contains(r.path, "{") {
			continue
		}
		probed++
		switch status := probe(t, client, server.URL, r.path); status {
		case http.StatusNotFound, http.StatusMethodNotAllowed:
			missing = append(missing, fmt.Sprintf("%s (status %d)", r.line, status))
		}
	}
	require.NotZero(t, probed, "the golden lists no GET route without a path parameter")
	require.Empty(t, missing, "routes listed in %s that xkmsd does not serve", restRoutesGolden)
}
