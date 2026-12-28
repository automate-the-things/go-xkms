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

package main

import (
	"bufio"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	clustercasdk "github.com/jeremyhahn/go-xkms/sdk/go/clusterca"
)

// The xkmsd route golden is the public-surface-stability guard for the routes
// xkmsd mounts beside the REST API (docs/SPEC.md row
// public-surface-stability; docs/release/compatibility.md, the xkmsd routes
// row): the ACME server's routes under the default directory path, the
// cluster CA secret-delivery endpoint on the ACME router, and the admin
// module's routes on the unified listener (the ACME admin plane /admin/...
// and the admin web UI). Each is listed with its method, path and, for the
// admin module, the permission the listener demands. A route removed,
// renamed or re-authorized fails the build; a route added fails until the
// golden lists it. Regenerate with
//
//	go test ./cmd/xkmsd -run TestXkmsdRoutes_MatchGolden -update-xkmsd-routes
//
// and review the diff: before the version 1 release-candidate freeze any
// change may land; from the freeze only added lines may.
var updateXkmsdRoutes = flag.Bool("update-xkmsd-routes", false, "rewrite testdata/xkmsd-routes.golden from the routes xkmsd mounts")

const xkmsdRoutesGolden = "testdata/xkmsd-routes.golden"

const xkmsdRoutesGoldenHeader = `# Routes xkmsd mounts beside the REST API (cmd/xkmsd).
# One line per route: <mount> METHOD PATH [public|perm=<permission>], where
# <mount> is acme (the ACME router, default directory path /acme, with the
# cluster CA secret-delivery endpoint) or admin (the admin module on the
# unified listener). Guarded by route_surface_golden_test.go (docs/SPEC.md row
# public-surface-stability). Regenerate with -update-xkmsd-routes; from the
# version 1 release-candidate freeze a removed or changed line is an
# incompatible change and is refused.
`

// acmeRouteLines walks router and returns one "acme METHOD PATH" line per
// method of each route; a route without a method matcher is "ANY".
func acmeRouteLines(t *testing.T, router http.Handler) []string {
	t.Helper()
	r, ok := router.(*mux.Router)
	require.True(t, ok, "buildACMERouter must return a *mux.Router")
	var lines []string
	err := r.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil {
			return nil // a matcher-only route (middleware) has no path
		}
		methods, err := route.GetMethods()
		if err != nil || len(methods) == 0 {
			methods = []string{"ANY"}
		}
		for _, m := range methods {
			lines = append(lines, fmt.Sprintf("acme %s %s", m, path))
		}
		return nil
	})
	require.NoError(t, err, "walk the ACME router")
	return lines
}

// adminRouteLines registers the admin module on a capturing registrar and
// returns one "admin METHOD PATH public|perm=<permission>" line per route.
func adminRouteLines(t *testing.T) []string {
	t.Helper()
	m, err := newAdminModule()
	require.NoError(t, err)
	reg, recs := newCaptureModuleRegistrar()
	m.RegisterHTTP(reg)
	lines := make([]string, 0, len(*recs))
	for _, r := range *recs {
		auth := "public"
		if !r.public {
			auth = fmt.Sprintf("perm=%v", r.perm)
		}
		lines = append(lines, fmt.Sprintf("admin %s %s %s", r.method, r.pattern, auth))
	}
	return lines
}

// xkmsdRouteSurface returns the sorted, de-duplicated golden lines of the
// routes xkmsd mounts beside the REST API.
func xkmsdRouteSurface(t *testing.T) []string {
	t.Helper()
	// The composition startACMEServer serves, with a secret-delivery service
	// configured (the tpm-kek strategy), so the golden holds every route the
	// ACME listener can carry.
	router := composeACMEHTTPRouter(&stubRestService{}, "/acme", nil, nil,
		func(http.ResponseWriter, *http.Request) {}, slog.New(slog.DiscardHandler))
	return sortedUnique(append(acmeRouteLines(t, router), adminRouteLines(t)...))
}

func sortedUnique(lines []string) []string {
	seen := make(map[string]bool, len(lines))
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

// readXkmsdRouteGolden returns the route lines of the golden at path,
// comments and blank lines skipped.
func readXkmsdRouteGolden(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open xkmsd route golden %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read xkmsd route golden %s: %w", path, err)
	}
	return lines, nil
}

// diffXkmsdRoutes returns the golden lines missing from got (removed or
// changed routes: incompatible) and the lines of got the golden lacks.
func diffXkmsdRoutes(golden, got []string) (removed, added []string) {
	in := func(lines []string) map[string]bool {
		m := make(map[string]bool, len(lines))
		for _, l := range lines {
			m[l] = true
		}
		return m
	}
	g, c := in(golden), in(got)
	for _, l := range golden {
		if !c[l] {
			removed = append(removed, l)
		}
	}
	for _, l := range got {
		if !g[l] {
			added = append(added, l)
		}
	}
	return removed, added
}

func TestXkmsdRoutes_MatchGolden(t *testing.T) {
	got := xkmsdRouteSurface(t)
	if *updateXkmsdRoutes {
		require.NoError(t, os.MkdirAll(filepath.Dir(xkmsdRoutesGolden), 0o755))
		body := xkmsdRoutesGoldenHeader + strings.Join(got, "\n") + "\n"
		require.NoError(t, os.WriteFile(xkmsdRoutesGolden, []byte(body), 0o644))
	}
	golden, err := readXkmsdRouteGolden(xkmsdRoutesGolden)
	require.NoError(t, err)
	removed, added := diffXkmsdRoutes(golden, got)
	require.Empty(t, removed,
		"xkmsd routes removed or changed against %s: an incompatible change of a public surface "+
			"(docs/SPEC.md row public-surface-stability); before the release-candidate freeze regenerate the golden with -update-xkmsd-routes",
		xkmsdRoutesGolden)
	require.Empty(t, added,
		"xkmsd routes added without a line in %s: list them (regenerate with -update-xkmsd-routes)", xkmsdRoutesGolden)
}

// TestXkmsdRoutes_GoldenCoversEveryMount holds the golden to each mount the
// compatibility inventory names: ACME, the secret delivery, the admin plane
// and the admin web UI. A golden that lost a whole mount fails here.
func TestXkmsdRoutes_GoldenCoversEveryMount(t *testing.T) {
	golden, err := readXkmsdRouteGolden(xkmsdRoutesGolden)
	require.NoError(t, err)
	joined := "\n" + strings.Join(golden, "\n") + "\n"
	for _, want := range []string{
		"\nacme GET /acme/directory\n",
		"\nacme POST /acme/new-order\n",
		"\nacme POST /api/v1/cluster/secret\n",
		"\nadmin GET /admin/status perm=",
		"\nadmin GET " + adminUIPrefix + "/* public\n",
	} {
		require.Contains(t, joined, want, "the xkmsd route golden lacks %q", strings.TrimSpace(want))
	}
}

// TestXkmsdRoutes_GoldenGuardRefuses proves the guard fails on each kind of
// change: a removed route, a re-authorized route and an added route.
func TestXkmsdRoutes_GoldenGuardRefuses(t *testing.T) {
	golden := xkmsdRouteSurface(t)
	require.Greater(t, len(golden), 2)

	t.Run("removed route", func(t *testing.T) {
		removed, added := diffXkmsdRoutes(golden, golden[1:])
		require.Equal(t, []string{golden[0]}, removed)
		require.Empty(t, added)
	})

	t.Run("re-authorized route", func(t *testing.T) {
		for i, l := range golden {
			if strings.HasPrefix(l, "admin ") && strings.Contains(l, " perm=") {
				changed := append([]string(nil), golden...)
				changed[i] = l[:strings.LastIndex(l, " perm=")] + " public"
				removed, added := diffXkmsdRoutes(golden, changed)
				require.Equal(t, []string{l}, removed)
				require.Equal(t, []string{changed[i]}, added)
				return
			}
		}
		t.Fatal("the admin module registers no permission route")
	})

	t.Run("added route", func(t *testing.T) {
		extra := "acme POST /acme/no-such-surface"
		removed, added := diffXkmsdRoutes(golden, append(append([]string(nil), golden...), extra))
		require.Empty(t, removed)
		require.Equal(t, []string{extra}, added)
	})

	t.Run("missing golden", func(t *testing.T) {
		_, err := readXkmsdRouteGolden(filepath.Join(t.TempDir(), "absent.golden"))
		require.Error(t, err)
	})

	t.Run("router that is not mux", func(t *testing.T) {
		require.False(t, mountClusterSecretDelivery(http.NewServeMux(), func(http.ResponseWriter, *http.Request) {}))
	})
}

// TestComposeACMEHTTPRouter_SecretDelivery holds the ACME listener's router
// to the secret-delivery mount: with a delivery handler configured POST
// SecretDeliveryPath reaches it; without one (barrier/hsm) the path is not
// routed.
func TestComposeACMEHTTPRouter_SecretDelivery(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	post := func(h http.Handler) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, clustercasdk.SecretDeliveryPath, strings.NewReader("{}")))
		return rec.Code
	}

	t.Run("delivery configured", func(t *testing.T) {
		called := false
		router := composeACMEHTTPRouter(&stubRestService{}, "/acme", nil, nil,
			func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(http.StatusTeapot) }, logger)
		require.Equal(t, http.StatusTeapot, post(router))
		require.True(t, called, "the secret-delivery handler must serve %s", clustercasdk.SecretDeliveryPath)
	})

	t.Run("wrong method keeps the bare answer", func(t *testing.T) {
		router := composeACMEHTTPRouter(&stubRestService{}, "/acme", nil, nil,
			func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }, logger)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, clustercasdk.SecretDeliveryPath, nil))
		require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		require.Empty(t, rec.Header(), "the endpoint is no ACME resource")
		require.Empty(t, rec.Body.String())
	})

	t.Run("no delivery", func(t *testing.T) {
		router := composeACMEHTTPRouter(&stubRestService{}, "/acme", nil, nil, nil, logger)
		require.Equal(t, http.StatusNotFound, post(router))
		require.NotContains(t, acmeRouteLines(t, router), "acme POST "+clustercasdk.SecretDeliveryPath)
	})
}
