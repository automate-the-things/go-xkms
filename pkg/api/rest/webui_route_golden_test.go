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

package rest

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

// The web UI route golden is the public-surface-stability guard for the
// routes the embedded web UI adds to the REST server (docs/SPEC.md row
// public-surface-stability). The UI is mounted outside Routes(), so the REST
// route golden does not see it: this golden lists every route a server with
// the UI enabled (default prefix, RedirectRoot set) serves beyond the same
// server with the UI off. A UI route removed or moved fails the build; one
// added fails until the golden lists it. Regenerate with
//
//	go test ./pkg/api/rest -run TestRESTRoutes_WebUIMountMatchesGolden -update-webui-routes
var updateWebUIRoutes = flag.Bool("update-webui-routes", false, "rewrite testdata/webui-routes.golden from the mounted web UI")

const webUIRoutesGolden = "testdata/webui-routes.golden"

const webUIRoutesGoldenHeader = `# Web UI routes of the xkms REST server (pkg/api/rest, mounted through
# pkg/webui), UIOptions{Enabled: true, RedirectRoot: true} with the default
# path prefix. One line per route: METHOD PATH. Guarded by
# webui_route_golden_test.go (docs/SPEC.md row public-surface-stability).
# Regenerate with -update-webui-routes; from the version 1 release-candidate
# freeze a removed or changed line is an incompatible change and is refused.
`

// servedRoutes lists every METHOD PATH the server's router serves.
func servedRoutes(t *testing.T, s *Server) map[string]bool {
	t.Helper()
	mux, ok := s.server.Handler.(*chi.Mux)
	require.True(t, ok, "the REST server's handler is %T, want *chi.Mux", s.server.Handler)
	routes := map[string]bool{}
	err := chi.Walk(mux, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes[method+" "+route] = true
		return nil
	})
	require.NoError(t, err, "walk the REST router")
	return routes
}

// webUIRouteSurface is the sorted list of routes in withUI and not in without.
func webUIRouteSurface(withUI, without map[string]bool) []string {
	var lines []string
	for r := range withUI {
		if !without[r] {
			lines = append(lines, r)
		}
	}
	sort.Strings(lines)
	return lines
}

func mountedWebUIRoutes(t *testing.T) []string {
	t.Helper()
	with := servedRoutes(t, newUITestServer(t, &UIOptions{Enabled: true, Assets: uiTestAssets(), RedirectRoot: true}))
	without := servedRoutes(t, newUITestServer(t, &UIOptions{Enabled: false, Assets: uiTestAssets()}))
	return webUIRouteSurface(with, without)
}

func TestRESTRoutes_WebUIMountMatchesGolden(t *testing.T) {
	got := mountedWebUIRoutes(t)
	require.NotEmpty(t, got, "the enabled web UI must add routes to the REST server")

	if *updateWebUIRoutes {
		require.NoError(t, os.MkdirAll(filepath.Dir(webUIRoutesGolden), 0o755))
		body := webUIRoutesGoldenHeader + strings.Join(got, "\n") + "\n"
		require.NoError(t, os.WriteFile(webUIRoutesGolden, []byte(body), 0o644))
	}

	golden, err := readRouteGolden(webUIRoutesGolden)
	require.NoError(t, err)
	removed, added := diffRouteSurface(golden, got)
	require.Empty(t, removed,
		"web UI routes removed or changed against %s: an incompatible change of the public REST surface "+
			"(docs/SPEC.md row public-surface-stability); before the release-candidate freeze regenerate with -update-webui-routes",
		webUIRoutesGolden)
	require.Empty(t, added,
		"web UI routes added without a line in %s: list them (regenerate with -update-webui-routes)", webUIRoutesGolden)
}

// TestRESTRoutes_WebUIGoldenGuardRefuses drives the guard against a moved UI
// prefix and a dropped root redirect: each must show as a removed golden line.
func TestRESTRoutes_WebUIGoldenGuardRefuses(t *testing.T) {
	golden, err := readRouteGolden(webUIRoutesGolden)
	require.NoError(t, err)
	without := servedRoutes(t, newUITestServer(t, &UIOptions{Enabled: false, Assets: uiTestAssets()}))

	cases := map[string]*UIOptions{
		"moved prefix":     {Enabled: true, Assets: uiTestAssets(), RedirectRoot: true, PathPrefix: "/console/"},
		"no root redirect": {Enabled: true, Assets: uiTestAssets()},
	}
	for name, ui := range cases {
		t.Run(name, func(t *testing.T) {
			got := webUIRouteSurface(servedRoutes(t, newUITestServer(t, ui)), without)
			removed, _ := diffRouteSurface(golden, got)
			require.NotEmpty(t, removed, "%s: the web UI golden guard reported no removed route", name)
		})
	}

	t.Run("served routes answer", func(t *testing.T) {
		s := newUITestServer(t, &UIOptions{Enabled: true, Assets: uiTestAssets(), RedirectRoot: true})
		for _, line := range golden {
			method, path, ok := strings.Cut(line, " ")
			require.True(t, ok, "golden line %q", line)
			if method != http.MethodGet {
				continue
			}
			path = strings.ReplaceAll(path, "*", "index.html")
			w := doUIRequest(t, s, path)
			require.Contains(t, []int{http.StatusOK, http.StatusFound}, w.Code,
				fmt.Sprintf("GET %s (golden line %q)", path, line))
		}
	})
}
