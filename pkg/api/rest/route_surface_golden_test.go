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

package rest

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The REST route golden is the public-surface-stability guard for the REST
// surface (docs/SPEC.md row public-surface-stability): every route of
// Routes(), with its method, full path and authorization, is listed in
// testdata/rest-routes.golden. A route removed, renamed or re-authorized is an
// incompatible change and fails the build; a route added fails until the
// golden lists it. Regenerate the golden with
//
//	go test ./pkg/api/rest -run TestRESTRoutes_MatchGolden -update-rest-routes
//
// and review the diff: before the version 1 release-candidate freeze any
// change may land; from the freeze only added lines may.
var updateRESTRoutes = flag.Bool("update-rest-routes", false, "rewrite testdata/rest-routes.golden from Routes()")

const restRoutesGolden = "testdata/rest-routes.golden"

const restRoutesGoldenHeader = `# REST route surface of xkms (pkg/api/rest Routes()), version api/v1.
# One line per route: METHOD PATH auth=<kind> [perm=resource:action]
# [reach=<reach> cross=<permission>]. Guarded by route_surface_golden_test.go
# (docs/SPEC.md row public-surface-stability). Regenerate with
# -update-rest-routes; from the version 1 release-candidate freeze a removed
# or changed line is an incompatible change and is refused.
`

func routeAuthName(a RouteAuth) string {
	switch a {
	case RouteAuthPublic:
		return "public"
	case RouteAuthSession:
		return "session"
	case RouteAuthPermission:
		return "permission"
	case RouteAuthTenant:
		return "tenant"
	}
	return fmt.Sprintf("unknown(%d)", int(a))
}

func tenantReachName(r TenantReach) string {
	switch r {
	case TenantReachCross:
		return "cross"
	case TenantReachList:
		return "list"
	case TenantReachTarget:
		return "target"
	}
	return fmt.Sprintf("unknown(%d)", int(r))
}

// routeSurfaceLine renders one route as its golden line.
func routeSurfaceLine(spec RouteSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s auth=%s", spec.Method, spec.Pattern, routeAuthName(spec.Auth))
	if spec.Resource != "" || spec.Action != "" {
		fmt.Fprintf(&b, " perm=%s:%s", spec.Resource, spec.Action)
	}
	if spec.Auth == RouteAuthTenant {
		fmt.Fprintf(&b, " reach=%s cross=%v", tenantReachName(spec.Reach), spec.CrossPermission)
	}
	return b.String()
}

// routeSurface renders specs as sorted golden lines. Variants of one route
// (the same method, path and authorization behind different Enabled guards,
// see pkg/apimodule) are one surface and one line.
func routeSurface(specs []RouteSpec) []string {
	seen := make(map[string]bool, len(specs))
	lines := make([]string, 0, len(specs))
	for _, spec := range specs {
		line := routeSurfaceLine(spec)
		if seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return lines
}

// readRouteGolden returns the route lines of the golden at path, comments
// and blank lines skipped.
func readRouteGolden(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open REST route golden %s: %w", path, err)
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
		return nil, fmt.Errorf("read REST route golden %s: %w", path, err)
	}
	return lines, nil
}

// diffRouteSurface returns the golden lines missing from got (removed or
// changed routes: incompatible) and the lines of got the golden lacks
// (added routes).
func diffRouteSurface(golden, got []string) (removed, added []string) {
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

func TestRESTRoutes_MatchGolden(t *testing.T) {
	got := routeSurface(Routes())
	require.NotEmpty(t, got, "Routes() must list the REST surface")

	if *updateRESTRoutes {
		require.NoError(t, os.MkdirAll(filepath.Dir(restRoutesGolden), 0o755))
		body := restRoutesGoldenHeader + strings.Join(got, "\n") + "\n"
		require.NoError(t, os.WriteFile(restRoutesGolden, []byte(body), 0o644))
	}

	golden, err := readRouteGolden(restRoutesGolden)
	require.NoError(t, err)
	removed, added := diffRouteSurface(golden, got)
	require.Empty(t, removed,
		"REST routes removed or changed against %s: an incompatible change of the public REST surface "+
			"(docs/SPEC.md row public-surface-stability); before the release-candidate freeze regenerate the golden with -update-rest-routes",
		restRoutesGolden)
	require.Empty(t, added,
		"REST routes added without a line in %s: list them (regenerate with -update-rest-routes)", restRoutesGolden)
}

// TestRESTRoutes_GoldenGuardRefuses proves the guard fails on each kind of
// change: a removed route, a re-authorized route and an added route.
func TestRESTRoutes_GoldenGuardRefuses(t *testing.T) {
	specs := Routes()
	require.Greater(t, len(specs), 2)
	golden := routeSurface(specs)

	t.Run("removed route", func(t *testing.T) {
		got := routeSurface(specs[1:])
		removed, added := diffRouteSurface(golden, got)
		require.Equal(t, []string{routeSurfaceLine(specs[0])}, removed)
		require.Empty(t, added)
	})

	t.Run("re-authorized route", func(t *testing.T) {
		lines := map[string]int{}
		for _, spec := range specs {
			lines[routeSurfaceLine(spec)]++
		}
		changed := append([]RouteSpec(nil), specs...)
		for i := range changed {
			// A route with one variant only: re-authorizing it leaves no
			// other variant carrying its old line.
			if changed[i].Auth == RouteAuthPermission && lines[routeSurfaceLine(specs[i])] == 1 {
				changed[i].Auth = RouteAuthPublic
				changed[i].Resource, changed[i].Action = "", ""
				got := routeSurface(changed)
				removed, added := diffRouteSurface(golden, got)
				require.Equal(t, []string{routeSurfaceLine(specs[i])}, removed)
				require.Equal(t, []string{routeSurfaceLine(changed[i])}, added)
				return
			}
		}
		t.Fatal("Routes() has no permission route to re-authorize")
	})

	t.Run("added route", func(t *testing.T) {
		extra := RouteSpec{Method: "GET", Pattern: "/api/v1/no-such-surface", Auth: RouteAuthPublic}
		got := routeSurface(append(append([]RouteSpec(nil), specs...), extra))
		removed, added := diffRouteSurface(golden, got)
		require.Empty(t, removed)
		require.Equal(t, []string{routeSurfaceLine(extra)}, added)
	})

	t.Run("duplicate route", func(t *testing.T) {
		require.Equal(t, []string{routeSurfaceLine(specs[0])}, routeSurface([]RouteSpec{specs[0], specs[0]}),
			"variants of one route are one line of the golden")
	})

	t.Run("missing golden", func(t *testing.T) {
		_, err := readRouteGolden(filepath.Join(t.TempDir(), "absent.golden"))
		require.Error(t, err)
	})
}
