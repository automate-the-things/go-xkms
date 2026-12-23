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

package quic

import (
	"regexp"
	"sort"
	"testing"

	acmeadmin "github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	apirest "github.com/jeremyhahn/go-xkms/pkg/api/rest"
)

// pathVar matches one path variable, whatever its name.
var pathVar = regexp.MustCompile(`\{[^}]+\}`)

// servedRoute is a method and a path template with its variables unnamed.
func servedRoute(method, path string) string {
	return method + " " + pathVar.ReplaceAllString(path, "{}")
}

// xkmsdAdminRoutes returns the routes xkmsd serves on its REST port, and so
// over HTTP/3 on that port: the ACME admin plane (pkg/acme/admin) and the
// core API, which owns the tenant lifecycle (pkg/api/rest).
func xkmsdAdminRoutes() map[string]bool {
	served := map[string]bool{}
	for _, rt := range acmeadmin.Routes() {
		served[servedRoute(rt.Method, rt.Path)] = true
	}
	for _, rt := range apirest.Routes() {
		served[servedRoute(rt.Method, rt.Pattern)] = true
	}
	return served
}

// TestAdminRoutes_ServedByXKMSD proves that every admin call the SDK QUIC
// transport makes, as xkmsctl acme --acme-server quic:// makes it, is a
// route xkmsd serves with that method: the QUIC transport calls the same
// REST routes over HTTP/3 on the REST port.
func TestAdminRoutes_ServedByXKMSD(t *testing.T) {
	served := xkmsdAdminRoutes()
	var unserved []string
	for key, cfg := range buildAdminRouteMap() {
		path := cfg.path
		if path == "" {
			info, ok := adminPathTemplates[key]
			if !ok {
				unserved = append(unserved, key.service+"."+key.method+": no path template")
				continue
			}
			path = info.template
		}
		if !served[servedRoute(cfg.httpMethod, path)] {
			unserved = append(unserved, key.service+"."+key.method+": "+cfg.httpMethod+" "+path)
		}
	}
	sort.Strings(unserved)
	if len(unserved) > 0 {
		t.Fatalf("SDK QUIC admin calls xkmsd does not serve:\n%v", unserved)
	}
}
