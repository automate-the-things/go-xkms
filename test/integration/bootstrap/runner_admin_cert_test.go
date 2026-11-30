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

package bootstrap

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestRunnersSelectTheEnrolledAdminClient checks that every test runner
// authenticates with the administrator client pair enrol-admin-client.sh
// binds. That pair is issued by the test CA the fixture's server advertises;
// the daemon's first-boot admin-cert.pem is issued by its own generated CA, so
// Go's TLS client withholds it and key discovery would run unauthenticated.
func TestRunnersSelectTheEnrolledAdminClient(t *testing.T) {
	raw, err := os.ReadFile("docker-compose.yml")
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	var doc struct {
		Services map[string]struct {
			Environment []string `yaml:"environment"`
			Volumes     []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse docker-compose.yml: %v", err)
	}
	want := map[string]string{
		"BOOTSTRAP_ADMIN_CERT": "/etc/xkms/certs/admin-client.crt",
		"BOOTSTRAP_ADMIN_KEY":  "/etc/xkms/certs/admin-client.key",
	}
	runners := 0
	for name, svc := range doc.Services {
		env := map[string]string{}
		for _, kv := range svc.Environment {
			if k, v, ok := strings.Cut(kv, "="); ok {
				env[k] = v
			}
		}
		if _, ok := env["BOOTSTRAP_ADMIN_CERT"]; !ok {
			continue
		}
		runners++
		for k, v := range want {
			if env[k] != v {
				t.Errorf("service %s: %s=%q, want %q", name, k, env[k], v)
			}
		}
		mounted := false
		for _, vol := range svc.Volumes {
			if strings.HasPrefix(vol, "xkms-certs:/etc/xkms/certs") {
				mounted = true
			}
		}
		if !mounted {
			t.Errorf("service %s selects the admin client pair but does not mount xkms-certs at /etc/xkms/certs", name)
		}
	}
	if runners < 2 {
		t.Fatalf("found %d services setting %s, want both test runners", runners, "BOOTSTRAP_ADMIN_CERT")
	}
}
