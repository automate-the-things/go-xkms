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

package apiharness

import (
	"os"
	"path"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type composeService struct {
	Volumes     []string `yaml:"volumes"`
	Environment []string `yaml:"environment"`
	Entrypoint  []string `yaml:"entrypoint"`
}

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
}

// volumeMount returns where svc mounts the named volume.
func volumeMount(t *testing.T, svc composeService, volume string) string {
	t.Helper()
	for _, v := range svc.Volumes {
		parts := strings.Split(v, ":")
		if len(parts) >= 2 && parts[0] == volume {
			return parts[1]
		}
	}
	t.Fatalf("volume %s is not mounted", volume)
	return ""
}

// envValue returns the last value svc's environment gives key.
func envValue(t *testing.T, svc composeService, key string) string {
	t.Helper()
	value, found := "", false
	for _, e := range svc.Environment {
		if k, v, ok := strings.Cut(e, "="); ok && k == key {
			value, found = v, true
		}
	}
	if !found {
		t.Fatalf("environment %s is not set", key)
	}
	return value
}

// The paths the server's init writes, the server reads and the suite reads
// all name the configured datastore directory, on each side of the volume.
func TestComposePathsFollowTheDatastore(t *testing.T) {
	var cfg struct {
		Datastore struct {
			Path string `yaml:"path"`
		} `yaml:"datastore"`
	}
	raw, err := os.ReadFile("../config.test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	var compose composeFile
	raw, err = os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatal(err)
	}
	server, tests := compose.Services["xkms-server"], compose.Services["integration-tests"]

	storage := cfg.Datastore.Path
	serverMount := volumeMount(t, server, "xkms-data")
	rel, ok := strings.CutPrefix(storage, serverMount+"/")
	if !ok {
		t.Fatalf("datastore.path %s is outside the xkms-data volume at %s", storage, serverMount)
	}
	mounted := path.Join(volumeMount(t, tests, "xkms-data"), rel)

	if got, want := envValue(t, server, "XKMS_TLS_CLIENT_CAS"), path.Join(storage, "ca-bundle.pem"); got != want {
		t.Errorf("XKMS_TLS_CLIENT_CAS = %s, want %s", got, want)
	}
	script := strings.Join(server.Entrypoint, "\n")
	for _, f := range []string{"admin-cert.pem", "admin-key.pem"} {
		if want := path.Join(storage, f); !strings.Contains(script, "[ -f "+want+" ]") {
			t.Errorf("the init check does not test %s", want)
		}
	}

	want := map[string]string{
		"XKMS_ADMIN_CERT":  path.Join(mounted, "admin-cert.pem"),
		"XKMS_ADMIN_KEY":   path.Join(mounted, "admin-key.pem"),
		"XKMS_CEREMONY_CA": path.Join(mounted, "ca-bundle.pem"),
		"XKMS_UNIFIED_CA":  path.Join(mounted, "unified-tls", "ca-bundle.pem"),
	}
	defaults := map[string]string{
		"XKMS_ADMIN_CERT":  defaultAdminCert,
		"XKMS_ADMIN_KEY":   defaultAdminKey,
		"XKMS_CEREMONY_CA": defaultCeremonyCA,
		"XKMS_UNIFIED_CA":  defaultUnifiedCA,
	}
	for key, w := range want {
		if got := envValue(t, tests, key); got != w {
			t.Errorf("%s = %s, want %s", key, got, w)
		}
		if got := defaults[key]; got != w {
			t.Errorf("harness default for %s = %s, want %s", key, got, w)
		}
	}

	passkey, err := os.ReadFile("../passkey_account_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"XKMS_ADMIN_CERT", "XKMS_ADMIN_KEY"} {
		if decl := "getEnv(\"" + key + "\", \"" + want[key] + "\")"; !strings.Contains(string(passkey), decl) {
			t.Errorf("passkey_account_test.go does not default %s to %s", key, want[key])
		}
	}
}
