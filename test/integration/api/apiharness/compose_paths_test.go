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
		TLS struct {
			ClientCAs []string `yaml:"client_cas"`
		} `yaml:"tls"`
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

	if got, want := cfg.TLS.ClientCAs, path.Join(storage, "ca-bundle.pem"); len(got) != 1 || got[0] != want {
		t.Errorf("tls.client_cas = %v, want [%s]", got, want)
	}
	// The server's entrypoint is the start script; it derives its storage
	// directory from XKMS_STATE_DIR and tests the init credential there.
	if len(server.Entrypoint) != 1 {
		t.Fatalf("xkms-server entrypoint = %v, want the start script", server.Entrypoint)
	}
	scriptPath, ok := strings.CutPrefix(server.Entrypoint[0], "/workspace/test/integration/api/")
	if !ok {
		t.Fatalf("xkms-server entrypoint %s is outside the api suite", server.Entrypoint[0])
	}
	raw, err = os.ReadFile(path.Join("..", scriptPath))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if got := path.Join(envValue(t, server, "XKMS_STATE_DIR"), "storage"); got != storage {
		t.Errorf("XKMS_STATE_DIR/storage = %s, want %s", got, storage)
	}
	if !strings.Contains(script, `STORAGE="${STATE_DIR}/storage"`) {
		t.Errorf("%s does not place its storage under XKMS_STATE_DIR/storage", scriptPath)
	}
	for _, f := range []string{"admin-cert.pem", "admin-key.pem"} {
		if want := `[ -f "${STORAGE}/` + f + `" ]`; !strings.Contains(script, want) {
			t.Errorf("the init check does not test %s", path.Join(storage, f))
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
