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

// Tests for runInit's own orchestration (init.go): the exit-code paths that,
// before go-xkms#1141, were reachable only by killing the test binary with
// os.Exit. runInit now reports its outcome as a return value -- exactly like
// run() and, since #1153, runProcess -- so these call it directly and assert
// on the returned code instead of forking a subprocess.
//
// These use the resolveInitNodeConfig / openDurableInitNode path (the same
// one init_ceremony_test.go's testNodeConfig exercises): no --config file, so
// the durable node config comes entirely from defaults and --data-dir/
// --barrier-strategy, storage rooted at a t.TempDir(), and no hardware
// backend anywhere in the plan (the default --admin-factor is mtls, backed
// by the certificate first-boot itself issues).

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	pkgfido2 "github.com/jeremyhahn/go-xkms/pkg/fido2"
	xkmsserver "github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// runInitArgs returns the minimal flag set a compliant `xkmsd init` run
// needs: the SO PIN and a data directory rooted at a fresh temp dir so the
// durable node's storage never collides across tests or touches a shared
// path. Callers append case-specific flags.
func runInitArgs(t *testing.T) []string {
	t.Helper()
	return []string{
		// --config defaults to /etc/xkms/xkmsd.yaml, which does not exist on
		// this host (or in CI); an explicit empty value keeps runInit on its
		// no-config-file path (flags and defaults only) instead of failing
		// at config.Load before any of these tests reach their own case.
		"--config", "",
		"--so-pin", "test-so-pin",
		"--data-dir", t.TempDir(),
	}
}

// TestRunInit_Success drives the full bootstrap end to end -- the default
// --barrier-strategy passphrase auto-unseals the durable node from the
// supplied --so-pin (init_node.go's unsealDurableInitNode), so the run
// completes unattended -- and proves runInit reports success as a return
// value of 0. printInitSummary's validated-configuration summary goes to
// stdout; printBootstrapOutcome's report of the finished bootstrap (SPKI pin,
// CA bundle location) goes to stderr, so only the former is asserted here.
func TestRunInit_Success(t *testing.T) {
	var code int
	out := captureStdout(t, func() {
		code = runInit(runInitArgs(t))
	})

	if code != 0 {
		t.Fatalf("runInit() = %d, want 0 for a successful bootstrap", code)
	}
	if !strings.Contains(out, "Validation Passed") {
		t.Errorf("runInit() success output missing the validation summary; got:\n%s", out)
	}
}

// TestRunInit_FlagParseFailure proves an unrecognized flag is reported as
// exit code 1 rather than terminating the process -- the failure runInit
// hits before any barrier credential exists, so no exitInit cleanup applies.
func TestRunInit_FlagParseFailure(t *testing.T) {
	if code := runInit([]string{"--this-flag-does-not-exist"}); code != 1 {
		t.Fatalf("runInit(bad flag) = %d, want 1", code)
	}
}

// TestRunInit_ValidationFailure proves a structurally valid flag set that
// fails validateInitFlags (here, a missing --so-pin) is also reported as
// exit code 1, before anything is built.
func TestRunInit_ValidationFailure(t *testing.T) {
	if code := runInit([]string{"--barrier-strategy", "passphrase"}); code != 1 {
		t.Fatalf("runInit(missing --so-pin) = %d, want 1", code)
	}
}

// TestRunInit_ConfigLoadFailure proves an unreadable --config path fails
// before the bootstrap touches any state.
func TestRunInit_ConfigLoadFailure(t *testing.T) {
	args := append(runInitArgs(t), "--config", filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if code := runInit(args); code != 1 {
		t.Fatalf("runInit(unreadable --config) = %d, want 1", code)
	}
}

// writeInitConfig writes a configuration file init accepts, with its storage in
// a fresh temp dir, and returns the file's path and the datastore path in it.
// The tls section is the last one: extra continues it, or starts new sections.
func writeInitConfig(t *testing.T, extra string) (path, storage string) {
	t.Helper()
	dir := t.TempDir()
	storage = filepath.Join(dir, "storage")
	content := "server:\n  host: \"127.0.0.1\"\n" +
		"protocols:\n  unix: true\n" +
		"unix:\n  enabled: true\n  socket_path: \"" + filepath.Join(dir, "xkms.sock") + "\"\n  protocol: \"grpc\"\n" +
		"datastore:\n  engine: \"pebble\"\n  mode: \"standalone\"\n  path: \"" + storage + "\"\n" +
		"barrier:\n  enabled: true\n  strategy: \"none\"\n" +
		"logging:\n  level: \"error\"\n  format: \"json\"\n" +
		"default_backend: \"software\"\n" +
		"backends:\n  software:\n    enabled: true\n    path: \"" + filepath.Join(dir, "software") + "\"\n" +
		"tls:\n  enabled: true\n" +
		extra
	path = filepath.Join(dir, "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path, storage
}

// requireInitRefused runs init, requires exit code 1 with every want string on
// standard error, and requires that init did not create the data directory.
func requireInitRefused(t *testing.T, dataDir string, args []string, want ...string) {
	t.Helper()
	var code int
	errOut := captureStderr(t, func() {
		captureStdout(t, func() { code = runInit(args) })
	})
	if code != 1 {
		t.Fatalf("runInit(%v) = %d, want 1; stderr:\n%s", args, code, errOut)
	}
	for _, w := range want {
		if !strings.Contains(errOut, w) {
			t.Errorf("stderr does not contain %q; got:\n%s", w, errOut)
		}
	}
	if _, err := os.Stat(dataDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("init wrote to %s before it refused (stat error: %v)", dataDir, err)
	}
}

// noAuthenticators is an enumerator of a host with no security key attached.
type noAuthenticators struct{}

func (noAuthenticators) Enumerate(uint16, uint16) ([]pkgfido2.HIDDevice, error) { return nil, nil }

func (noAuthenticators) Open(string) (pkgfido2.HIDDevice, error) {
	return nil, errors.New("no authenticator attached")
}

// withNoAuthenticators makes runInit see a host with no security key, whatever
// is attached to the host the test runs on.
func withNoAuthenticators(t *testing.T) {
	t.Helper()
	original := newFIDO2Enumerator
	newFIDO2Enumerator = func() pkgfido2.HIDDeviceEnumerator { return noAuthenticators{} }
	t.Cleanup(func() { newFIDO2Enumerator = original })
}

// TestRunInit_PreflightFailure exercises exitInit: a planned passkey fails
// preflightAdminFactors on a host with no security key attached, so runInit
// must route the failure through exitInit(env, 1) -- releasing the FIDO2
// handler it opened -- before anything is written.
func TestRunInit_PreflightFailure(t *testing.T) {
	withNoAuthenticators(t)
	path, storage := writeInitConfig(t, "webauthn:\n  rp_id: \"xkms.example.com\"\n")
	requireInitRefused(t, storage,
		[]string{"--config", path, "--so-pin", "test-so-pin", "--admin-factor", "fido2"},
		"admin factor preflight failed", "no FIDO2 authenticator detected")
}

// TestRunInit_RefusesPasskeyWithoutRelyingParty proves a planned passkey with
// an empty webauthn.rp_id is refused before anything is written, with a message
// that names the setting to give. tls.server_cn does not stand in for it: the
// server reads webauthn.rp_id only, so it could not use such a passkey.
func TestRunInit_RefusesPasskeyWithoutRelyingParty(t *testing.T) {
	withNoAuthenticators(t)
	for name, extra := range map[string]string{
		"configuration without a name": "",
		"tls.server_cn set":            "  server_cn: \"xkms.example.com\"\n",
		"empty webauthn.rp_id":         "  server_cn: \"xkms.example.com\"\nwebauthn:\n  rp_id: \"\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			path, storage := writeInitConfig(t, extra)
			requireInitRefused(t, storage,
				[]string{"--config", path, "--so-pin", "test-so-pin", "--admin-factor", "mtls,fido2"},
				"passkey relying party unavailable", "webauthn.rp_id")
		})
	}
	t.Run("no configuration file", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		requireInitRefused(t, dataDir,
			append(runInitArgs(t), "--data-dir", dataDir, "--admin-factor", "fido2"),
			"webauthn.rp_id")
	})
}

// TestRunInit_RefusesPIV starts from the command's own configuration file and
// proves `--admin-factor piv` is refused while the flags are parsed: init has
// no PIV key generator, so a run that got further could only fail later.
func TestRunInit_RefusesPIV(t *testing.T) {
	path, storage := writeInitConfig(t, "webauthn:\n  rp_id: \"xkms.example.com\"\n")
	requireInitRefused(t, storage,
		[]string{"--config", path, "--so-pin", "test-so-pin", "--admin-factor", "piv"},
		"flag parsing failed", "accepted values: mtls, fido2")
}

func TestRunInit_InvalidAdminFactor(t *testing.T) {
	args := append(runInitArgs(t), "--admin-factor", "carrier-pigeon")
	if code := runInit(args); code != 1 {
		t.Fatalf("runInit(--admin-factor carrier-pigeon) = %d, want 1", code)
	}
}

// TestRunInit_PasskeyPINReadFailure points stdin at a closed file, so
// --passkey-pin-stdin cannot read the PIN and init refuses before any state
// changes.
func TestRunInit_PasskeyPINReadFailure(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close pipe reader: %v", err)
	}
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = origStdin })

	args := append(runInitArgs(t), "--passkey-pin-stdin")
	if code := runInit(args); code != 1 {
		t.Fatalf("runInit(--passkey-pin-stdin, unreadable stdin) = %d, want 1", code)
	}
}

// TestRunInit_BootstrapFailure makes the data directory a regular file, so
// the CA bundle cannot be persisted and the bootstrap fails.
func TestRunInit_BootstrapFailure(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(dataDir, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("write data-dir blocker: %v", err)
	}
	args := append(runInitArgs(t), "--data-dir", dataDir)
	var code int
	captureStdout(t, func() { code = runInit(args) })
	if code != 1 {
		t.Fatalf("runInit(data dir is a file) = %d, want 1", code)
	}
}

// TestRunInit_LoadsConfigFile runs a full bootstrap from a configuration file
// and checks the file's datastore path became the data directory when no
// --data-dir flag is given.
func TestRunInit_LoadsConfigFile(t *testing.T) {
	path, storage := writeInitConfig(t, "")
	args := []string{"--config", path, "--so-pin", "test-so-pin"}
	var code int
	out := captureStdout(t, func() { code = runInit(args) })
	if code != 0 {
		t.Fatalf("runInit(--config %s) = %d, want 0", path, code)
	}
	if !strings.Contains(out, "Data Directory:       "+storage) {
		t.Errorf("runInit() did not take the data directory from the config file; got:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(storage, "ca-bundle.pem")); err != nil {
		t.Errorf("runInit() wrote no CA bundle to the configured data directory: %v", err)
	}
}

// TestRunInit_FirstStartAcceptsAdminCredential runs init and then starts the
// server on the same configuration. The administrator's certificate init wrote
// chains to init's own CA, not to the server's, so the start must check it
// against that CA too instead of reporting a good credential as broken.
func TestRunInit_FirstStartAcceptsAdminCredential(t *testing.T) {
	path := writeRunLifecycleConfig(t)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Logging.Level = "warn"

	var code int
	captureStdout(t, func() { code = runInit([]string{"--config", path, "--so-pin", "test-so-pin"}) })
	if code != 0 {
		t.Fatalf("runInit() = %d, want 0", code)
	}
	certPath := filepath.Join(cfg.Datastore.Path, "admin-cert.pem")
	issued, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read the certificate init wrote: %v", err)
	}

	logs := captureStdout(t, func() {
		srv, err := xkmsserver.New(cfg)
		if err != nil {
			t.Errorf("server.New: %v", err)
			return
		}
		if err := srv.Shutdown(); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	if strings.Contains(logs, "admin credential:") {
		t.Errorf("the first start after init reported the administrator's credential; got:\n%s", logs)
	}
	after, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read the certificate after the start: %v", err)
	}
	if !bytes.Equal(issued, after) {
		t.Error("the first start changed the certificate init wrote")
	}
}

// TestRefuseBackendsNotCompiledIn_RaftKeyBackend checks init refuses the
// backend of cluster.raft_enrollment.key_backend only where the server takes
// the node's Raft transport key from it. No build here carries the
// imx_edgelock tag.
func TestRefuseBackendsNotCompiledIn_RaftKeyBackend(t *testing.T) {
	cases := []struct {
		name    string
		change  func(*config.ClusterConfig)
		refused bool
	}{
		{"enrolled key in a two-member cluster", func(*config.ClusterConfig) {}, true},
		{"cluster disabled", func(c *config.ClusterConfig) { c.Enabled = false }, false},
		{"single member", func(c *config.ClusterConfig) { c.Peers = "1=localhost:63001" }, false},
		{"malformed peer list", func(c *config.ClusterConfig) { c.Peers = "1=localhost:63001,2" }, false},
		{"raft_tls files", func(c *config.ClusterConfig) {
			c.RaftTLS = config.RaftTLSConfig{CACertFile: "ca.pem", CertFile: "cert.pem", KeyFile: "key.pem"}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Cluster: config.ClusterConfig{
				Enabled:        true,
				NodeID:         1,
				RaftAddress:    "localhost:63001",
				Peers:          "1=localhost:63001,2=localhost:63002",
				RaftEnrollment: config.RaftEnrollmentConfig{KeyBackend: string(xkms.BackendIMXEdgeLock)},
			}}
			tc.change(&cfg.Cluster)
			err := refuseBackendsNotCompiledIn(cfg)
			if got := errors.Is(err, xkms.ErrFeatureNotCompiled); got != tc.refused {
				t.Errorf("refuseBackendsNotCompiledIn() = %v, want refused %v", err, tc.refused)
			}
		})
	}
}

// TestRunInit_BackendNotCompiledIn checks init refuses, before it writes
// anything, a configuration that server.New refuses because it uses a backend
// this binary was built without. No build here carries the imx_edgelock tag,
// so that case always runs; the others run in a build without their tag.
func TestRunInit_BackendNotCompiledIn(t *testing.T) {
	const defaultSoftware = "default_backend: \"software\"\n"
	const barrierNone = "barrier:\n  enabled: true\n  strategy: \"none\"\n"
	cases := []struct {
		name     string
		backend  xkms.BackendType
		settings string
		block    string
	}{
		{"default_backend", xkms.BackendIMXEdgeLock, barrierNone + "default_backend: \"imxedgelock\"\n", ""},
		{"enabled block", xkms.BackendVault, barrierNone + defaultSoftware,
			"  vault:\n    enabled: true\n    address: \"http://localhost:8200\"\n"},
		{"frost block", xkms.BackendFROST, barrierNone + defaultSoftware,
			"  frost:\n    enabled: true\n    secret_backend: \"software\"\n"},
		{"credentials.seal_strategy", xkms.BackendAWSKMS,
			barrierNone + defaultSoftware + "credentials:\n  seal_strategy: \"awskms\"\n", ""},
		{"barrier.strategy", xkms.BackendGCPKMS,
			defaultSoftware + "barrier:\n  enabled: true\n  strategy: \"gcpkms\"\n", ""},
		{"rng.fallback_mode", xkms.BackendPKCS11,
			barrierNone + defaultSoftware + "rng:\n  mode: \"software\"\n  fallback_mode: \"pkcs11\"\n", ""},
		{"cluster.raft_enrollment.key_backend", xkms.BackendIMXEdgeLock,
			barrierNone + defaultSoftware + "cluster:\n  enabled: true\n  node_id: 1\n  raft_address: \"localhost:63001\"\n" +
				"  peers: \"1=localhost:63001,2=localhost:63002\"\n  raft_enrollment:\n    key_backend: \"imxedgelock\"\n", ""},
	}
	for _, tc := range cases {
		if _, err := xkms.RequireBackend(tc.backend); err == nil {
			continue // this build has the backend, so there is nothing to refuse
		}
		t.Run(tc.name, func(t *testing.T) {
			dir, dataDir := t.TempDir(), t.TempDir()
			storageDir := filepath.Join(dir, "storage")
			content := "protocols:\n  unix: true\n" +
				"tls:\n  enabled: true\n" +
				"unix:\n  enabled: true\n  socket_path: \"" + filepath.Join(dir, "xkms.sock") + "\"\n  protocol: \"grpc\"\n" +
				"datastore:\n  engine: \"pebble\"\n  mode: \"standalone\"\n  path: \"" + storageDir + "\"\n" +
				"logging:\n  level: \"error\"\n  format: \"json\"\n" +
				tc.settings +
				"backends:\n  software:\n    enabled: true\n    path: \"" + filepath.Join(dir, "software") + "\"\n" +
				tc.block
			path := filepath.Join(dir, "xkmsd.yaml")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			var code int
			logged := captureStderr(t, func() {
				code = runInit([]string{"--config", path, "--so-pin", "test-so-pin", "--data-dir", dataDir})
			})
			if code != 1 {
				t.Errorf("runInit() = %d, want 1", code)
			}
			if !strings.Contains(logged, "is not compiled into this binary") || !strings.Contains(logged, string(tc.backend)) {
				t.Errorf("runInit() did not name the missing backend %q; logged:\n%s", tc.backend, logged)
			}
			if entries, err := os.ReadDir(dataDir); err != nil || len(entries) != 0 {
				t.Errorf("data directory after the refusal: entries %v, error %v, want it empty", entries, err)
			}
			if _, err := os.Stat(storageDir); !os.IsNotExist(err) {
				t.Errorf("datastore path after the refusal: Stat error %v, want it absent", err)
			}

			cfg, err := config.Load(path)
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			_, err = xkmsserver.New(cfg)
			if !errors.Is(err, xkms.ErrFeatureNotCompiled) && !errors.Is(err, xkmsserver.ErrBackendNotCompiled) {
				t.Errorf("server.New() = %v, want the same configuration refused as not compiled in", err)
			}
		})
	}
}
