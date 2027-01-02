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

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// writeServerConfig writes a minimal valid daemon configuration whose server
// section carries the given lines and returns its path. An empty serverLines
// omits server.host so the defaults layer is what Load resolves.
func writeServerConfig(t *testing.T, serverLines string) string {
	t.Helper()
	return writeConfigBody(t, serverLines, "")
}

// writeConfigBody is writeServerConfig with extra lines under `backends:`,
// for tests that need a pointer section declared or omitted.
func writeConfigBody(t *testing.T, serverLines, backendsLines string) string {
	t.Helper()

	content := `
server:
  rest_port: 8443
  grpc_port: 9443
` + serverLines + `
protocols:
  rest: true
  grpc: true

logging:
  level: "info"
  format: "json"

tls:
  enabled: true

auth:
  enabled: false

datastore:
  engine: "pebble"
  path: "/data"

default_backend: "pkcs8"

backends:
  pkcs8:
    enabled: true
    path: "/data/pkcs8"
` + backendsLines
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoad_ServerHost_DefaultsLayer proves a file that never mentions
// server.host resolves to the defaults layer, not to whatever the struct's
// zero value happens to be.
func TestLoad_ServerHost_DefaultsLayer(t *testing.T) {
	cfg, err := Load(writeServerConfig(t, ""))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Host != DefaultServerHost {
		t.Fatalf("Server.Host = %q, want defaults layer %q", cfg.Server.Host, DefaultServerHost)
	}
	if Defaults().Server.Host != DefaultServerHost {
		t.Fatalf("Defaults().Server.Host = %q, want %q", Defaults().Server.Host, DefaultServerHost)
	}
}

// TestLoad_ServerHost_FileOverridesDefaults proves the file layer sits above
// the defaults layer.
func TestLoad_ServerHost_FileOverridesDefaults(t *testing.T) {
	cfg, err := Load(writeServerConfig(t, `  host: "10.0.0.5"`))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Host != "10.0.0.5" {
		t.Fatalf("Server.Host = %q, want file value 10.0.0.5", cfg.Server.Host)
	}
}

// TestLoad_ServerHost_EnvOverridesFile proves the canonical XKMS_SERVER_HOST
// variable sits above the file layer.
func TestLoad_ServerHost_EnvOverridesFile(t *testing.T) {
	t.Setenv("XKMS_SERVER_HOST", "10.0.0.6")

	cfg, err := Load(writeServerConfig(t, `  host: "10.0.0.5"`))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Host != "10.0.0.6" {
		t.Fatalf("Server.Host = %q, want env value 10.0.0.6", cfg.Server.Host)
	}
}

// TestLoad_ServerHost_EnvWithoutFileKey proves the environment resolves a key
// the file omits: the defaults layer registers every key with viper, so env
// resolution never depends on the file mentioning it.
func TestLoad_ServerHost_EnvWithoutFileKey(t *testing.T) {
	t.Setenv("XKMS_SERVER_HOST", "10.0.0.7")

	cfg, err := Load(writeServerConfig(t, ""))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Host != "10.0.0.7" {
		t.Fatalf("Server.Host = %q, want env value 10.0.0.7", cfg.Server.Host)
	}
}

// TestLoad_CanonicalEnvResolvesEveryKey proves the binding is generic: a
// server key that has no alias resolves through XKMS_<SECTION>_<KEY> with a
// typed conversion, so later remediation slices add nothing but aliases.
func TestLoad_CanonicalEnvResolvesEveryKey(t *testing.T) {
	t.Setenv("XKMS_SERVER_GRPC_PORT", "9555")

	cfg, err := Load(writeServerConfig(t, ""))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.GRPCPort != 9555 {
		t.Fatalf("Server.GRPCPort = %d, want env value 9555", cfg.Server.GRPCPort)
	}
}

// TestLoad_EnvValueOfWrongTypeIsRejected proves a value that cannot decode
// into the field's type fails Load instead of being silently dropped.
func TestLoad_EnvValueOfWrongTypeIsRejected(t *testing.T) {
	t.Setenv("XKMS_SERVER_GRPC_PORT", "not-a-port")

	cfg, err := Load(writeServerConfig(t, ""))
	if err == nil {
		t.Fatal("Load() error = nil, want a decode error for a non-numeric port")
	}
	if cfg != nil {
		t.Fatalf("Load() = %+v, want nil on error", cfg)
	}
}

// TestLoad_RESTHTTP3DefaultAndPrecedence pins rest.http3 (#2653): absent
// means the REST port serves HTTP/3, the file can turn it off, the
// XKMS_REST_HTTP3 environment variable wins over the file in both
// directions, and a value that is not a boolean is refused.
func TestLoad_RESTHTTP3DefaultAndPrecedence(t *testing.T) {
	const fileOff = "rest:\n  http3: false\n"
	const fileOn = "rest:\n  http3: true\n"

	cases := []struct {
		name string
		file string
		env  string // "" leaves XKMS_REST_HTTP3 unset
		want bool
	}{
		{name: "absent is on", want: true},
		{name: "file true is on", file: fileOn, want: true},
		{name: "file false is off", file: fileOff, want: false},
		{name: "env false wins over file true", file: fileOn, env: "false", want: false},
		{name: "env true wins over file false", file: fileOff, env: "true", want: true},
		{name: "env false without file key", env: "false", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("XKMS_REST_HTTP3", tc.env)
			}
			cfg, err := Load(writeConfigBody(t, "", tc.file))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if got := cfg.REST.HTTP3Enabled(); got != tc.want {
				t.Fatalf("REST.HTTP3Enabled() = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("empty env is off, over file true", func(t *testing.T) {
		t.Setenv("XKMS_REST_HTTP3", "")
		for _, file := range []string{"", fileOn} {
			cfg, err := Load(writeConfigBody(t, "", file))
			if err != nil {
				t.Fatalf("Load() with file %q error = %v", file, err)
			}
			if cfg.REST.HTTP3Enabled() {
				t.Fatalf("REST.HTTP3Enabled() with file %q = true, want false for an empty variable", file)
			}
		}
	})
	t.Run("non-boolean env is refused", func(t *testing.T) {
		t.Setenv("XKMS_REST_HTTP3", "sometimes")
		cfg, err := Load(writeConfigBody(t, "", ""))
		if err == nil {
			t.Fatalf("Load() error = nil, cfg = %+v; want a decode error", cfg)
		}
	})
	t.Run("non-boolean file value is refused", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", "rest:\n  http3: sometimes\n"))
		if err == nil {
			t.Fatalf("Load() error = nil, cfg = %+v; want a decode error", cfg)
		}
	})
}

// TestRESTConfig_HTTP3EnabledZeroValue pins that a Config built in Go
// without Load (rest.http3 nil) still serves HTTP/3.
func TestRESTConfig_HTTP3EnabledZeroValue(t *testing.T) {
	if !(RESTConfig{}).HTTP3Enabled() {
		t.Fatal("RESTConfig{}.HTTP3Enabled() = false, want true")
	}
	off := false
	if (RESTConfig{HTTP3: &off}).HTTP3Enabled() {
		t.Fatal("HTTP3Enabled() with http3 false = true, want false")
	}
}

// TestLoad_MalformedFileIsRejected proves the viper-backed reader still
// surfaces a parse error for a file that is not YAML.
func TestLoad_MalformedFileIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	if err := os.WriteFile(path, []byte("server: [unclosed"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want a parse error")
	}
	if cfg != nil {
		t.Fatalf("Load() = %+v, want nil on error", cfg)
	}
}

// TestCanonicalEnvName pins the key-to-variable rendering the aliases table
// and the documentation rely on.
func TestCanonicalEnvName(t *testing.T) {
	cases := map[string]string{
		"server.host":      "XKMS_SERVER_HOST",
		"server.rest_port": "XKMS_SERVER_REST_PORT",
		"logging.level":    "XKMS_LOGGING_LEVEL",
	}
	for key, want := range cases {
		if got := canonicalEnvName(key); got != want {
			t.Errorf("canonicalEnvName(%q) = %q, want %q", key, got, want)
		}
	}
}

// TestLoad_EmptyEnvIsAValue proves a present-but-empty variable is honoured:
// XKMS_SERVER_HOST="" is the documented way to clear a pinned host and bind
// every interface, and it must win over the file exactly as a non-empty
// value does. Before this viper read an empty variable as unset and the
// daemon stayed on the file's host.
func TestLoad_EmptyEnvIsAValue(t *testing.T) {
	t.Run("empty canonical over the file host", func(t *testing.T) {
		t.Setenv("XKMS_SERVER_HOST", "")

		cfg, err := Load(writeServerConfig(t, `  host: "10.0.0.5"`))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Server.Host != "" {
			t.Fatalf("Server.Host = %q, want the empty env value over the file", cfg.Server.Host)
		}
	})

	t.Run("an empty value a field cannot hold still fails Load", func(t *testing.T) {
		t.Setenv("XKMS_LOGGING_LEVEL", "")

		if _, err := Load(writeServerConfig(t, "")); err == nil {
			t.Fatal("expected Load to reject an empty log level: an empty variable is a value, and this field validates it")
		}
	})
}

// TestLoad_PointerSectionResolvesFromEnv pins invariant 3 of
// docs/xkmsd-configuration/engineering.md for a section the defaults layer
// does not register: a canonical variable under a pointer section
// (backends.awskms here; webauthn, ca, acme, attestation and trust are bound
// the same way) resolves whether or not the file declares the section,
// because registerEnvKeys binds every key of the tree by name. Before this
// viper knew only the keys the defaults layer or the file had set, so an
// env-only value under an omitted section was silently ignored, and even a
// declared section did not help unless the file set that very key.
func TestLoad_PointerSectionResolvesFromEnv(t *testing.T) {
	t.Run("section omitted: the variable creates it", func(t *testing.T) {
		t.Setenv("XKMS_BACKENDS_AWSKMS_REGION", "us-west-2")

		cfg, err := Load(writeConfigBody(t, "", ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Backends.AWSKMS == nil || cfg.Backends.AWSKMS.Region != "us-west-2" {
			t.Fatalf("Backends.AWSKMS = %+v, want Region us-west-2 from the environment with no awskms section in the file", cfg.Backends.AWSKMS)
		}
	})

	t.Run("section declared without the key: the variable resolves", func(t *testing.T) {
		t.Setenv("XKMS_BACKENDS_AWSKMS_REGION", "us-west-2")

		cfg, err := Load(writeConfigBody(t, "", "  awskms:\n    enabled: false\n"))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Backends.AWSKMS == nil || cfg.Backends.AWSKMS.Region != "us-west-2" || cfg.Backends.AWSKMS.Enabled {
			t.Fatalf("Backends.AWSKMS = %+v, want Region us-west-2 and Enabled false", cfg.Backends.AWSKMS)
		}
	})

	t.Run("nothing set: the section stays nil", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Backends.AWSKMS != nil || cfg.ACME != nil || cfg.Trust != nil || cfg.Escrow != nil {
			t.Fatalf("pointer sections must stay nil when neither the file nor the environment sets a key in them: awskms=%v acme=%v trust=%v escrow=%v", cfg.Backends.AWSKMS, cfg.ACME, cfg.Trust, cfg.Escrow)
		}
	})

	t.Run("a hyphenated key maps to an underscored name", func(t *testing.T) {
		// trust.server-url lives under the scopes map, which viper cannot
		// bind by name, so the mapping is pinned on the name itself.
		if got := canonicalEnvName("trust.server-url"); got != "XKMS_TRUST_SERVER_URL" {
			t.Fatalf("canonicalEnvName(trust.server-url) = %q, want XKMS_TRUST_SERVER_URL", got)
		}
	})
}

// TestLoad_IncludeLocalhostSANs pins the defaults-layer value of
// tls.include_localhost_sans and its environment path: a file that never
// mentions the key keeps the loopback SANs, one that sets it false drops
// them, and XKMS_TLS_INCLUDE_LOCALHOST_SANS=false wins over a file that
// says nothing (#140).
func TestLoad_IncludeLocalhostSANs(t *testing.T) {
	t.Run("defaults layer is true", func(t *testing.T) {
		cfg, err := Load(writeServerConfig(t, ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if !cfg.TLS.IncludeLocalhostSANs {
			t.Fatal("TLS.IncludeLocalhostSANs = false with no file key, want the defaults-layer true")
		}
	})

	t.Run("environment disables it", func(t *testing.T) {
		t.Setenv("XKMS_TLS_INCLUDE_LOCALHOST_SANS", "false")
		cfg, err := Load(writeServerConfig(t, ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.TLS.IncludeLocalhostSANs {
			t.Fatal("TLS.IncludeLocalhostSANs = true, want the environment's false over the defaults layer")
		}
	})
}

// TestLoad_TPM2PlatformPCRSelection pins the keys of the embedded
// tpm2.PlatformPCRSelection: they decode at backends.tpm2's own level from the
// file and from the environment.
func TestLoad_TPM2PlatformPCRSelection(t *testing.T) {
	tpmLines := "  tpm2:\n    enabled: true\n    device_path: /dev/tpmrm0\n    platform-pcrs: [7, 14]\n    platform-pcr-bank: sha384\n"

	t.Run("file", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", tpmLines))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		got := cfg.Backends.TPM2.PlatformPCRSelection
		want := tpm2.PlatformPCRSelection{PlatformPCRs: tpm2.PCRSet{7, 14}, PlatformPCRBank: "sha384"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Backends.TPM2.PlatformPCRSelection = %+v, want %+v", got, want)
		}
	})

	t.Run("environment overrides file", func(t *testing.T) {
		t.Setenv("XKMS_BACKENDS_TPM2_PLATFORM_PCRS", "0,7,11")
		t.Setenv("XKMS_BACKENDS_TPM2_PLATFORM_PCR_BANK", "sha512")
		cfg, err := Load(writeConfigBody(t, "", tpmLines))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		got := cfg.Backends.TPM2.PlatformPCRSelection
		want := tpm2.PlatformPCRSelection{PlatformPCRs: tpm2.PCRSet{0, 7, 11}, PlatformPCRBank: "sha512"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Backends.TPM2.PlatformPCRSelection = %+v, want %+v", got, want)
		}
	})

	t.Run("non-numeric PCR is rejected", func(t *testing.T) {
		t.Setenv("XKMS_BACKENDS_TPM2_PLATFORM_PCRS", "seven")
		if _, err := Load(writeConfigBody(t, "", tpmLines)); err == nil {
			t.Fatal("Load() accepted platform-pcrs \"seven\", want a decode error")
		}
	})

	t.Run("resettable PCR is refused", func(t *testing.T) {
		t.Setenv("XKMS_BACKENDS_TPM2_PLATFORM_PCRS", "7,16")
		_, err := Load(writeConfigBody(t, "", tpmLines))
		if !errors.Is(err, tpm2.ErrPlatformPCRResettable) {
			t.Fatalf("Load() error = %v, want %v", err, tpm2.ErrPlatformPCRResettable)
		}
	})
}

// TestLoad_AzureKVAllowLocalVaultURL pins the defaults-layer value of
// backends.azurekv.allow_local_vault_url: a file that never mentions the key
// resolves to false (refusing a local vault URL), a file that sets it true
// resolves to true, and XKMS_BACKENDS_AZUREKV_ALLOW_LOCAL_VAULT_URL=true
// wins over a file that says nothing (#140).
func TestLoad_AzureKVAllowLocalVaultURL(t *testing.T) {
	t.Run("defaults layer is false", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", "  azurekv:\n    enabled: true\n    vault_url: \"https://myvault.vault.azure.net/\"\n"))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Backends.AzureKV == nil || cfg.Backends.AzureKV.AllowLocalVaultURL {
			t.Fatalf("Backends.AzureKV = %+v, want AllowLocalVaultURL false with no file key", cfg.Backends.AzureKV)
		}
	})

	t.Run("file enables it", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", "  azurekv:\n    enabled: true\n    vault_url: \"https://myvault.vault.azure.net/\"\n    allow_local_vault_url: true\n"))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Backends.AzureKV == nil || !cfg.Backends.AzureKV.AllowLocalVaultURL {
			t.Fatalf("Backends.AzureKV = %+v, want AllowLocalVaultURL true from the file", cfg.Backends.AzureKV)
		}
	})

	t.Run("environment enables it over a file that says nothing", func(t *testing.T) {
		t.Setenv("XKMS_BACKENDS_AZUREKV_ALLOW_LOCAL_VAULT_URL", "true")
		cfg, err := Load(writeConfigBody(t, "", "  azurekv:\n    enabled: true\n    vault_url: \"https://myvault.vault.azure.net/\"\n"))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Backends.AzureKV == nil || !cfg.Backends.AzureKV.AllowLocalVaultURL {
			t.Fatalf("Backends.AzureKV = %+v, want AllowLocalVaultURL true from the environment", cfg.Backends.AzureKV)
		}
	})
}

// TestLoad_CloudSealCredentialSource pins backends.<awskms|gcpkms|azurekv>.
// credential_source: empty when the file does not name it, so that a seal can
// refuse it, and taken from the file or, over the file, from the environment.
func TestLoad_CloudSealCredentialSource(t *testing.T) {
	const section = "  awskms:\n    region: \"us-east-1\"\n%[1]s  gcpkms:\n    project_id: \"p\"\n%[1]s  azurekv:\n    vault_url: \"https://myvault.vault.azure.net/\"\n%[1]s"
	load := func(t *testing.T, line, want string) {
		t.Helper()
		cfg, err := Load(writeConfigBody(t, "", fmt.Sprintf(section, line)))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		b := cfg.Backends
		if b.AWSKMS == nil || b.GCPKMS == nil || b.AzureKV == nil {
			t.Fatalf("Backends = %+v, want all three sections", b)
		}
		for name, got := range map[string]string{
			"awskms": b.AWSKMS.CredentialSource, "gcpkms": b.GCPKMS.CredentialSource, "azurekv": b.AzureKV.CredentialSource,
		} {
			if got != want {
				t.Errorf("backends.%s.credential_source = %q, want %q", name, got, want)
			}
		}
	}
	load(t, "", "")
	load(t, "    credential_source: \"preseal\"\n", "preseal")
	for _, name := range []string{"AWSKMS", "GCPKMS", "AZUREKV"} {
		t.Setenv("XKMS_BACKENDS_"+name+"_CREDENTIAL_SOURCE", "instance")
	}
	load(t, "    credential_source: \"preseal\"\n", "instance")
}

// TestLoad_ACMEEnrollmentAllowLoopbackIdentifier pins the defaults-layer
// value of acme.enrollment.allow_loopback_identifier: a file that never
// mentions the key resolves to false, one that sets it true resolves to
// true, and XKMS_ACME_ENROLLMENT_ALLOW_LOOPBACK_IDENTIFIER=true wins over a
// file that says nothing (#140).
func TestLoad_ACMEEnrollmentAllowLoopbackIdentifier(t *testing.T) {
	t.Run("defaults layer is false", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ACME != nil && cfg.ACME.Enrollment.AllowLoopbackIdentifier {
			t.Fatalf("ACME.Enrollment.AllowLoopbackIdentifier = true, want false with no file key")
		}
	})

	t.Run("environment enables it with no acme section in the file", func(t *testing.T) {
		t.Setenv("XKMS_ACME_ENROLLMENT_ALLOW_LOOPBACK_IDENTIFIER", "true")
		cfg, err := Load(writeConfigBody(t, "", ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ACME == nil || !cfg.ACME.Enrollment.AllowLoopbackIdentifier {
			t.Fatalf("ACME = %+v, want Enrollment.AllowLoopbackIdentifier true from the environment", cfg.ACME)
		}
	})
}

// writeCAPasswordConfig writes a valid daemon configuration whose ca.identity
// carries the given per-key and keystore-level password lines (go-xkms#41),
// mirroring the shape of the shipped configs/xkmsd-dev.yaml ca: block.
func writeCAPasswordConfig(t *testing.T, keyPasswordLine, keystorePasswordLine string) string {
	t.Helper()

	content := `
server:
  rest_port: 8443
  grpc_port: 9443

protocols:
  rest: true
  grpc: true

logging:
  level: "info"
  format: "json"

tls:
  enabled: true
  server_cn: "localhost"

auth:
  enabled: false

datastore:
  engine: "pebble"
  path: "/data"

default_backend: "pkcs8"

backends:
  pkcs8:
    enabled: true
    path: "/data/pkcs8"

ca:
  identity:
    - subject:
        cn: "Test Root CA"
      valid: 10
      keys:
        - algorithm: "ECDSA"
          ecc:
            curve: "P-256"
` + keyPasswordLine + `
      keystore-type: "software"
      is-root: true
      keystores:
        software:
` + keystorePasswordLine + `
  selected-ca: 0
  default-validity-days: 365
`
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoad_CAKeyPassword_LoadsIntoSecretValueRaw proves that a plain-string
// ca.identity[*].keys[*].password still loads through Load's mapstructure
// chain into the field's SecretValue.Raw, unresolved — Load itself never
// resolves a secret reference, only stringToSecretValueHookFunc's decode
// (go-xkms#41).
func TestLoad_CAKeyPassword_LoadsIntoSecretValueRaw(t *testing.T) {
	path := writeCAPasswordConfig(t,
		`          password: "per-key-secret"`,
		`          password: "keystore-secret"`,
	)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(cfg.CA.Identity) != 1 || len(cfg.CA.Identity[0].Keys) != 1 {
		t.Fatalf("CA.Identity = %+v, want exactly one identity with one key", cfg.CA.Identity)
	}

	key := cfg.CA.Identity[0].Keys[0]
	if key.Password.Raw != "per-key-secret" {
		t.Fatalf("Keys[0].Password.Raw = %q, want %q", key.Password.Raw, "per-key-secret")
	}
	if key.Password.Strategy != "" {
		t.Fatalf("Keys[0].Password.Strategy = %q, want empty (unresolved — Load never resolves)", key.Password.Strategy)
	}

	software := cfg.CA.Identity[0].Keystores.Software
	if software == nil || software.Password.Raw != "keystore-secret" {
		t.Fatalf("Keystores.Software.Password.Raw = %+v, want %q", software, "keystore-secret")
	}
}

// TestLoad_CAKeyPassword_CredentialReferenceLoadsVerbatim proves that a
// "credential://..." reference string loads verbatim into Raw, exactly as a
// literal password does — Load's decode hook only stores the reference, it
// never dereferences it.
func TestLoad_CAKeyPassword_CredentialReferenceLoadsVerbatim(t *testing.T) {
	path := writeCAPasswordConfig(t,
		`          password: "credential://ca-key-pw"`,
		`          password: "credential://ca-keystore-pw"`,
	)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if got := cfg.CA.Identity[0].Keys[0].Password.Raw; got != "credential://ca-key-pw" {
		t.Fatalf("Keys[0].Password.Raw = %q, want the URI verbatim", got)
	}
	if got := cfg.CA.Identity[0].Keystores.Software.Password.Raw; got != "credential://ca-keystore-pw" {
		t.Fatalf("Keystores.Software.Password.Raw = %q, want the URI verbatim", got)
	}
}

// writeClusterCAKeyPassphraseConfig writes a valid daemon configuration whose
// cluster.raft_enrollment carries the given ca_key_passphrase line, mirroring
// writeCAPasswordConfig's shape for the same stringToSecretValueHookFunc path
// (go-xkms#587).
func writeClusterCAKeyPassphraseConfig(t *testing.T, passphraseLine string) string {
	t.Helper()

	content := `
server:
  rest_port: 8443
  grpc_port: 9443

protocols:
  rest: true
  grpc: true

logging:
  level: "info"
  format: "json"

tls:
  enabled: true

auth:
  enabled: false

datastore:
  engine: "pebble"
  path: "/data"

default_backend: "pkcs8"

backends:
  pkcs8:
    enabled: true
    path: "/data/pkcs8"

cluster:
  enabled: true
  node_id: 1
  raft_address: "10.0.0.1:63001"
  peers: "1=10.0.0.1:63001"
  raft_enrollment:
    ca_key_protection: "passphrase"
` + passphraseLine + `
`
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoad_ClusterCAKeyPassphrase_LoadsIntoSecretValueRaw proves that a
// plain-string cluster.raft_enrollment.ca_key_passphrase loads through Load's
// mapstructure chain into the field's SecretValue.Raw, unresolved — the same
// contract TestLoad_CAKeyPassword_LoadsIntoSecretValueRaw proves for the CA
// identity passwords (go-xkms#587, go-xkms#41).
func TestLoad_ClusterCAKeyPassphrase_LoadsIntoSecretValueRaw(t *testing.T) {
	path := writeClusterCAKeyPassphraseConfig(t, `    ca_key_passphrase: "cluster-ca-secret"`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	sv := cfg.Cluster.RaftEnrollment.CAKeyPassphrase
	if sv.Raw != "cluster-ca-secret" {
		t.Fatalf("CAKeyPassphrase.Raw = %q, want %q", sv.Raw, "cluster-ca-secret")
	}
	if sv.Strategy != "" {
		t.Fatalf("CAKeyPassphrase.Strategy = %q, want empty (unresolved — Load never resolves)", sv.Strategy)
	}
}

// TestLoad_ClusterCAKeyPassphrase_CredentialReferenceLoadsVerbatim proves
// that a "credential://..." reference loads verbatim into Raw, exactly as a
// literal passphrase does — Load's decode hook only stores the reference, it
// never dereferences it. Server.resolveClusterCAKeyPassphrase performs the
// actual resolution at cluster CA key-strategy setup.
func TestLoad_ClusterCAKeyPassphrase_CredentialReferenceLoadsVerbatim(t *testing.T) {
	path := writeClusterCAKeyPassphraseConfig(t, `    ca_key_passphrase: "credential://cluster-ca-pw"`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if got := cfg.Cluster.RaftEnrollment.CAKeyPassphrase.Raw; got != "credential://cluster-ca-pw" {
		t.Fatalf("CAKeyPassphrase.Raw = %q, want the URI verbatim", got)
	}
}

// TestStringToSecretValueHookFunc exercises the mapstructure decode hook
// directly: a string decoding into a SecretValue field stores the reference
// unresolved in Raw, and every other type combination passes data through
// unchanged so the hook composes safely with mapstructure's other hooks and
// its default struct/scalar decoding (go-xkms#41).
func TestStringToSecretValueHookFunc(t *testing.T) {
	secretValueRT := reflect.TypeOf(types.SecretValue{})
	stringRT := reflect.TypeOf("")
	intRT := reflect.TypeOf(0)

	t.Run("string to SecretValue stores Raw unresolved", func(t *testing.T) {
		out, err := stringToSecretValueHookFunc(stringRT, secretValueRT, "credential://x")
		if err != nil {
			t.Fatalf("stringToSecretValueHookFunc() error = %v", err)
		}
		sv, ok := out.(types.SecretValue)
		if !ok {
			t.Fatalf("stringToSecretValueHookFunc() returned %T, want types.SecretValue", out)
		}
		if sv.Raw != "credential://x" || sv.Strategy != "" {
			t.Fatalf("got SecretValue{Raw: %q, Strategy: %q}, want Raw=credential://x, Strategy empty", sv.Raw, sv.Strategy)
		}
	})

	t.Run("non-SecretValue destination passes data through", func(t *testing.T) {
		out, err := stringToSecretValueHookFunc(stringRT, stringRT, "unchanged")
		if err != nil {
			t.Fatalf("stringToSecretValueHookFunc() error = %v", err)
		}
		if out != "unchanged" {
			t.Fatalf("stringToSecretValueHookFunc() = %v, want data passed through unchanged", out)
		}
	})

	t.Run("non-string source passes data through", func(t *testing.T) {
		out, err := stringToSecretValueHookFunc(intRT, secretValueRT, 42)
		if err != nil {
			t.Fatalf("stringToSecretValueHookFunc() error = %v", err)
		}
		if out != 42 {
			t.Fatalf("stringToSecretValueHookFunc() = %v, want data passed through unchanged", out)
		}
	})
}

// TestWalkYAMLKeys_SecretValueTreatedAsLeaf proves walkYAMLKeys registers a
// types.SecretValue field as one leaf key rather than descending into its
// unexported enclave field and registering zero keys for it — the defect
// that would silently drop a SecretValue field from environment-variable
// resolution (go-xkms#41). Today's two SecretValue fields live inside
// ca.Identity, itself under a slice walkYAMLKeys never descends into, so this
// exercises the guard directly against a struct shaped to need it.
func TestWalkYAMLKeys_SecretValueTreatedAsLeaf(t *testing.T) {
	type withSecret struct {
		Name   string            `yaml:"name"`
		Secret types.SecretValue `yaml:"secret"`
	}

	var got []string
	visit := func(key ...string) error {
		got = append(got, key[0])
		return nil
	}

	if err := walkYAMLKeys(reflect.TypeOf(withSecret{}), "", visit); err != nil {
		t.Fatalf("walkYAMLKeys() error = %v", err)
	}

	want := []string{"name", "secret"}
	if len(got) != len(want) {
		t.Fatalf("walkYAMLKeys() visited %v, want exactly %v (secret must be one leaf, not zero keys from descending into it)", got, want)
	}
	for i, k := range want {
		if got[i] != k {
			t.Fatalf("walkYAMLKeys() visited %v, want %v", got, want)
		}
	}
}

// TestLoad_ACMEReuseTLSInFile_Rejected proves Load rejects a configuration
// file that still sets the removed acme.reuse_tls field with a typed
// *RemovedFieldError, rather than silently dropping the deleted key
// (go-xkms#694): the field was never functional (buildACMETLSConfig refused
// it at start-up with "not yet supported"), so an operator's file setting it
// must fail loudly at load time instead of appearing to take effect.
func TestLoad_ACMEReuseTLSInFile_Rejected(t *testing.T) {
	path := writeConfigBody(t, "", "")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture config: %v", err)
	}
	data = append(data, []byte("\nacme:\n  reuse_tls: true\n")...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("append acme.reuse_tls: %v", err)
	}

	cfg, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want *RemovedFieldError for acme.reuse_tls")
	}
	if cfg != nil {
		t.Fatalf("Load() = %+v, want nil on error", cfg)
	}
	var removed *RemovedFieldError
	if !errors.As(err, &removed) {
		t.Fatalf("Load() error = %v (%T), want it to unwrap to *RemovedFieldError", err, err)
	}
	if removed.Field != "acme.reuse_tls" {
		t.Fatalf("RemovedFieldError.Field = %q, want %q", removed.Field, "acme.reuse_tls")
	}
	if removed.Replacement == "" {
		t.Fatal("RemovedFieldError.Replacement is empty, want it to name what to use instead")
	}
}

// TestLoad_ACMEReuseTLSViaEnv_Rejected proves the same rejection holds for
// the environment variable a stale deployment might still set
// (XKMS_ACME_REUSE_TLS), not only the file, mirroring the barrier.passphrase
// coverage below for the field go-xkms#694 removed.
func TestLoad_ACMEReuseTLSViaEnv_Rejected(t *testing.T) {
	t.Setenv("XKMS_ACME_REUSE_TLS", "true")

	cfg, err := Load(writeConfigBody(t, "", ""))
	if err == nil {
		t.Fatal("Load() error = nil, want *RemovedFieldError for XKMS_ACME_REUSE_TLS")
	}
	if cfg != nil {
		t.Fatalf("Load() = %+v, want nil on error", cfg)
	}
	var removed *RemovedFieldError
	if !errors.As(err, &removed) {
		t.Fatalf("Load() error = %v, want it to unwrap to *RemovedFieldError", err)
	}
	if removed.Field != "acme.reuse_tls" {
		t.Fatalf("RemovedFieldError.Field = %q, want %q", removed.Field, "acme.reuse_tls")
	}
}

// TestLoad_ACMEReuseTLSAbsent_Succeeds proves a configuration file that never
// mentions the removed acme.reuse_tls key loads normally: rejectRemovedFields
// must not flag a key that is simply absent.
func TestLoad_ACMEReuseTLSAbsent_Succeeds(t *testing.T) {
	cfg, err := Load(writeConfigBody(t, "", ""))
	if err != nil {
		t.Fatalf("Load() error = %v, want nil when acme.reuse_tls is not set", err)
	}
	if cfg == nil {
		t.Fatal("Load() = nil, want a config")
	}
}

// TestRemovedFieldError_Error pins the rendered message shape.
func TestRemovedFieldError_Error(t *testing.T) {
	err := &RemovedFieldError{Field: "acme.reuse_tls", Replacement: "see docs"}
	want := `config: "acme.reuse_tls" was removed: see docs`
	if got := err.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

// TestLoad_BarrierPassphraseInFile_Rejected proves go-xkms#653: an old
// config file that still sets the removed barrier.passphrase field fails
// Load with a typed *RemovedFieldError naming the field and the
// replacement, rather than the key being silently dropped by mapstructure
// because it no longer names a struct field.
func TestLoad_BarrierPassphraseInFile_Rejected(t *testing.T) {
	path := writeServerConfig(t, `
barrier:
  enabled: true
  strategy: "passphrase"
  passphrase: "stale-boot-secret"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want *RemovedFieldError for barrier.passphrase")
	}

	var removed *RemovedFieldError
	if !errors.As(err, &removed) {
		t.Fatalf("Load() error = %v, want it to unwrap to *RemovedFieldError", err)
	}
	if removed.Field != "barrier.passphrase" {
		t.Fatalf("RemovedFieldError.Field = %q, want %q", removed.Field, "barrier.passphrase")
	}
	if removed.Replacement == "" {
		t.Fatal("RemovedFieldError.Replacement is empty, want it to name what to use instead")
	}
	for _, want := range []string{"/v1/barrier/unseal", "qrdb barrier unseal", "qrdb barrier quorum"} {
		if !strings.Contains(removed.Replacement, want) {
			t.Errorf("RemovedFieldError.Replacement = %q, want it to name %q", removed.Replacement, want)
		}
	}
	if strings.Contains(removed.Replacement, "xkmsctl") {
		t.Errorf("RemovedFieldError.Replacement = %q names xkmsctl, which has no barrier command", removed.Replacement)
	}
}

// TestLoad_BarrierPassphraseViaEnv_Rejected proves the same rejection holds
// for the environment variable a stale deployment might still set
// (XKMS_BARRIER_PASSPHRASE), not only the file: go-xkms#653 removed every
// config-sourced avenue for the field, not just the YAML key.
func TestLoad_BarrierPassphraseViaEnv_Rejected(t *testing.T) {
	t.Setenv("XKMS_BARRIER_PASSPHRASE", "stale-boot-secret")

	path := writeServerConfig(t, `
barrier:
  enabled: true
  strategy: "passphrase"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want *RemovedFieldError for XKMS_BARRIER_PASSPHRASE")
	}

	var removed *RemovedFieldError
	if !errors.As(err, &removed) {
		t.Fatalf("Load() error = %v, want it to unwrap to *RemovedFieldError", err)
	}
	if removed.Field != "barrier.passphrase" {
		t.Fatalf("RemovedFieldError.Field = %q, want %q", removed.Field, "barrier.passphrase")
	}
}

// TestLoad_BarrierWithoutPassphrase_Succeeds proves the replacement config
// shape (no passphrase field at all) loads cleanly, so the rejection above
// is scoped to the removed field and not to the barrier section generally.
func TestLoad_BarrierWithoutPassphrase_Succeeds(t *testing.T) {
	path := writeServerConfig(t, `
barrier:
  enabled: true
  strategy: "passphrase"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	if !cfg.Barrier.Enabled {
		t.Fatal("cfg.Barrier.Enabled = false, want true")
	}
	if cfg.Barrier.Strategy != "passphrase" {
		t.Fatalf("cfg.Barrier.Strategy = %q, want %q", cfg.Barrier.Strategy, "passphrase")
	}
}

// TestLoad_ACMEChallengesAllowPrivateTargets pins the defaults-layer value of
// acme.challenges.allow_private_targets: a file that never mentions the key
// resolves to false, so challenge validation refuses reserved addresses
// unless the operator opts in, and
// XKMS_ACME_CHALLENGES_ALLOW_PRIVATE_TARGETS=true enables it (#1172).
func TestLoad_ACMEChallengesAllowPrivateTargets(t *testing.T) {
	t.Run("defaults layer is false", func(t *testing.T) {
		cfg, err := Load(writeConfigBody(t, "", ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ACME != nil && cfg.ACME.Challenges.AllowPrivateTargets {
			t.Fatalf("ACME.Challenges.AllowPrivateTargets = true, want false with no file key")
		}
	})

	t.Run("environment enables it with no acme section in the file", func(t *testing.T) {
		t.Setenv("XKMS_ACME_CHALLENGES_ALLOW_PRIVATE_TARGETS", "true")
		cfg, err := Load(writeConfigBody(t, "", ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ACME == nil || !cfg.ACME.Challenges.AllowPrivateTargets {
			t.Fatalf("ACME = %+v, want Challenges.AllowPrivateTargets true from the environment", cfg.ACME)
		}
	})
}
