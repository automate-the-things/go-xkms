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

package module

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg == nil {
		t.Fatal("DefaultConfig() returned nil")
	}

	if cfg.Target != DefaultTarget {
		t.Errorf("DefaultConfig().Target = %q, want %q", cfg.Target, DefaultTarget)
	}

	if cfg.Timeout != DefaultTimeout {
		t.Errorf("DefaultConfig().Timeout = %v, want %v", cfg.Timeout, DefaultTimeout)
	}

	if cfg.TLS.Enabled {
		t.Error("DefaultConfig().TLS.Enabled = true, want false")
	}
}

func TestConfig_SetDefaults(t *testing.T) {
	tests := []struct {
		name   string
		config *Config
		check  func(*testing.T, *Config)
	}{
		{
			name:   "empty config gets defaults",
			config: &Config{},
			check: func(t *testing.T, c *Config) {
				if c.Target != DefaultTarget {
					t.Errorf("Target = %q, want %q", c.Target, DefaultTarget)
				}
				if c.Timeout != DefaultTimeout {
					t.Errorf("Timeout = %v, want %v", c.Timeout, DefaultTimeout)
				}
				// SetDefaults must also fill DefaultBackend and StorageType --
				// previously a no-op for these two fields, which left
				// Validate()'s backend-availability check failing on a config
				// that only ever set Target.
				if c.DefaultBackend != DefaultBackend {
					t.Errorf("DefaultBackend = %q, want %q", c.DefaultBackend, DefaultBackend)
				}
				if c.StorageType != StorageTypeMemory {
					t.Errorf("StorageType = %q, want %q", c.StorageType, StorageTypeMemory)
				}
			},
		},
		{
			name: "existing values preserved",
			config: &Config{
				Target:  "dns:///custom:8080",
				Timeout: 60 * time.Second,
			},
			check: func(t *testing.T, c *Config) {
				if c.Target != "dns:///custom:8080" {
					t.Errorf("Target = %q, want %q", c.Target, "dns:///custom:8080")
				}
				if c.Timeout != 60*time.Second {
					t.Errorf("Timeout = %v, want %v", c.Timeout, 60*time.Second)
				}
			},
		},
		{
			name: "partial config gets remaining defaults",
			config: &Config{
				Target: "localhost:9000",
			},
			check: func(t *testing.T, c *Config) {
				if c.Target != "localhost:9000" {
					t.Errorf("Target = %q, want %q", c.Target, "localhost:9000")
				}
				if c.Timeout != DefaultTimeout {
					t.Errorf("Timeout = %v, want %v", c.Timeout, DefaultTimeout)
				}
				if c.DefaultBackend != DefaultBackend {
					t.Errorf("DefaultBackend = %q, want %q", c.DefaultBackend, DefaultBackend)
				}
				if c.StorageType != StorageTypeMemory {
					t.Errorf("StorageType = %q, want %q", c.StorageType, StorageTypeMemory)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.config.SetDefaults()
			tt.check(t, tt.config)
		})
	}
}

func TestConfig_Validate(t *testing.T) {
	// Create temporary files for TLS testing
	tempDir := t.TempDir()
	certFile := filepath.Join(tempDir, "cert.pem")
	keyFile := filepath.Join(tempDir, "key.pem")
	caFile := filepath.Join(tempDir, "ca.pem")

	if err := os.WriteFile(certFile, []byte("cert"), 0600); err != nil {
		t.Fatalf("failed to create cert file: %v", err)
	}
	if err := os.WriteFile(keyFile, []byte("key"), 0600); err != nil {
		t.Fatalf("failed to create key file: %v", err)
	}
	if err := os.WriteFile(caFile, []byte("ca"), 0600); err != nil {
		t.Fatalf("failed to create ca file: %v", err)
	}

	tests := []struct {
		name    string
		config  *Config
		wantErr bool
		errType error
	}{
		{
			name:    "nil config",
			config:  nil,
			wantErr: true,
			errType: ErrNilConfig,
		},
		{
			name: "valid unix socket target",
			config: &Config{
				Target:         "unix:///var/run/xkms.sock",
				Timeout:        30 * time.Second,
				DefaultBackend: DefaultBackend,
			},
			wantErr: false,
		},
		{
			// A dns:/// target is remote (not unix://), so the mandatory-TLS
			// guard requires either TLS or the explicit test/dev opt-out; this
			// case is about target-format acceptance, not transport security,
			// so it uses the opt-out.
			name: "valid dns target",
			config: &Config{
				Target:                 "dns:///localhost:9000",
				Timeout:                30 * time.Second,
				AllowInsecureTransport: true,
				DefaultBackend:         DefaultBackend,
			},
			wantErr: false,
		},
		{
			name: "valid host:port target",
			config: &Config{
				Target:                 "localhost:9000",
				Timeout:                30 * time.Second,
				AllowInsecureTransport: true,
				DefaultBackend:         DefaultBackend,
			},
			wantErr: false,
		},
		{
			name: "empty target",
			config: &Config{
				Target:  "",
				Timeout: 30 * time.Second,
			},
			wantErr: true,
			errType: ErrEmptyTarget,
		},
		{
			name: "invalid target format",
			config: &Config{
				Target:  "invalid",
				Timeout: 30 * time.Second,
			},
			wantErr: true,
			errType: ErrInvalidTarget,
		},
		{
			name: "invalid port in target",
			config: &Config{
				Target:  "localhost:99999",
				Timeout: 30 * time.Second,
			},
			wantErr: true,
			errType: ErrInvalidTarget,
		},
		{
			name: "invalid port not a number",
			config: &Config{
				Target:  "localhost:abc",
				Timeout: 30 * time.Second,
			},
			wantErr: true,
			errType: ErrInvalidTarget,
		},
		{
			name: "empty host in target",
			config: &Config{
				Target:  ":9000",
				Timeout: 30 * time.Second,
			},
			wantErr: true,
			errType: ErrInvalidTarget,
		},
		{
			// The target is remote and TLS is disabled, so without the
			// opt-out this would trip the mandatory-TLS guard before ever
			// reaching the timeout check. Set the opt-out so the case still
			// isolates timeout validation.
			name: "negative timeout",
			config: &Config{
				Target:                 "localhost:9000",
				Timeout:                -1 * time.Second,
				AllowInsecureTransport: true,
			},
			wantErr: true,
			errType: ErrInvalidTimeout,
		},
		{
			name: "zero timeout is valid",
			config: &Config{
				Target:                 "localhost:9000",
				Timeout:                0,
				AllowInsecureTransport: true,
				DefaultBackend:         DefaultBackend,
			},
			wantErr: false,
		},
		{
			name: "TLS enabled with valid files",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled:  true,
					CertFile: certFile,
					KeyFile:  keyFile,
					CAFile:   caFile,
				},
				DefaultBackend: DefaultBackend,
			},
			wantErr: false,
		},
		{
			name: "TLS enabled with cert but no key",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled:  true,
					CertFile: certFile,
				},
			},
			wantErr: true,
			errType: ErrMissingTLSKey,
		},
		{
			name: "TLS enabled with key but no cert",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled: true,
					KeyFile: keyFile,
				},
			},
			wantErr: true,
			errType: ErrMissingTLSCert,
		},
		{
			name: "TLS enabled with non-existent cert",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled:  true,
					CertFile: "/nonexistent/cert.pem",
					KeyFile:  keyFile,
				},
			},
			wantErr: true,
			errType: ErrTLSCertNotFound,
		},
		{
			name: "TLS enabled with non-existent key",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled:  true,
					CertFile: certFile,
					KeyFile:  "/nonexistent/key.pem",
				},
			},
			wantErr: true,
			errType: ErrTLSKeyNotFound,
		},
		{
			name: "TLS enabled with non-existent CA",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled:  true,
					CertFile: certFile,
					KeyFile:  keyFile,
					CAFile:   "/nonexistent/ca.pem",
				},
			},
			wantErr: true,
			errType: ErrTLSCANotFound,
		},
		{
			name: "TLS disabled ignores missing files",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled:  false,
					CertFile: "/nonexistent/cert.pem",
					KeyFile:  "/nonexistent/key.pem",
				},
				AllowInsecureTransport: true,
				DefaultBackend:         DefaultBackend,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Config.Validate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && tt.errType != nil {
				if !errors.Is(err, tt.errType) {
					t.Errorf("Config.Validate() error = %v, want %v", err, tt.errType)
				}
			}
		})
	}
}

func TestConfig_Validate_TargetFormats(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		wantErr bool
	}{
		{"unix socket", "unix:///var/run/xkms.sock", false},
		{"unix socket short path", "unix:///k.sock", false},
		{"empty unix socket path", "unix://", true},
		{"dns with host and port", "dns:///localhost:9000", false},
		{"dns with domain", "dns:///xkms.example.com:443", false},
		{"empty dns address", "dns://", true},
		{"host:port", "localhost:9000", false},
		{"ip:port", "127.0.0.1:9000", false},
		{"port 1", "localhost:1", false},
		{"port 65535", "localhost:65535", false},
		{"port 0", "localhost:0", true},
		{"port too high", "localhost:65536", true},
		{"multiple colons", "local:host:9000", true},
		{"no scheme or port", "localhost", true},
		{"empty string", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// This test is about target-format acceptance, not transport
			// security or backend availability, so the mandatory-TLS guard
			// and the compiled-backend check are opted out of / satisfied
			// unconditionally. Neither affects the wantErr:true cases, which
			// all fail earlier in validateTarget.
			cfg := &Config{
				Target:                 tt.target,
				Timeout:                30 * time.Second,
				AllowInsecureTransport: true,
				DefaultBackend:         DefaultBackend,
			}
			err := cfg.Validate()
			// Handle empty target special case
			if tt.target == "" {
				if !errors.Is(err, ErrEmptyTarget) {
					t.Errorf("expected ErrEmptyTarget for empty target, got %v", err)
				}
				return
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("Config.Validate() with target %q: error = %v, wantErr %v", tt.target, err, tt.wantErr)
			}
		})
	}
}

func TestLoadFromEnv(t *testing.T) {
	// Save and restore environment
	saveEnv := func(keys ...string) func() {
		saved := make(map[string]string)
		for _, k := range keys {
			saved[k] = os.Getenv(k)
		}
		return func() {
			for k, v := range saved {
				if v == "" {
					_ = os.Unsetenv(k)
				} else {
					_ = os.Setenv(k, v)
				}
			}
		}
	}

	t.Run("all environment variables", func(t *testing.T) {
		restore := saveEnv(EnvTarget, EnvTLSEnabled, EnvTLSCert, EnvTLSKey, EnvTLSCA, EnvTimeout)
		defer restore()

		_ = os.Setenv(EnvTarget, "dns:///test:8080")
		_ = os.Setenv(EnvTLSEnabled, "true")
		_ = os.Setenv(EnvTLSCert, "/path/to/cert.pem")
		_ = os.Setenv(EnvTLSKey, "/path/to/key.pem")
		_ = os.Setenv(EnvTLSCA, "/path/to/ca.pem")
		_ = os.Setenv(EnvTimeout, "60s")

		cfg := LoadFromEnv()

		if cfg.Target != "dns:///test:8080" {
			t.Errorf("Target = %q, want %q", cfg.Target, "dns:///test:8080")
		}
		if !cfg.TLS.Enabled {
			t.Error("TLS.Enabled = false, want true")
		}
		if cfg.TLS.CertFile != "/path/to/cert.pem" {
			t.Errorf("TLS.CertFile = %q, want %q", cfg.TLS.CertFile, "/path/to/cert.pem")
		}
		if cfg.TLS.KeyFile != "/path/to/key.pem" {
			t.Errorf("TLS.KeyFile = %q, want %q", cfg.TLS.KeyFile, "/path/to/key.pem")
		}
		if cfg.TLS.CAFile != "/path/to/ca.pem" {
			t.Errorf("TLS.CAFile = %q, want %q", cfg.TLS.CAFile, "/path/to/ca.pem")
		}
		if cfg.Timeout != 60*time.Second {
			t.Errorf("Timeout = %v, want %v", cfg.Timeout, 60*time.Second)
		}
	})

	t.Run("no environment variables uses defaults", func(t *testing.T) {
		restore := saveEnv(EnvTarget, EnvTLSEnabled, EnvTLSCert, EnvTLSKey, EnvTLSCA, EnvTimeout)
		defer restore()

		_ = os.Unsetenv(EnvTarget)
		_ = os.Unsetenv(EnvTLSEnabled)
		_ = os.Unsetenv(EnvTLSCert)
		_ = os.Unsetenv(EnvTLSKey)
		_ = os.Unsetenv(EnvTLSCA)
		_ = os.Unsetenv(EnvTimeout)

		cfg := LoadFromEnv()

		if cfg.Target != DefaultTarget {
			t.Errorf("Target = %q, want %q", cfg.Target, DefaultTarget)
		}
		if cfg.Timeout != DefaultTimeout {
			t.Errorf("Timeout = %v, want %v", cfg.Timeout, DefaultTimeout)
		}
	})

	t.Run("boolean parsing variations", func(t *testing.T) {
		restore := saveEnv(EnvTLSEnabled)
		defer restore()

		boolTests := []struct {
			value string
			want  bool
		}{
			{"true", true},
			{"TRUE", true},
			{"True", true},
			{"1", true},
			{"yes", true},
			{"YES", true},
			{"on", true},
			{"ON", true},
			{"false", false},
			{"FALSE", false},
			{"0", false},
			{"no", false},
			{"off", false},
			{"invalid", false},
			{"", false},
		}

		for _, bt := range boolTests {
			_ = os.Setenv(EnvTLSEnabled, bt.value)
			cfg := LoadFromEnv()
			if cfg.TLS.Enabled != bt.want {
				t.Errorf("TLS.Enabled with %q = %v, want %v", bt.value, cfg.TLS.Enabled, bt.want)
			}
		}
	})

	t.Run("invalid timeout uses default", func(t *testing.T) {
		restore := saveEnv(EnvTimeout)
		defer restore()

		_ = os.Setenv(EnvTimeout, "invalid")
		cfg := LoadFromEnv()

		if cfg.Timeout != DefaultTimeout {
			t.Errorf("Timeout = %v, want %v (default)", cfg.Timeout, DefaultTimeout)
		}
	})
}

func TestLoadFromFile(t *testing.T) {
	t.Run("valid config file", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `# PKCS#11 Module Configuration
target = dns:///xkms.local:9000
tls_enabled = true
tls_cert = /etc/xkms/client.crt
tls_key = /etc/xkms/client.key
tls_ca = /etc/xkms/ca.crt
timeout = 45s
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		cfg, err := LoadFromFile(configFile)
		if err != nil {
			t.Fatalf("LoadFromFile() error = %v", err)
		}

		if cfg.Target != "dns:///xkms.local:9000" {
			t.Errorf("Target = %q, want %q", cfg.Target, "dns:///xkms.local:9000")
		}
		if !cfg.TLS.Enabled {
			t.Error("TLS.Enabled = false, want true")
		}
		if cfg.TLS.CertFile != "/etc/xkms/client.crt" {
			t.Errorf("TLS.CertFile = %q, want %q", cfg.TLS.CertFile, "/etc/xkms/client.crt")
		}
		if cfg.TLS.KeyFile != "/etc/xkms/client.key" {
			t.Errorf("TLS.KeyFile = %q, want %q", cfg.TLS.KeyFile, "/etc/xkms/client.key")
		}
		if cfg.TLS.CAFile != "/etc/xkms/ca.crt" {
			t.Errorf("TLS.CAFile = %q, want %q", cfg.TLS.CAFile, "/etc/xkms/ca.crt")
		}
		if cfg.Timeout != 45*time.Second {
			t.Errorf("Timeout = %v, want %v", cfg.Timeout, 45*time.Second)
		}
	})

	t.Run("config file with comments and empty lines", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `# This is a comment
; This is also a comment

target = localhost:9000

# Another comment
timeout = 10s
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		cfg, err := LoadFromFile(configFile)
		if err != nil {
			t.Fatalf("LoadFromFile() error = %v", err)
		}

		if cfg.Target != "localhost:9000" {
			t.Errorf("Target = %q, want %q", cfg.Target, "localhost:9000")
		}
		if cfg.Timeout != 10*time.Second {
			t.Errorf("Timeout = %v, want %v", cfg.Timeout, 10*time.Second)
		}
	})

	t.Run("config file with quoted values", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `target = "dns:///host:9000"
tls_cert = '/path/with spaces/cert.pem'
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		cfg, err := LoadFromFile(configFile)
		if err != nil {
			t.Fatalf("LoadFromFile() error = %v", err)
		}

		if cfg.Target != "dns:///host:9000" {
			t.Errorf("Target = %q, want %q", cfg.Target, "dns:///host:9000")
		}
		if cfg.TLS.CertFile != "/path/with spaces/cert.pem" {
			t.Errorf("TLS.CertFile = %q, want %q", cfg.TLS.CertFile, "/path/with spaces/cert.pem")
		}
	})

	t.Run("non-existent file", func(t *testing.T) {
		_, err := LoadFromFile("/nonexistent/config.conf")
		if err == nil {
			t.Error("LoadFromFile() expected error for non-existent file")
		}
		if !errors.Is(err, ErrConfigFileOpen) {
			t.Errorf("LoadFromFile() error = %v, want ErrConfigFileOpen", err)
		}
	})

	// TestLoadFromFile/rejects group- and world-readable config files is a
	// regression test for the config-file permission check: the INI format
	// accepts so_pin/user_pin in cleartext (see setField), so a config file
	// readable by anyone other than its owner leaks a credential to every
	// other account on the host.
	t.Run("rejects group- and world-readable config files", func(t *testing.T) {
		tempDir := t.TempDir()

		modes := []os.FileMode{0640, 0644, 0664, 0666}
		for _, mode := range modes {
			mode := mode
			t.Run(mode.String(), func(t *testing.T) {
				configFile := filepath.Join(tempDir, "insecure-"+mode.String()+".conf")
				content := "target = unix:///var/run/xkms.sock\n"
				if err := os.WriteFile(configFile, []byte(content), mode); err != nil {
					t.Fatalf("failed to write config file: %v", err)
				}
				// os.WriteFile applies umask, so pin the exact mode we want
				// to test regardless of the host's umask.
				if err := os.Chmod(configFile, mode); err != nil {
					t.Fatalf("failed to chmod config file: %v", err)
				}

				_, err := LoadFromFile(configFile)
				if err == nil {
					t.Fatalf("LoadFromFile() expected error for config file with mode %s", mode)
				}
				if !errors.Is(err, ErrConfigFilePermissions) {
					t.Errorf("LoadFromFile() error = %v, want ErrConfigFilePermissions", err)
				}
			})
		}
	})

	t.Run("accepts an owner-only-readable config file", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "secure.conf")
		content := "target = unix:///var/run/xkms.sock\n"
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		cfg, err := LoadFromFile(configFile)
		if err != nil {
			t.Fatalf("LoadFromFile() unexpected error for mode 0600: %v", err)
		}
		if cfg.Target != "unix:///var/run/xkms.sock" {
			t.Errorf("Target = %q, want %q", cfg.Target, "unix:///var/run/xkms.sock")
		}
	})

	t.Run("invalid line format", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `target = localhost:9000
invalid line without equals
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		_, err := LoadFromFile(configFile)
		if err == nil {
			t.Error("LoadFromFile() expected error for invalid format")
		}
		if !errors.Is(err, ErrConfigFileParse) {
			t.Errorf("LoadFromFile() error = %v, want ErrConfigFileParse", err)
		}
	})

	t.Run("unknown key", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `target = localhost:9000
unknown_key = value
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		_, err := LoadFromFile(configFile)
		if err == nil {
			t.Error("LoadFromFile() expected error for unknown key")
		}
		if !errors.Is(err, ErrConfigFileParse) {
			t.Errorf("LoadFromFile() error = %v, want ErrConfigFileParse", err)
		}
	})

	t.Run("unknown key is reported by its line number", func(t *testing.T) {
		configFile := filepath.Join(t.TempDir(), "pkcs11.conf")
		content := "target = localhost:9000\nuser_pin: opened=sesame\n"
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		_, err := LoadFromFile(configFile)
		if !errors.Is(err, ErrConfigFileParse) {
			t.Fatalf("LoadFromFile() error = %v, want ErrConfigFileParse", err)
		}
		if !strings.Contains(err.Error(), "line 2: unknown configuration key") {
			t.Errorf("LoadFromFile() error = %q, want the number of the line", err)
		}
		for _, text := range []string{"user_pin", "opened", "sesame"} {
			if strings.Contains(err.Error(), text) {
				t.Errorf("LoadFromFile() error = %q repeats %q from the line", err, text)
			}
		}
	})

	t.Run("invalid timeout duration", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `target = localhost:9000
timeout = invalid
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		_, err := LoadFromFile(configFile)
		if err == nil {
			t.Error("LoadFromFile() expected error for invalid timeout")
		}
		if !errors.Is(err, ErrConfigFileParse) {
			t.Errorf("LoadFromFile() error = %v, want ErrConfigFileParse", err)
		}
	})
}

func TestLoadWithPath(t *testing.T) {
	// Save and restore environment
	envVars := []string{EnvTarget, EnvTLSEnabled, EnvTLSCert, EnvTLSKey, EnvTLSCA, EnvTimeout, EnvAllowInsecureTransport}
	saved := make(map[string]string)
	for _, k := range envVars {
		saved[k] = os.Getenv(k)
		_ = os.Unsetenv(k)
	}
	defer func() {
		for k, v := range saved {
			if v == "" {
				_ = os.Unsetenv(k)
			} else {
				_ = os.Setenv(k, v)
			}
		}
	}()

	t.Run("file exists with env override", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		// target is a remote (non-unix://) address with TLS disabled, so the
		// mandatory-TLS guard requires the explicit opt-out for Validate() to
		// succeed; DefaultBackend is left unset here to prove SetDefaults()
		// fills it in before Validate() runs.
		content := `target = localhost:8000
timeout = 20s
allow_insecure_transport = true
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		// Environment override
		_ = os.Setenv(EnvTarget, "localhost:9000")

		cfg, err := LoadWithPath(configFile)
		if err != nil {
			t.Fatalf("LoadWithPath() error = %v", err)
		}

		// Environment should override file
		if cfg.Target != "localhost:9000" {
			t.Errorf("Target = %q, want %q (from env)", cfg.Target, "localhost:9000")
		}
		// File value should be used for non-overridden
		if cfg.Timeout != 20*time.Second {
			t.Errorf("Timeout = %v, want %v (from file)", cfg.Timeout, 20*time.Second)
		}

		_ = os.Unsetenv(EnvTarget)
	})

	t.Run("file does not exist uses defaults and env", func(t *testing.T) {
		_ = os.Setenv(EnvTarget, "localhost:7000")
		// localhost:7000 is remote with TLS disabled; opt out of the
		// mandatory-TLS guard so this case still isolates env-override
		// behavior. DefaultBackend needs no such override: DefaultConfig()
		// already fills it via SetDefaults().
		_ = os.Setenv(EnvAllowInsecureTransport, "true")

		cfg, err := LoadWithPath("/nonexistent/config.conf")
		if err != nil {
			t.Fatalf("LoadWithPath() error = %v", err)
		}

		if cfg.Target != "localhost:7000" {
			t.Errorf("Target = %q, want %q (from env)", cfg.Target, "localhost:7000")
		}
		if cfg.Timeout != DefaultTimeout {
			t.Errorf("Timeout = %v, want %v (default)", cfg.Timeout, DefaultTimeout)
		}

		_ = os.Unsetenv(EnvTarget)
		_ = os.Unsetenv(EnvAllowInsecureTransport)
	})

	t.Run("validation error", func(t *testing.T) {
		tempDir := t.TempDir()
		configFile := filepath.Join(tempDir, "pkcs11.conf")

		content := `target = invalid
`
		if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write config file: %v", err)
		}

		_, err := LoadWithPath(configFile)
		if err == nil {
			t.Error("LoadWithPath() expected validation error")
		}
	})
}

func TestConfig_String(t *testing.T) {
	tests := []struct {
		name   string
		config *Config
		want   []string
	}{
		{
			name: "basic config",
			config: &Config{
				Target:  "localhost:9000",
				Timeout: 30 * time.Second,
				TLS: TLSConfig{
					Enabled: false,
				},
			},
			want: []string{"localhost:9000", "disabled", "30s"},
		},
		{
			name: "TLS enabled",
			config: &Config{
				Target:  "dns:///secure:443",
				Timeout: 60 * time.Second,
				TLS: TLSConfig{
					Enabled:  true,
					CertFile: "/secret/cert.pem",
					KeyFile:  "/secret/key.pem",
				},
			},
			want: []string{"dns:///secure:443", "enabled", "1m0s"},
		},
		{
			name:   "target with credentials",
			config: &Config{Target: "quic://alice@secure:443?key=opened"},
			want:   []string{"Target: quic://secure:443,"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.config.String()
			for _, w := range tt.want {
				if !strings.Contains(result, w) {
					t.Errorf("Config.String() = %q, missing %q", result, w)
				}
			}
			// Ensure sensitive paths are not exposed (just the status)
			if strings.Contains(result, "/secret/") {
				t.Error("Config.String() should not expose file paths")
			}
		})
	}
}

func TestSafeTarget(t *testing.T) {
	for target, want := range map[string]string{
		"unix:///run/xkms.sock":               "unix:///run/xkms.sock",
		"unix:///run/xkms.sock?key=opened#s":  "unix:///run/xkms.sock",
		"unix:///run/xkms.sock#secret":        "unix:///run/xkms.sock",
		"unix://alice:secret@run/xkms.sock":   "unix://run/xkms.sock",
		"/run/a@b?c#d.sock":                   "/run/a@b?c#d.sock",
		"localhost:9443":                      "localhost:9443",
		"dns:///kms.example:9443":             "dns:///kms.example:9443",
		"quic://[::1]:9443":                   "quic://[::1]:9443",
		"rest://[fe80::1%25eth0]":             "rest://[fe80::1%25eth0]",
		"mcp://alice:secret@host:9444":        "mcp://host:9444",
		"mcp://alice:sec@ret@host:9444/a?b#c": "mcp://host:9444/a",
		"mcp://host#secret":                   "mcp://host",
		"dns:///alice:secret@host:9444":       "dns:///host:9444",
		"alice:secret@host:9444?key=opened":   "host:9444",
		"alice:secret@host?u=http://x":        "host",
		"mcp://alice:sec%zzret@host:9444":     "mcp://host:9444",

		// Only a single leading "/" makes a target a socket path.
		"//alice:secret@host:9444?key=x": "//host:9444",
		"//alice@host:9444":              "//host:9444",

		// Where the credentials end is not clear.
		"unix:///run/a@b?c#d.sock":           "unix://",
		"unix://alice:secret@/run/xkms.sock": "unix://",
		"mcp://alice:sec/ret@host:9444":      "mcp://",
		"mcp://alice:sec?ret@host:9444":      "mcp://",
		"mcp://alice:sec#ret@host:9444":      "mcp://",
		"mcp://alice:secret":                 "mcp://",
		"mcp://alice:secret:9444":            "mcp://",
		"mcp://alice%40host:9444":            "mcp://",
		"mcp://alice:secret@":                "mcp://",
		"alice:sec/ret@host:9444":            hiddenText,
	} {
		if got := safeTarget(target); got != want {
			t.Errorf("safeTarget(%q) = %q, want %q", target, got, want)
		}
	}
}

// parseFailure returns the text net/url gives when it refuses target.
func parseFailure(t *testing.T, target string) string {
	t.Helper()
	_, err := url.Parse(target)
	if err == nil {
		t.Fatalf("url.Parse(%q) succeeded, want an error", target)
	}
	return err.Error()
}

func TestHideTarget(t *testing.T) {
	cause := errors.New("refused")
	tests := []struct {
		name, target, text, want string
	}{
		{"nothing to hide", "host:9444", "dial host:9444", "dial host:9444: refused"},
		{"not repeated", "mcp://alice@host:9444", "no route", "no route: refused"},
		{"address", "quic://alice:secret@host:9444", "dial alice:secret@host:9444", "dial host:9444: refused"},
		{"parts", "quic://alice:secret@host?key=opened", "user alice, secret, opened", "user (hidden), (hidden), (hidden): refused"},
		{"escaped by the transport", "quic://al{ce@host", "Get https://al%7Bce@host/", "Get https://(hidden)@host/: refused"},
		{"unescaped by the transport", "quic://al%7Bce@host", "user al{ce", "user (hidden): refused"},
		{"unclear", "quic://alice:sec/ret@host", "alice, sec, ret, alice:sec/ret@host", "(hidden), (hidden), (hidden), (hidden): refused"},
		{"no address, dns", "dns:///", "dial dns:///", "dial dns:///: refused"},
		{"no address, quic", "quic:///", `Get "quic:///"`, `Get "quic:///": refused`},
		{"unclear, no separator", "quic://alice:secret", "lookup alice on port secret", "lookup (hidden) on port (hidden): refused"},
		{"user name, quoted target", `quic://al"i\ce@host:9444`, `parse "quic://al\"i\\ce@host:9444"`, `parse "quic://host:9444": refused`},
		{"user name, quoted address", `quic://al"i\ce@host:9444`, `dial "al\"i\\ce@host:9444"`, `dial "host:9444": refused`},
		{"user name, quoted alone", `quic://al"i\ce@host:9444`, `user "al\"i\\ce"`, `user "(hidden)": refused`},
		{"query value, quoted target", `quic://host:9444?key=op"en\ed`, `parse "quic://host:9444?key=op\"en\\ed"`, `parse "quic://host:9444": refused`},
		{"query value, quoted address", `quic://host:9444?key=op"en\ed`, `Get "https://host:9444?key=op\"en\\ed"`, `Get "https://host:9444": refused`},
		{"query value, quoted alone", `quic://host:9444?key=op"en\ed`, `key "op\"en\\ed"`, `key "(hidden)": refused`},
		{"unclear, port after a user name", "quic://alice@corp.example:secret", parseFailure(t, "quic://alice@corp.example:secret"), `parse "quic://": invalid port ":(hidden)" after host: refused`},
		{"unclear, port before a query", "quic://alice:secret?x=1", parseFailure(t, "quic://alice:secret?x=1"), `parse "quic://": invalid port ":(hidden)" after host: refused`},
		{"unclear, every part", "quic://alice@corp.example:secret", "lookup corp.example on port secret", "lookup (hidden) on port (hidden): refused"},
		{"invalid escape", "quic://alice:sec%zzret@host:9444", parseFailure(t, "quic://alice:sec%zzret@host:9444"), `parse "quic://host:9444": invalid URL escape "(hidden)": refused`},
		{"invalid escape in a query", "quic://host:9444?key=op%zzened", `invalid URL escape "%zz"`, `invalid URL escape "(hidden)": refused`},
		{"invalid escape at the end", "quic://alice:secret%z@host:9444", parseFailure(t, "quic://alice:secret%z@host:9444"), hiddenErrorText},
		{"one letter, inside a word", "quic://a@host:9444", "dial a@host:9444", hiddenErrorText},
		{"one letter, alone", "quic://a:secret@host:9444", "user a, secret", hiddenErrorText},
		{"one letter, not in the text", "quic://a@host:9444", "lookup host", "lookup host: refused"},
		{"one letter, only in the address", "quic://a@host:9444", "lookup a@host:9444", "lookup host:9444: refused"},
		{"query value, plus sign as a space", "quic://host:9444?key=open+sesame", `bad key "open sesame"`, `bad key "(hidden)": refused`},
		{"query value, plus sign and escape", "quic://host:9444?key=open+s%C3%A9same", `bad key "open sésame"`, `bad key "(hidden)": refused`},
		{"query value, plus sign escaped anew", "quic://host:9444?key=open+sesame", "bad key open%20sesame", "bad key (hidden): refused"},
		{"query value, plus sign as itself", "quic://host:9444?key=open+sesame", "bad key open+sesame", "bad key (hidden): refused"},
		{"unix, query", "unix:///run/xkms.sock?key=opened", "dial unix /run/xkms.sock?key=opened, key opened", "dial unix /run/xkms.sock, key (hidden): refused"},
		{"unix, user information", "unix://alice:secret@run/xkms.sock", "dial alice:secret@run/xkms.sock as alice", "dial run/xkms.sock as (hidden): refused"},
		{"query value, unescaped and quoted", `quic://host:9444?key=op%22en%5Ced`, `key "op\"en\\ed"`, `key "(hidden)": refused`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hideTarget(tt.target, &errs.Wrapped{Msg: tt.text, Err: cause})
			if got.Error() != tt.want {
				t.Errorf("hideTarget() = %q, want %q", got, tt.want)
			}
			var wrapped *errs.Wrapped
			if !errors.Is(got, cause) || !errors.As(got, &wrapped) {
				t.Error("hideTarget() lost the cause")
			}
		})
	}
}

// roundTripFunc is a transport that answers with an error.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// getFailure returns the error net/http gives when a request for address fails
// with cause. It holds the URL as net/url writes it, not as address spells it.
func getFailure(t *testing.T, address string, cause error) error {
	t.Helper()
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })}
	resp, err := client.Get(address)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("Get(%q) succeeded, want an error", address)
	}
	return err
}

// TestHideTarget_TransportSpelling: a transport writes a part of the target in
// a spelling of its own, which must not get past the comparison with the parts.
func TestHideTarget_TransportSpelling(t *testing.T) {
	refused := errors.New("refused")
	const fragment = "quic://host:9444#open!secret phrase"
	const query = "quic://host:9444?key=open!s%c3%a9same"
	tests := []struct {
		name, target string
		err          error
		want         string
	}{
		{
			"fragment in the URL of a request", fragment,
			getFailure(t, "https://host:9444#open!secret phrase/health", refused),
			`Get "https://host:9444": refused`,
		},
		{
			"fragment in the text only", fragment,
			errors.New(getFailure(t, "https://host:9444#open!secret phrase/health", refused).Error()),
			`Get "https://host:9444#(hidden)/health": refused`,
		},
		{
			"URL of a wrapped error", fragment,
			&errs.Wrapped{Msg: "health check", Err: getFailure(t, "https://host:9444/health?key=open!secret phrase", refused)},
			`health check: Get "https://host:9444/health": refused`,
		},
		{
			"URL of another host", fragment,
			getFailure(t, "https://other/open!secret%20phrase", refused),
			`Get "https://(hidden)": refused`,
		},
		{
			"unclear target", "quic://alice:sec/ret@host",
			getFailure(t, "https://alice:sec/ret@host/health", refused),
			`parse "https://(hidden)": invalid port ":(hidden)" after (hidden)`,
		},
		{"needless escape", fragment, errors.New("bad fragment %6Fpen!secret phrase"), hiddenErrorText},
		{"escaped twice", fragment, errors.New("bad fragment open%2521secret%2520phrase"), hiddenErrorText},
		{"other case of an escape", query, errors.New("bad key open%21s%C3%a9same"), hiddenErrorText},
		{"one part inside another", "quic://alice:malice5@host", errors.New("bad password %6Dalice5"), hiddenErrorText},
		{"deadline", fragment, &errs.Wrapped{Msg: "bad %6Fpen!secret phrase", Err: context.DeadlineExceeded}, hiddenErrorText + ": context deadline exceeded"},
		{"system error", fragment, &errs.Wrapped{Msg: "bad %6Fpen!secret phrase", Err: syscall.ECONNREFUSED}, hiddenErrorText + ": connection refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hideTarget(tt.target, tt.err); got.Error() != tt.want {
				t.Errorf("hideTarget() = %q, want %q", got, tt.want)
			}
		})
	}
}

// redirectFailure returns the error net/http gives when the health check of
// address is redirected to location, where the request fails with cause.
func redirectFailure(t *testing.T, address, location string, cause error) error {
	t.Helper()
	redirected := false
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if redirected {
			return nil, cause
		}
		redirected = true
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {location}},
			Body:       http.NoBody,
			Request:    req,
		}, nil
	})}
	resp, err := client.Get(address)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("Get(%q) succeeded, want an error", address)
	}
	return err
}

// TestHideTarget_Redirect: the host that answers chooses the path of a redirect
// and may copy a hidden part of the target into it.
func TestHideTarget_Redirect(t *testing.T) {
	const target = "quic://host:9444?key=opened&pin=7"
	const shown = `Get "https://host:9444/(hidden)": refused`
	for _, tt := range []struct{ name, location, want string }{
		{"query value in the path", "https://host:9444/moved/opened", shown},
		{"escaped query value in the path", "https://host:9444/moved/%6Fpened", shown},
		{"value of one character in the path", "https://host:9444/7", shown},
		{"relative location", "/moved/opened", shown},
		{"another query", "https://host:9444/health?token=opened", `Get "https://host:9444/health": refused`},
		{"another host", "https://other/opened", `Get "https://(hidden)": refused`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			failure := redirectFailure(t, "https://host:9444?key=opened&pin=7/health", tt.location, errors.New("refused"))
			if got := hideTarget(target, failure); got.Error() != tt.want {
				t.Errorf("hideTarget() = %q, want %q", got, tt.want)
			}
		})
	}
}

// escapedTimes returns an "A" that is percent encoded layers times.
// TestHideTarget_RedirectFromPlainTarget: a target without credentials is held
// to the same rules, because a redirect brings a path or a query of its own.
func TestHideTarget_RedirectFromPlainTarget(t *testing.T) {
	refused := errors.New("refused")
	const health = "https://host:9444/health"
	redirect := func(location string) error { return redirectFailure(t, health, location, refused) }
	tooLong := strings.Repeat("x", maxRedactedLength+1)
	for _, tt := range []struct {
		name, target string
		err          error
		want         string
	}{
		{"another path", "quic://host:9444", redirect("/moved/opened"), `Get "https://host:9444/(hidden)": refused`},
		{"a query", "quic://host:9444", redirect("/health?token=opened"), `Get "https://host:9444/health": refused`},
		{"a user", "quic://host:9444", redirect("https://alice@host:9444/health"), `Get "https://host:9444/health": refused`},
		{"another host", "quic://host:9444", redirect("https://other/opened"), `Get "https://(hidden)": refused`},
		{"no scheme", "host:9444", redirect("/moved/opened"), `Get "https://host:9444/(hidden)": refused`},
		{"no redirect", "quic://host:9444", getFailure(t, health, refused), `Get "https://host:9444/health": refused`},
		{"the target itself", "host:9444", &url.Error{Op: "parse", URL: "host:9444", Err: refused}, `parse "host:9444": refused`},
		{"a path too long", "quic://host:9444", redirect("/" + tooLong), hiddenErrorText},
		{"a path escaped too often", "quic://host:9444", redirect("/" + escapedTimes(maxSpellingLayers+1)), hiddenErrorText},
		{"text too long", "quic://host:9444", errors.New(tooLong), hiddenErrorText},
		{"text escaped too often", "quic://host:9444", errors.New("at " + escapedTimes(maxSpellingLayers+1)), hiddenErrorText},
		{"target too long", "quic://host:9444/" + tooLong, refused, hiddenErrorText},
		{"file path", "/run/a@b?c.sock", errors.New("dial unix /run/a@b?c.sock: refused"), "dial unix /run/a@b?c.sock: refused"},
		{"short file path", "/a", errors.New("dial unix /a: refused"), "dial unix /a: refused"},
		{"no address", "quic://", errors.New("no address"), "no address"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := hideTarget(tt.target, tt.err)
			if got.Error() != tt.want {
				t.Errorf("hideTarget() = %q, want %q", got, tt.want)
			}
			if !errors.Is(got, tt.err) {
				t.Error("hideTarget() lost the cause")
			}
		})
	}
}

func escapedTimes(layers int) string {
	return "%" + strings.Repeat("25", layers-1) + "41"
}

// TestHideTarget_Bounds: a text that is too long to search, or escaped too often
// to be decoded, is not shown, whether or not a hidden part is in it.
func TestHideTarget_Bounds(t *testing.T) {
	const target = "quic://host:9444?key=opened"
	longTarget := func(length int) string {
		const prefix = "quic://host:9444?key="
		return prefix + strings.Repeat("k", length-len(prefix))
	}
	for _, tt := range []struct{ name, target, text, want string }{
		{"longest text", target, strings.Repeat("x", maxRedactedLength), strings.Repeat("x", maxRedactedLength)},
		{"text too long", target, strings.Repeat("x", maxRedactedLength+1), hiddenErrorText},
		{"longest target", longTarget(maxRedactedLength), "no route", "no route"},
		{"target too long", longTarget(maxRedactedLength + 1), "no route", hiddenErrorText},
		{"most layers in the text", target, "at " + escapedTimes(maxSpellingLayers), "at " + escapedTimes(maxSpellingLayers)},
		{"too many layers in the text", target, "at " + escapedTimes(maxSpellingLayers+1), hiddenErrorText},
		{"too many layers in the target", target + escapedTimes(maxSpellingLayers+1), "no route", hiddenErrorText},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := hideTarget(tt.target, errors.New(tt.text)); got.Error() != tt.want {
				t.Errorf("hideTarget() = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("the fixed cause is still named", func(t *testing.T) {
		long := &errs.Wrapped{Msg: strings.Repeat("x", maxRedactedLength), Err: context.DeadlineExceeded}
		if got, want := hideTarget(target, long).Error(), hiddenErrorText+": context deadline exceeded"; got != want {
			t.Errorf("hideTarget() = %q, want %q", got, want)
		}
	})
}

func TestPlainSpelling_Layers(t *testing.T) {
	if plain, complete := plainSpelling(escapedTimes(maxSpellingLayers)); plain != "A" || !complete {
		t.Errorf("plainSpelling() = %q, %v, want \"A\", true", plain, complete)
	}
	if plain, complete := plainSpelling(escapedTimes(maxSpellingLayers + 1)); plain != "" || complete {
		t.Errorf("plainSpelling() = %q, %v, want \"\", false", plain, complete)
	}
}

// TestLoadWithPath_FailedLookup: only a file that does not exist means the
// defaults. A path below a regular file cannot be looked up by any user.
func TestLoadWithPath_FailedLookup(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"below a regular file": filepath.Join(notDir, "module.conf"),
		"name too long":        filepath.Join(filepath.Dir(notDir), strings.Repeat("n", 4096)),
	} {
		t.Run(name, func(t *testing.T) {
			if cfg, err := LoadWithPath(path); !errors.Is(err, ErrConfigFileOpen) || cfg != nil {
				t.Errorf("LoadWithPath() = %v, %v, want no configuration and ErrConfigFileOpen", cfg, err)
			}
		})
	}
}

func TestParseBool(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"true", true},
		{"TRUE", true},
		{"True", true},
		{"  true  ", true},
		{"1", true},
		{"yes", true},
		{"YES", true},
		{"on", true},
		{"ON", true},
		{"false", false},
		{"FALSE", false},
		{"False", false},
		{"0", false},
		{"no", false},
		{"NO", false},
		{"off", false},
		{"OFF", false},
		{"", false},
		{"invalid", false},
		{"maybe", false},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := parseBool(tt.input)
			if got != tt.want {
				t.Errorf("parseBool(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestTrimQuotes(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{`"quoted"`, "quoted"},
		{`'single quoted'`, "single quoted"},
		{`no quotes`, "no quotes"},
		{`"`, `"`},
		{`""`, ""},
		{`''`, ""},
		{`"mismatched'`, `"mismatched'`},
		{`'mismatched"`, `'mismatched"`},
		{``, ``},
		{`"partial`, `"partial`},
		{`partial"`, `partial"`},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := trimQuotes(tt.input)
			if got != tt.want {
				t.Errorf("trimQuotes(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidateTarget(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		wantErr bool
	}{
		{"unix socket valid", "unix:///var/run/sock", false},
		{"unix socket root", "unix:///sock", false},
		{"unix socket empty path", "unix://", true},
		{"dns valid", "dns:///host:9000", false},
		{"dns with slash", "dns:///service:443", false},
		{"dns empty", "dns://", true},
		{"host:port valid", "localhost:9000", false},
		{"ip:port valid", "192.168.1.1:8080", false},
		{"port 1", "host:1", false},
		{"port 65535", "host:65535", false},
		{"port 0 invalid", "host:0", true},
		{"port too high", "host:65536", true},
		{"port negative via wrap", "host:-1", true},
		{"no port", "hostname", true},
		{"empty host", ":9000", true},
		{"multiple colons", "a:b:c", true},
		{"rest valid", "rest://host:9000", false},
		{"quic valid", "quic://host:8443", false},
		{"rest missing port", "rest://host", true},
		{"quic empty", "quic://", true},
		{"mcp rejected", "mcp://host:9000", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTarget(tt.target)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateTarget(%q) error = %v, wantErr %v", tt.target, err, tt.wantErr)
			}
		})
	}
}

// An MCP target is refused with the specific ErrMCPTargetNotSupported so a
// caller learns why, not merely that the format was unrecognized. MCP is an
// AI/LLM transport, not a cryptographic data plane.
func TestValidateTarget_MCPRejectedWithSpecificError(t *testing.T) {
	err := validateTarget("mcp://xkms:9000")
	if err == nil {
		t.Fatal("validateTarget accepted an mcp:// target")
	}
	if !errors.Is(err, ErrMCPTargetNotSupported) {
		t.Errorf("validateTarget(mcp://...) = %v, want ErrMCPTargetNotSupported", err)
	}
}

func TestLoadFromEnv_AutoInitToken(t *testing.T) {
	// Save and restore environment
	envVars := []string{EnvAutoInitToken, EnvSOPIN, EnvUserPIN, EnvTokenLabel}
	saved := make(map[string]string)
	for _, k := range envVars {
		saved[k] = os.Getenv(k)
	}
	defer func() {
		for k, v := range saved {
			if v == "" {
				_ = os.Unsetenv(k)
			} else {
				_ = os.Setenv(k, v)
			}
		}
	}()

	t.Run("auto init token environment variables", func(t *testing.T) {
		_ = os.Setenv(EnvAutoInitToken, "true")
		_ = os.Setenv(EnvSOPIN, "12345678")
		_ = os.Setenv(EnvUserPIN, "87654321")
		_ = os.Setenv(EnvTokenLabel, "TestToken")

		cfg := LoadFromEnv()

		if !cfg.AutoInitToken {
			t.Error("AutoInitToken = false, want true")
		}
		if cfg.SOPIN != "12345678" {
			t.Errorf("SOPIN = %q, want %q", cfg.SOPIN, "12345678")
		}
		if cfg.UserPIN != "87654321" {
			t.Errorf("UserPIN = %q, want %q", cfg.UserPIN, "87654321")
		}
		if cfg.TokenLabel != "TestToken" {
			t.Errorf("TokenLabel = %q, want %q", cfg.TokenLabel, "TestToken")
		}
	})

	t.Run("auto init token defaults to false", func(t *testing.T) {
		_ = os.Unsetenv(EnvAutoInitToken)
		_ = os.Unsetenv(EnvSOPIN)
		_ = os.Unsetenv(EnvUserPIN)
		_ = os.Unsetenv(EnvTokenLabel)

		cfg := LoadFromEnv()

		if cfg.AutoInitToken {
			t.Error("AutoInitToken = true, want false (default)")
		}
		if cfg.SOPIN != "" {
			t.Errorf("SOPIN = %q, want empty", cfg.SOPIN)
		}
		if cfg.UserPIN != "" {
			t.Errorf("UserPIN = %q, want empty", cfg.UserPIN)
		}
		if cfg.TokenLabel != "" {
			t.Errorf("TokenLabel = %q, want empty", cfg.TokenLabel)
		}
	})
}

func TestLoadFromFile_AutoInitToken(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "pkcs11.conf")

	content := `target = localhost:9000
auto_init_token = true
so_pin = 12345678
user_pin = 87654321
token_label = TestToken
`
	if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg, err := LoadFromFile(configFile)
	if err != nil {
		t.Fatalf("LoadFromFile() error = %v", err)
	}

	if !cfg.AutoInitToken {
		t.Error("AutoInitToken = false, want true")
	}
	if cfg.SOPIN != "12345678" {
		t.Errorf("SOPIN = %q, want %q", cfg.SOPIN, "12345678")
	}
	if cfg.UserPIN != "87654321" {
		t.Errorf("UserPIN = %q, want %q", cfg.UserPIN, "87654321")
	}
	if cfg.TokenLabel != "TestToken" {
		t.Errorf("TokenLabel = %q, want %q", cfg.TokenLabel, "TestToken")
	}
}

func TestApplyEnvOverrides_AutoInitToken(t *testing.T) {
	// Save and restore environment
	envVars := []string{EnvAutoInitToken, EnvSOPIN, EnvUserPIN, EnvTokenLabel}
	saved := make(map[string]string)
	for _, k := range envVars {
		saved[k] = os.Getenv(k)
	}
	defer func() {
		for k, v := range saved {
			if v == "" {
				_ = os.Unsetenv(k)
			} else {
				_ = os.Setenv(k, v)
			}
		}
	}()

	// Set environment variables
	_ = os.Setenv(EnvAutoInitToken, "true")
	_ = os.Setenv(EnvSOPIN, "overrideSO")
	_ = os.Setenv(EnvUserPIN, "overrideUser")
	_ = os.Setenv(EnvTokenLabel, "OverrideToken")

	// Start with a config with different values
	cfg := &Config{
		Target:        "localhost:9000",
		AutoInitToken: false,
		SOPIN:         "originalSO",
		UserPIN:       "originalUser",
		TokenLabel:    "OriginalToken",
	}

	applyEnvOverrides(cfg)

	if !cfg.AutoInitToken {
		t.Error("AutoInitToken = false, want true (from env)")
	}
	if cfg.SOPIN != "overrideSO" {
		t.Errorf("SOPIN = %q, want %q", cfg.SOPIN, "overrideSO")
	}
	if cfg.UserPIN != "overrideUser" {
		t.Errorf("UserPIN = %q, want %q", cfg.UserPIN, "overrideUser")
	}
	if cfg.TokenLabel != "OverrideToken" {
		t.Errorf("TokenLabel = %q, want %q", cfg.TokenLabel, "OverrideToken")
	}
}

func TestConfig_StorageDefaults(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.StorageType != StorageTypeMemory {
		t.Errorf("DefaultConfig().StorageType = %q, want %q", cfg.StorageType, StorageTypeMemory)
	}

	if cfg.StoragePath != "" {
		t.Errorf("DefaultConfig().StoragePath = %q, want empty", cfg.StoragePath)
	}
}

func TestConfig_SetDefaults_Storage(t *testing.T) {
	cfg := &Config{}
	cfg.SetDefaults()

	if cfg.StorageType != StorageTypeMemory {
		t.Errorf("StorageType after SetDefaults = %q, want %q", cfg.StorageType, StorageTypeMemory)
	}
}

func TestConfig_Validate_Storage(t *testing.T) {
	tests := []struct {
		name        string
		storageType string
		storagePath string
		wantErr     error
	}{
		{
			name:        "memory storage valid",
			storageType: StorageTypeMemory,
			storagePath: "",
			wantErr:     nil,
		},
		{
			name:        "file storage with path",
			storageType: StorageTypeFile,
			storagePath: "/tmp/pkcs11",
			wantErr:     nil,
		},
		{
			name:        "file storage without path",
			storageType: StorageTypeFile,
			storagePath: "",
			wantErr:     ErrStoragePathRequired,
		},
		{
			name:        "unknown storage type",
			storageType: "unknown",
			storagePath: "",
			wantErr:     ErrInvalidStorageType,
		},
		{
			name:        "empty storage type defaults to memory",
			storageType: "",
			storagePath: "",
			wantErr:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// This test isolates storage validation; the opt-out and a
			// compiled backend keep the mandatory-TLS guard and the
			// backend-availability check out of the way for the same reason
			// as TestConfig_Validate_TargetFormats.
			cfg := &Config{
				Target:                 "localhost:9090",
				StorageType:            tt.storageType,
				StoragePath:            tt.storagePath,
				AllowInsecureTransport: true,
				DefaultBackend:         DefaultBackend,
			}

			err := cfg.Validate()
			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("Validate() = nil, want error containing %v", tt.wantErr)
					return
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("Validate() = %v, want error containing %v", err, tt.wantErr)
				}
			} else if err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestLoadFromEnv_Storage(t *testing.T) {
	// Save and restore environment
	origType := os.Getenv(EnvStorageType)
	origPath := os.Getenv(EnvStoragePath)
	defer func() {
		_ = os.Setenv(EnvStorageType, origType)
		_ = os.Setenv(EnvStoragePath, origPath)
	}()

	_ = os.Setenv(EnvStorageType, "file")
	_ = os.Setenv(EnvStoragePath, "/tmp/test-storage")

	cfg := LoadFromEnv()

	if cfg.StorageType != "file" {
		t.Errorf("StorageType = %q, want %q", cfg.StorageType, "file")
	}
	if cfg.StoragePath != "/tmp/test-storage" {
		t.Errorf("StoragePath = %q, want %q", cfg.StoragePath, "/tmp/test-storage")
	}
}

func TestLoadFromFile_Storage(t *testing.T) {
	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, "pkcs11.conf")

	content := `target = localhost:9090
storage_type = file
storage_path = /var/lib/pkcs11
`
	if err := os.WriteFile(configFile, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg, err := LoadFromFile(configFile)
	if err != nil {
		t.Fatalf("LoadFromFile() error = %v", err)
	}

	if cfg.StorageType != "file" {
		t.Errorf("StorageType = %q, want %q", cfg.StorageType, "file")
	}
	if cfg.StoragePath != "/var/lib/pkcs11" {
		t.Errorf("StoragePath = %q, want %q", cfg.StoragePath, "/var/lib/pkcs11")
	}
}

func TestApplyEnvOverrides_Storage(t *testing.T) {
	// Save and restore environment
	origType := os.Getenv(EnvStorageType)
	origPath := os.Getenv(EnvStoragePath)
	defer func() {
		_ = os.Setenv(EnvStorageType, origType)
		_ = os.Setenv(EnvStoragePath, origPath)
	}()

	cfg := &Config{
		Target:      "localhost:9090",
		StorageType: "memory",
		StoragePath: "",
	}

	_ = os.Setenv(EnvStorageType, "file")
	_ = os.Setenv(EnvStoragePath, "/override/path")

	applyEnvOverrides(cfg)

	if cfg.StorageType != "file" {
		t.Errorf("StorageType = %q, want %q", cfg.StorageType, "file")
	}
	if cfg.StoragePath != "/override/path" {
		t.Errorf("StoragePath = %q, want %q", cfg.StoragePath, "/override/path")
	}
}

// TestConfig_Validate_RejectsPlaintextRemoteTarget is a dedicated regression
// test for the mandatory-TLS guard: a non-unix:// target with TLS disabled
// sends every PKCS#11 operation -- including raw exported key material --
// over a plaintext gRPC channel, and must be refused unless the operator
// deliberately sets AllowInsecureTransport.
func TestConfig_Validate_RejectsPlaintextRemoteTarget(t *testing.T) {
	t.Run("remote target without TLS or opt-out is rejected", func(t *testing.T) {
		cfg := &Config{
			Target:         "localhost:9000",
			Timeout:        30 * time.Second,
			DefaultBackend: DefaultBackend,
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for plaintext remote target")
		}
		if !errors.Is(err, ErrInsecureRemoteTarget) {
			t.Errorf("Validate() error = %v, want ErrInsecureRemoteTarget", err)
		}
	})

	t.Run("remote target with AllowInsecureTransport is accepted", func(t *testing.T) {
		cfg := &Config{
			Target:                 "localhost:9000",
			Timeout:                30 * time.Second,
			AllowInsecureTransport: true,
			DefaultBackend:         DefaultBackend,
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpected error with AllowInsecureTransport: %v", err)
		}
	})

	t.Run("remote target with TLS enabled is accepted without the opt-out", func(t *testing.T) {
		cfg := &Config{
			Target:         "localhost:9000",
			Timeout:        30 * time.Second,
			TLS:            TLSConfig{Enabled: true},
			DefaultBackend: DefaultBackend,
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpected error with TLS enabled: %v", err)
		}
	})

	t.Run("unix socket target needs neither TLS nor the opt-out", func(t *testing.T) {
		cfg := &Config{
			Target:         "unix:///var/run/xkms.sock",
			Timeout:        30 * time.Second,
			DefaultBackend: DefaultBackend,
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpected error for a local unix socket target: %v", err)
		}
	})
}

// TestConfig_Validate_AcceptsABackendThisBinaryDoesNotHost is the regression
// test for the module adjudicating its server's capabilities from its own
// build tags. The shared library is built with no build tags, so its registry
// holds only "software"; a daemon serving vault, tpm2 or pkcs8 was
// unreachable because C_Initialize refused the configuration naming them.
//
// The names below are exactly the ones the old check rejected in every build:
// backends the xkms daemon implements that have no BackendType constant here,
// so no build tag can ever register them.
func TestConfig_Validate_AcceptsABackendThisBinaryDoesNotHost(t *testing.T) {
	for _, name := range []string{"vault", "pkcs8", "symmetric", "frost", "phone"} {
		t.Run(name, func(t *testing.T) {
			if IsBackendAvailable(BackendType(name)) {
				t.Fatalf("%q is registered in this build; the test no longer exercises a backend the module does not host", name)
			}

			cfg := &Config{
				Target:         "unix:///var/run/xkms.sock",
				Timeout:        30 * time.Second,
				DefaultBackend: name,
			}
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate() error = %v; the daemon, not the module, decides whether %q is serviceable", err, name)
			}

			cfg.DefaultBackend = string(BackendSoftware)
			cfg.PIVBackends = []string{name}
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate() error = %v for piv_backends=%q", err, name)
			}
		})
	}
}

// TestConfig_Validate_RejectsBlankBackendName covers the one backend-name
// defect the module can settle without the daemon: a name that identifies
// nothing. Every request built from it would ask the service to resolve "".
func TestConfig_Validate_RejectsBlankBackendName(t *testing.T) {
	t.Run("default backend", func(t *testing.T) {
		cfg := &Config{
			Target:         "unix:///var/run/xkms.sock",
			Timeout:        30 * time.Second,
			DefaultBackend: "   ",
		}
		err := cfg.Validate()
		if !errors.Is(err, ErrEmptyBackendName) {
			t.Errorf("Validate() error = %v, want ErrEmptyBackendName", err)
		}
		if err != nil && !strings.Contains(err.Error(), "default_backend") {
			t.Errorf("Validate() error = %v, want it to name the default_backend field", err)
		}
	})

	t.Run("piv backend entry", func(t *testing.T) {
		cfg := &Config{
			Target:         "unix:///var/run/xkms.sock",
			Timeout:        30 * time.Second,
			DefaultBackend: string(BackendSoftware),
			PIVBackends:    []string{string(BackendSoftware), ""},
		}
		err := cfg.Validate()
		if !errors.Is(err, ErrEmptyBackendName) {
			t.Errorf("Validate() error = %v, want ErrEmptyBackendName", err)
		}
		if err != nil && !strings.Contains(err.Error(), "piv_backends[1]") {
			t.Errorf("Validate() error = %v, want it to name the offending entry", err)
		}
	})
}
