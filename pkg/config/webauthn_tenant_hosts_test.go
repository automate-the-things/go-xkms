package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestWebAuthnConfig_TenantHostsYAML(t *testing.T) {
	var cfg WebAuthnConfig
	src := "rp_id: example.com\ntenant_hosts:\n  b.example.com: tenant-b\n"
	require.NoError(t, yaml.Unmarshal([]byte(src), &cfg))
	assert.Equal(t, "example.com", cfg.RPID)
	assert.Equal(t, map[string]string{"b.example.com": "tenant-b"}, cfg.TenantHosts)
}

// writeTenantHostsConfig writes a loadable config whose webauthn section
// carries the given tenant_hosts lines.
func writeTenantHostsConfig(t *testing.T, hostLines string) string {
	t.Helper()
	return writeConfigBody(t, "", `
webauthn:
  rp_id: example.com
  rp_display_name: Example
  rp_origins:
    - https://example.com
    - https://b.example.com
  tenant_hosts:
`+hostLines)
}

// TestLoad_WebAuthnTenantHostsKeepDottedHosts pins that the loader keeps
// each dotted hostname key whole: viper's key delimiter would otherwise
// re-nest b.example.com as b -> example -> com.
func TestLoad_WebAuthnTenantHostsKeepDottedHosts(t *testing.T) {
	cfg, err := Load(writeTenantHostsConfig(t, "    b.example.com: tenant-b\n    c.example.com: tenant-c\n"))
	require.NoError(t, err)
	require.NotNil(t, cfg.WebAuthn)
	assert.Equal(t, map[string]string{"b.example.com": "tenant-b", "c.example.com": "tenant-c"}, cfg.WebAuthn.TenantHosts)
	assert.Equal(t, "example.com", cfg.WebAuthn.RPID, "the rest of the section still loads")
}

// TestLoad_WebAuthnTenantHostsRejectCaseVariants pins that two keys naming
// the same DNS host in different case are refused, never folded into one
// mapping that silently keeps either tenant.
func TestLoad_WebAuthnTenantHostsRejectCaseVariants(t *testing.T) {
	_, err := Load(writeTenantHostsConfig(t, "    b.example.com: tenant-b\n    B.Example.COM: tenant-c\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant_hosts")
}
