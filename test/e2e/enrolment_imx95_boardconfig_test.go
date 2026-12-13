package e2e

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// boardACMEConfig is the shipped configuration with the board's ACME
// section from imx95-acme.yaml appended, as the plan asks the board
// operator to do, written to a temporary file.
func boardACMEConfig(t *testing.T) string {
	t.Helper()
	shipped, err := os.ReadFile(filepath.Join("..", "..", "configs", "xkmsd.yaml"))
	if err != nil {
		t.Fatalf("read shipped config: %v", err)
	}
	section, err := os.ReadFile("imx95-acme.yaml")
	if err != nil {
		t.Fatalf("read board ACME section: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(shipped, &doc); err != nil {
		t.Fatalf("parse shipped config: %v", err)
	}
	if _, ok := doc["acme"]; ok {
		t.Fatal("the shipped config already has an acme section; the board section would replace it")
	}
	var add map[string]any
	if err := yaml.Unmarshal(section, &add); err != nil {
		t.Fatalf("parse board ACME section: %v", err)
	}
	if len(add) != 1 || add["acme"] == nil {
		t.Fatalf("imx95-acme.yaml must hold the acme section only, got keys %v", keys(add))
	}
	doc["acme"] = add["acme"]
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal merged config: %v", err)
	}
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write merged config: %v", err)
	}
	return path
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestBoardACMESection_LoadsOnShippedConfig proves the section the board
// operator appends turns the ACME listener on with what the script's
// steps 1-5 need, and that xkmsd accepts it: config.Load validates it and
// the result has no compliance gap, so the daemon starts.
func TestBoardACMESection_LoadsOnShippedConfig(t *testing.T) {
	cfg, err := config.Load(boardACMEConfig(t))
	if err != nil {
		t.Fatalf("config.Load with the board ACME section: %v", err)
	}
	if gaps := cfg.ComplianceGaps(); len(gaps) != 0 {
		t.Fatalf("xkmsd would refuse to start: %v", gaps)
	}
	a := cfg.ACME
	if a == nil || !a.Enabled {
		t.Fatal("the board section does not enable ACME")
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("ACME section invalid: %v", err)
	}
	if a.HTTPSAddr == "" || a.ExternalURL == "" {
		t.Fatalf("ACME listener unset: https_addr=%q external_url=%q", a.HTTPSAddr, a.ExternalURL)
	}
	if !a.Challenges.HTTP01 {
		t.Fatal("http-01 is off: steps 3-5 order with http-01")
	}
	if !a.Challenges.AllowPrivateTargets {
		t.Fatal("allow_private_targets is off: the board refuses the lab node's private address at step 4")
	}
	if !a.Audit.IsEnabled() || !a.RateLimit.IsEnabled() {
		t.Fatal("the board section turns the audit trail or the rate limit off")
	}
}
