package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// gitleaksAllowRegex picks each ”'...”' literal out of a regexes array in
// .gitleaks.toml.
var gitleaksAllowRegex = regexp.MustCompile(`'''([^']+)'''`)

// TestGitleaksConfigAllowsOnlyTheArgon2Seam pins .gitleaks.toml, which the
// CI gitleaks job reads from the repository root: it extends gitleaks' own
// rules, and its one allowlist clears the generic-api-key false positive on
// the authenticator's Argon2id seam (var argon2IDKey = argon2.IDKey, a
// function value) without clearing a string literal assigned to the same
// name or to any other key-named identifier.
func TestGitleaksConfigAllowsOnlyTheArgon2Seam(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".gitleaks.toml"))
	if err != nil {
		t.Fatalf("read .gitleaks.toml: %v", err)
	}
	cfg := string(data)
	if !strings.Contains(cfg, "useDefault = true") {
		t.Error(".gitleaks.toml does not extend the default rules (useDefault = true)")
	}
	if !strings.Contains(cfg, `targetRules = ["generic-api-key"]`) {
		t.Error(`.gitleaks.toml allowlist is not limited to targetRules = ["generic-api-key"]`)
	}

	matches := gitleaksAllowRegex.FindAllStringSubmatch(cfg, -1)
	if len(matches) == 0 {
		t.Fatal(".gitleaks.toml carries no allowlist regex")
	}
	allowed := []string{
		"var argon2IDKey = argon2.IDKey",
		"\targon2IDKey = argon2.IDKey",
	}
	refused := []string{
		`var argon2IDKey = "c2VjcmV0LWtleS0xMjM0NTY3ODkw"`,
		`argon2IDKey = "a1b2c3d4e5f6a7b8c9d0"`,
		`apiKey = "a1b2c3d4e5f6a7b8c9d0"`,
		"var otherKey = argon2.IDKey",
	}
	for _, m := range matches {
		re, err := regexp.Compile(m[1])
		if err != nil {
			t.Fatalf("allowlist regex %q: %v", m[1], err)
		}
		for _, line := range refused {
			if re.MatchString(line) {
				t.Errorf("allowlist regex %q clears %q, want it to clear only the argon2 seam", m[1], line)
			}
		}
	}
	for _, line := range allowed {
		cleared := false
		for _, m := range matches {
			if regexp.MustCompile(m[1]).MatchString(line) {
				cleared = true
			}
		}
		if !cleared {
			t.Errorf("no allowlist regex clears %q", line)
		}
	}
}
