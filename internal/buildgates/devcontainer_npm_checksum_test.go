package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDevcontainerNpmInstallChecksummed guards #2566: node, trivy and
// shellcheck in the devcontainer are sha256-checked downloads, so npm is too.
// Every `npm install -g` in the Dockerfile installs a local tarball that a
// `sha256sum -c` line checks against the NPM_SHA256 pin in
// scripts/tool-pins.sh, never a registry spec such as npm@<version>.
func TestDevcontainerNpmInstallChecksummed(t *testing.T) {
	df, err := os.ReadFile(filepath.Join(repoRoot, "build/docker/devcontainer/Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	pinsSrc, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "tool-pins.sh"))
	if err != nil {
		t.Fatalf("read scripts/tool-pins.sh: %v", err)
	}
	if !regexp.MustCompile(`(?m)^NPM_SHA256=[0-9a-f]{64}\s*$`).Match(pinsSrc) {
		t.Error("scripts/tool-pins.sh has no NPM_SHA256=<64 hex> pin")
	}

	lines := strings.Split(string(df), "\n")
	localTgz := regexp.MustCompile(`npm install -g (?:--\S+ )*"?\./(\S+?\.tgz)"?(?:\s|$)`)
	installs := 0
	for i, line := range lines {
		if !strings.Contains(line, "npm install -g") {
			continue
		}
		installs++
		m := localTgz.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("Dockerfile:%d npm install -g does not install a local ./<name>.tgz: %s", i+1, strings.TrimSpace(line))
			continue
		}
		checked := false
		for _, l := range lines {
			if strings.Contains(l, "sha256sum -c") && strings.Contains(l, "${NPM_SHA256}") && strings.Contains(l, m[1]) {
				checked = true
				break
			}
		}
		if !checked {
			t.Errorf("Dockerfile:%d installs ./%s, but no sha256sum -c line checks it against ${NPM_SHA256}", i+1, m[1])
		}
	}
	if installs == 0 {
		t.Error("Dockerfile: no npm install -g line (the devcontainer installs NPM_VERSION)")
	}
}
