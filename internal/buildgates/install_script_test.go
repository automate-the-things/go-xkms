package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The single-node install (SPEC row single-node-install): configs/install.sh
// installs xkmsd from the assets of one release, downloaded into one
// directory, and from nothing else. `scripts/release-assets.sh deploy` is the
// one list of the deploy assets a release ships besides the binaries; each is
// the file of the same name under configs/.

const installScript = "configs/install.sh"

var (
	// installFileToken is any word in the script that names a file by its
	// extension: an absolute path, a path under the asset directory
	// (${dir}/NAME), a repository path, or a bare file name.
	installFileToken = regexp.MustCompile(`[A-Za-z0-9_./${}-]*[A-Za-z0-9_-]\.(?:ya?ml|service|example|md|sh|conf|txt)\b`)
	// installRepoPath is a repository path without an extension, such as a
	// build output or a command directory.
	installRepoPath = regexp.MustCompile(`(?:^|[\s"'=(])((?:\./|\.\./)*(?:bin|cmd|configs|deploy|docs|scripts)/[A-Za-z0-9._/-]+)`)
	// installAssetRef is a file read from the asset directory.
	installAssetRef = regexp.MustCompile(`^\$\{?dir\}?/(.+)$`)
)

// releaseDeployAssets runs `scripts/release-assets.sh deploy`, which needs no
// release environment.
func releaseDeployAssets(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts/release-assets.sh"), "deploy")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("scripts/release-assets.sh deploy: %v", err)
	}
	names := strings.Fields(string(out))
	if len(names) == 0 {
		t.Fatal("scripts/release-assets.sh deploy lists no asset")
	}
	return names
}

// installDestinations is the last argument of every `install` command in the
// script that installs a file (not `install -d`).
func installDestinations(script string) []string {
	var dests []string
	for _, line := range strings.Split(script, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 3 || f[0] != "install" || slices.Contains(f, "-d") {
			continue
		}
		dests = append(dests, strings.Trim(f[len(f)-1], `"'`))
	}
	return dests
}

// TestInstallScriptNamesOnlyShippedFiles: every file install.sh names is one a
// release ships (read from the asset directory or named bare), a path in this
// repository, or an absolute path the script itself installs.
func TestInstallScriptNamesOnlyShippedFiles(t *testing.T) {
	script := docsPathsRead(t, installScript)
	assets := releaseDeployAssets(t)
	dests := installDestinations(script)
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(repoRoot, filepath.Clean(rel)))
		return err == nil
	}
	for i, line := range strings.Split(script, "\n") {
		for _, tok := range installFileToken.FindAllString(line, -1) {
			switch m := installAssetRef.FindStringSubmatch(tok); {
			case m != nil:
				if !slices.Contains(assets, m[1]) {
					t.Errorf("%s:%d reads %s from the release, which release-assets.sh deploy does not list %v", installScript, i+1, m[1], assets)
				}
			case strings.HasPrefix(tok, "/"):
				if !slices.Contains(dests, tok) {
					t.Errorf("%s:%d names %s, which the script does not install (installs %v)", installScript, i+1, tok, dests)
				}
			case strings.Contains(tok, "/"):
				if !exists(tok) {
					t.Errorf("%s:%d names %s, which is not in the repository", installScript, i+1, tok)
				}
			default:
				if !slices.Contains(assets, tok) {
					t.Errorf("%s:%d names %s, which no release ships (release-assets.sh deploy: %v)", installScript, i+1, tok, assets)
				}
			}
		}
		for _, m := range installRepoPath.FindAllStringSubmatch(line, -1) {
			if !exists(m[1]) {
				t.Errorf("%s:%d names %s, which is not in the repository", installScript, i+1, m[1])
			}
		}
	}
}

// TestReleaseDeployAssetsAreInRepository: each deploy asset is a file under
// configs/ with a .sha256 beside it in the list, and install.sh installs each
// one but itself from the asset directory.
func TestReleaseDeployAssetsAreInRepository(t *testing.T) {
	assets := releaseDeployAssets(t)
	script := docsPathsRead(t, installScript)
	for _, name := range assets {
		if strings.HasSuffix(name, ".sha256") {
			if !slices.Contains(assets, strings.TrimSuffix(name, ".sha256")) {
				t.Errorf("deploy lists %s without its asset", name)
			}
			continue
		}
		if _, err := os.Stat(filepath.Join(repoRoot, "configs", name)); err != nil {
			t.Errorf("deploy asset %s is not a file under configs/: %v", name, err)
		}
		if !slices.Contains(assets, name+".sha256") {
			t.Errorf("deploy asset %s has no %s.sha256 in the list", name, name)
		}
		if name == "install.sh" {
			continue
		}
		if !regexp.MustCompile(`(?m)^\s*install\s.*"\$\{dir\}/` + regexp.QuoteMeta(name) + `"\s`).MatchString(script) {
			t.Errorf("%s does not install the deploy asset %s from the asset directory", installScript, name)
		}
	}
}

// TestInstallScriptConfigIsRootOwned: the service user reads its
// configuration and cannot rewrite it, and the binary and unit are root's.
func TestInstallScriptConfigIsRootOwned(t *testing.T) {
	script := docsPathsRead(t, installScript)
	for _, want := range []struct {
		dest, re string
	}{
		{"/etc/xkms/xkmsd.yaml", `-m\s+0?640\s+-o\s+root\s+-g\s+xkms\s`},
		{"/usr/bin/xkmsd", `-m\s+0?755\s+-o\s+root\s+-g\s+root\s`},
		{"/etc/systemd/system/xkmsd.service", `-m\s+0?644\s+-o\s+root\s+-g\s+root\s`},
	} {
		re := regexp.MustCompile(`(?m)^\s*install\s+` + want.re + `.*\s` + regexp.QuoteMeta(want.dest) + `\s*$`)
		if !re.MatchString(script) {
			t.Errorf("%s does not install %s with %s", installScript, want.dest, want.re)
		}
	}
	if regexp.MustCompile(`(?m)^\s*sed\b`).MatchString(script) {
		t.Errorf("%s rewrites a file with sed; the shipped configuration starts as is", installScript)
	}
}
