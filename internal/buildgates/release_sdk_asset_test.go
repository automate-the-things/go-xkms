package buildgates

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// go-xkms#2993 (handbook gui-projects.md §3/§4): every release tag, alpha
// included, publishes a pre-release carrying the TypeScript SDK tarball
// go-xkms-sdk-<version>.tgz and its .sha256 next to the server and CLI
// binaries, and verify-release-assets checks the SDK tarball and the
// linux-amd64 xkmsd and xkmsctl against their .sha256 assets. The console
// project's e2e job pins exactly these, so removing the pack job or its
// checks must fail here, not on the console's next release bump.

const (
	releaseSDKWorkflow = ".github/workflows/release.yml"
	releaseSDKScript   = "scripts/release-assets.sh"
	releaseSDKJob      = "pack-sdk"
)

type releaseSDKStep struct {
	Name             string            `yaml:"name"`
	Uses             string            `yaml:"uses"`
	Run              string            `yaml:"run"`
	WorkingDirectory string            `yaml:"working-directory"`
	With             map[string]string `yaml:"with"`
}

type releaseSDKJobDef struct {
	Needs       needsList         `yaml:"needs"`
	If          string            `yaml:"if"`
	Environment any               `yaml:"environment"`
	Env         map[string]string `yaml:"env"`
	Steps       []releaseSDKStep  `yaml:"steps"`
}

func readReleaseSDKWorkflow(t *testing.T) (string, map[string]releaseSDKJobDef) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, releaseSDKWorkflow))
	if err != nil {
		t.Fatalf("read %s: %v", releaseSDKWorkflow, err)
	}
	var wf struct {
		Jobs map[string]releaseSDKJobDef `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", releaseSDKWorkflow, err)
	}
	return string(data), wf.Jobs
}

// releaseSDKStepWith returns the first step of j whose run carries every
// one of subs, or nil.
func releaseSDKStepWith(j releaseSDKJobDef, subs ...string) *releaseSDKStep {
	for i := range j.Steps {
		ok := true
		for _, s := range subs {
			if !strings.Contains(j.Steps[i].Run, s) {
				ok = false
				break
			}
		}
		if ok {
			return &j.Steps[i]
		}
	}
	return nil
}

func TestReleasePacksTheSDK(t *testing.T) {
	text, jobs := readReleaseSDKWorkflow(t)

	pack, ok := jobs[releaseSDKJob]
	if !ok {
		t.Fatalf("%s has no %s job: the release would carry no TypeScript SDK tarball", releaseSDKWorkflow, releaseSDKJob)
	}
	if !slices.Contains(pack.Needs, "create-release") {
		t.Errorf("%s needs %v, want create-release (the release must exist before its upload)", releaseSDKJob, pack.Needs)
	}
	if got, want := pack.Env["VERSION"], "${{ needs.create-release.outputs.version }}"; got != want {
		t.Errorf("%s env VERSION = %q, want %q (the tag without its v)", releaseSDKJob, got, want)
	}

	if s := releaseSDKStepWith(pack, "tool-pins.sh", "NODE_SHA256_LINUX_AMD64", "NPM_SHA256", "sha256sum -c"); s == nil {
		t.Errorf("%s installs no Node checked against scripts/tool-pins.sh", releaseSDKJob)
	}
	build := releaseSDKStepWith(pack, "npm ci", `npm pkg set "version=${VERSION}"`, "npm run build", "npm pack")
	if build == nil {
		t.Errorf("%s has no step running npm ci, npm pkg set version=${VERSION}, npm run build and npm pack", releaseSDKJob)
	} else {
		if build.WorkingDirectory != "sdk/ts" {
			t.Errorf("%s pack step runs in %q, want sdk/ts", releaseSDKJob, build.WorkingDirectory)
		}
		if !strings.Contains(build.Run, `sha256sum "$tgz" > "${tgz}.sha256"`) {
			t.Errorf("%s pack step writes no sha256sum-format .sha256 for the tarball", releaseSDKJob)
		}
		if !strings.Contains(build.Run, "package/dist/index.js") {
			t.Errorf("%s pack step does not check the tarball carries dist/", releaseSDKJob)
		}
	}
	if s := releaseSDKStepWith(pack, "release-assets.sh sdk", "release-assets.sh upload"); s == nil {
		t.Errorf("%s does not upload the release-assets.sh sdk pair", releaseSDKJob)
	}
	for _, banned := range []string{"npm publish", "registry-url", "NODE_AUTH_TOKEN"} {
		if strings.Contains(text, banned) {
			t.Errorf("%s mentions %q: the SDK goes to the release only, never to an npm registry", releaseSDKWorkflow, banned)
		}
	}

	checksums := jobs["create-checksums"]
	if !slices.Contains(checksums.Needs, releaseSDKJob) {
		t.Errorf("create-checksums needs %v, want %s: checksums.txt would race the SDK upload", checksums.Needs, releaseSDKJob)
	}
	if releaseSDKStepWith(checksums, "release-assets.sh sdk", `release-assets.sh verify "$V" "${sdk[@]}" "${install[@]}"`) == nil {
		t.Error("create-checksums does not verify the SDK pair before building checksums.txt")
	}

	verify, ok := jobs["verify-release-assets"]
	if !ok {
		t.Fatal("release.yml has no verify-release-assets job")
	}
	if !slices.Contains(verify.Needs, releaseSDKJob) {
		t.Errorf("verify-release-assets needs %v, want %s", verify.Needs, releaseSDKJob)
	}
	if releaseSDKStepWith(verify, "release-assets.sh sdk", `release-assets.sh verify-complete "$V" "${sdk[@]}" "${install[@]}"`) == nil {
		t.Error("verify-release-assets does not require the SDK pair in verify-complete")
	}
	if releaseSDKStepWith(verify, "release-assets.sh verify-hashes") == nil {
		t.Error("verify-release-assets does not check the pinned assets against their .sha256 (verify-hashes)")
	}
}

// TestReleaseInstallFileNames pins the names release-assets.sh states for the
// files that install one node, to configs/ and to the runbook's download.
func TestReleaseInstallFileNames(t *testing.T) {
	out, err := exec.Command("bash", filepath.Join(repoRoot, releaseSDKScript), "install").Output()
	if err != nil {
		t.Fatalf("%s install: %v", releaseSDKScript, err)
	}
	want := []string{
		"install.sh", "install.sh.sha256",
		"xkmsd.service", "xkmsd.service.sha256",
		"xkmsd-single-node.yaml", "xkmsd-single-node.yaml.sha256",
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, want) {
		t.Fatalf("install = %v, want %v", got, want)
	}
	runbook, err := os.ReadFile(filepath.Join(repoRoot, "docs/deployment/single-node.md"))
	if err != nil {
		t.Fatalf("read the runbook: %v", err)
	}
	for i := 0; i < len(want); i += 2 {
		if _, err := os.Stat(filepath.Join(repoRoot, "configs", want[i])); err != nil {
			t.Errorf("release-assets.sh names a file configs/ does not have: %v", err)
		}
		if !strings.Contains(string(runbook), want[i]) {
			t.Errorf("the runbook does not download %s", want[i])
		}
	}
}

// TestSingleNodeAssetTags pins the build tags of the binaries the
// clean-container install test runs to those of the release's standard build,
// the one that has the tpm2 backend, with tpm_simulator added.
func TestSingleNodeAssetTags(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join(repoRoot, releaseSDKWorkflow))
	if err != nil {
		t.Fatal(err)
	}
	var standard []string
	for _, m := range regexp.MustCompile(`BUILD_FLAGS="-tags=([^"]+)"`).FindAllStringSubmatch(string(workflow), -1) {
		if slices.Contains(strings.Split(m[1], ","), "tpm2") {
			standard = append(standard, m[1])
		}
	}
	if len(standard) != 1 {
		t.Fatalf("%s has %d tag lists with tpm2, want 1: %q", releaseSDKWorkflow, len(standard), standard)
	}
	cmd := exec.Command("bash", "scripts/single-node-assets.sh", "--print-tags")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("single-node-assets.sh --print-tags: %v\n%s", err, out)
	}
	if got, want := strings.TrimSpace(string(out)), standard[0]+",tpm_simulator"; got != want {
		t.Errorf("single-node-assets.sh builds with %q, want %q", got, want)
	}
}

// TestReleasePublishesTheInstallFiles runs the workflow's own steps with a
// release-assets.sh that records its uploads and expected names instead of
// calling the forge: the three install files must be uploaded as configs/ has
// them, each with a .sha256 that checksums.txt can take in, and both verify
// steps must expect all six.
func TestReleasePublishesTheInstallFiles(t *testing.T) {
	_, jobs := readReleaseSDKWorkflow(t)
	checksums, verify := jobs["create-checksums"], jobs["verify-release-assets"]
	index := func(sub string) int {
		return slices.IndexFunc(checksums.Steps, func(s releaseSDKStep) bool { return strings.Contains(s.Run, sub) })
	}
	upload := index("release-assets.sh install")
	expect := index("release-assets.sh verify ")
	if upload < 0 || expect <= upload || index("release-assets.sh download checksums") <= upload {
		t.Fatalf("create-checksums must upload the install files (step %d) before it verifies (step %d) and collects the .sha256 assets", upload, expect)
	}
	complete := releaseSDKStepWith(verify, "release-assets.sh verify-complete")
	if complete == nil {
		t.Fatal("verify-release-assets has no verify-complete step")
	}

	script, err := filepath.Abs(filepath.Join(repoRoot, releaseSDKScript))
	if err != nil {
		t.Fatal(err)
	}
	const stub = `#!/bin/bash
set -euo pipefail
case "$1" in
install | sdk) exec bash "$REAL_SCRIPT" "$@" ;;
upload) shift; cp -- "$@" published/ ;;
verify | verify-complete) printf '%s\n' "$@" >"expected-$1" ;;
*) echo "unexpected: $*" >&2; exit 1 ;;
esac
`
	// The steps start the script by its path, so the shell sets its executable
	// bit before it runs a step.
	const executable = "chmod +x .release-tools/scripts/release-assets.sh\n"
	names := []string{"install.sh", "xkmsd.service", "xkmsd-single-node.yaml"}
	// run executes the three steps in a checkout whose configs/ has files.
	run := func(t *testing.T, files []string) string {
		t.Helper()
		dir := t.TempDir()
		for _, d := range []string{"configs", "published", ".release-tools/scripts"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, ".release-tools/scripts/release-assets.sh"), []byte(stub), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			data, err := os.ReadFile(filepath.Join(repoRoot, "configs", name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "configs", name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, step := range []string{checksums.Steps[upload].Run, checksums.Steps[expect].Run, complete.Run} {
			cmd := exec.Command("bash", "-e", "-c", executable+strings.ReplaceAll(step, "${{ needs.create-release.outputs.version }}", "1.2.3"))
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "REAL_SCRIPT="+script, "RELEASE_TAG=v1.2.3")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("step failed: %v\n%s\n%s", err, step, out)
			}
		}
		return dir
	}
	expected := func(t *testing.T, dir, verb string) []string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "expected-"+verb))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(data))
	}

	t.Run("published", func(t *testing.T) {
		dir := run(t, names)
		for _, name := range names {
			want, err := os.ReadFile(filepath.Join(repoRoot, "configs", name))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(filepath.Join(dir, "published", name)); err != nil || string(got) != string(want) {
				t.Errorf("%s is not published as configs/ has it (%v)", name, err)
			}
			sum, err := os.ReadFile(filepath.Join(dir, "published", name+".sha256"))
			if line := fmt.Sprintf("%x  %s\n", sha256.Sum256(want), name); err != nil || string(sum) != line {
				t.Errorf("%s.sha256 = %q (%v), want %q", name, sum, err, line)
			}
			for _, verb := range []string{"verify", "verify-complete"} {
				got := expected(t, dir, verb)
				if !slices.Contains(got, name) || !slices.Contains(got, name+".sha256") {
					t.Errorf("%s does not expect %s and its .sha256: %v", verb, name, got)
				}
			}
		}
	})

	// A repair of a tag that predates the files must not require them.
	t.Run("older tag", func(t *testing.T) {
		dir := run(t, names[:2])
		if left, err := os.ReadDir(filepath.Join(dir, "published")); err != nil || len(left) != 0 {
			t.Errorf("published %v (%v), want nothing", left, err)
		}
		for _, verb := range []string{"verify", "verify-complete"} {
			if got := expected(t, dir, verb); slices.Contains(got, names[0]) {
				t.Errorf("%s expects the install files of a tag without them: %v", verb, got)
			}
		}
	})
}

// TestReleaseAlphaPublishes: nothing holds an alpha release back. No job
// waits on an environment (a manual approval), the release is created as a
// published pre-release, never a draft, and no xkey leg is left.
func TestReleaseAlphaPublishes(t *testing.T) {
	text, jobs := readReleaseSDKWorkflow(t)
	for name, j := range jobs {
		if j.Environment != nil {
			t.Errorf("%s job %s has an environment: an approval rule would hold the release", releaseSDKWorkflow, name)
		}
	}
	var create *releaseSDKStep
	for i, s := range jobs["create-release"].Steps {
		if strings.HasPrefix(s.Uses, "softprops/action-gh-release@") {
			create = &jobs["create-release"].Steps[i]
		}
	}
	if create == nil {
		t.Fatal("create-release has no softprops/action-gh-release step")
	}
	if create.With["draft"] != "false" {
		t.Errorf("create-release draft = %q, want false", create.With["draft"])
	}
	if p := create.With["prerelease"]; !strings.Contains(p, "'alpha'") || !strings.Contains(p, "'beta'") || !strings.Contains(p, "'rc'") {
		t.Errorf("create-release prerelease = %q, want true for alpha, beta and rc", p)
	}
	if strings.Contains(strings.ToLower(text), "xkey") {
		t.Errorf("%s mentions xkey: xkey is released from its own repository", releaseSDKWorkflow)
	}
}

// TestReleaseAssetsSDKNames pins the names release-assets.sh states: the
// npm pack name of @go-xkms/sdk and the assets checked by hash.
func TestReleaseAssetsSDKNames(t *testing.T) {
	run := func(args ...string) []string {
		t.Helper()
		cmd := exec.Command("bash", append([]string{filepath.Join(repoRoot, releaseSDKScript)}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v", releaseSDKScript, args, err)
		}
		return strings.Fields(string(out))
	}
	const v = "1.2.3-alpha"
	if got, want := run("sdk", v), []string{"go-xkms-sdk-1.2.3-alpha.tgz", "go-xkms-sdk-1.2.3-alpha.tgz.sha256"}; !slices.Equal(got, want) {
		t.Errorf("sdk %s = %v, want %v", v, got, want)
	}
	if got, want := run("hashed", v), []string{"go-xkms-sdk-1.2.3-alpha.tgz", "xkmsd-1.2.3-alpha-linux-amd64", "xkmsctl-1.2.3-alpha-linux-amd64"}; !slices.Equal(got, want) {
		t.Errorf("hashed %s = %v, want %v", v, got, want)
	}

	data, err := os.ReadFile(filepath.Join(repoRoot, "sdk/ts/package.json"))
	if err != nil {
		t.Fatalf("read sdk/ts/package.json: %v", err)
	}
	var pkg struct {
		Name  string   `yaml:"name"`
		Files []string `yaml:"files"`
	}
	if err := yaml.Unmarshal(data, &pkg); err != nil {
		t.Fatalf("parse sdk/ts/package.json: %v", err)
	}
	if pkg.Name != "@go-xkms/sdk" {
		t.Errorf("sdk/ts package name %q: npm pack would not produce go-xkms-sdk-<version>.tgz", pkg.Name)
	}
	if !slices.Contains(pkg.Files, "dist") {
		t.Errorf("sdk/ts package.json files %v: the packed tarball would carry no dist/", pkg.Files)
	}
}
