package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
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
	if releaseSDKStepWith(checksums, "release-assets.sh sdk", `release-assets.sh verify "$V" "${sdk[@]}"`) == nil {
		t.Error("create-checksums does not verify the SDK pair before building checksums.txt")
	}

	verify, ok := jobs["verify-release-assets"]
	if !ok {
		t.Fatal("release.yml has no verify-release-assets job")
	}
	if !slices.Contains(verify.Needs, releaseSDKJob) {
		t.Errorf("verify-release-assets needs %v, want %s", verify.Needs, releaseSDKJob)
	}
	if releaseSDKStepWith(verify, "release-assets.sh sdk", `release-assets.sh verify-complete "$V" "${sdk[@]}"`) == nil {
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
