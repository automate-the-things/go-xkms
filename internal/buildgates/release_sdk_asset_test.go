package buildgates

import (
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
	// The release packs the SDK twice in the reusable reproducible workflow
	// (two builders), compares the packs, and publishes the compared one.
	reproducibleWorkflow = ".github/workflows/reproducible.yml"
	releaseSDKJob        = "reproducible-sdk"
	releaseSDKPackScript = "scripts/release-sdk-pack.sh"
	releaseCompareJob    = "reproducible"
)

type releaseSDKStep struct {
	Name             string            `yaml:"name"`
	Uses             string            `yaml:"uses"`
	Run              string            `yaml:"run"`
	WorkingDirectory string            `yaml:"working-directory"`
	Env              map[string]string `yaml:"env"`
	With             map[string]string `yaml:"with"`
}

type releaseSDKJobDef struct {
	Outputs     map[string]string `yaml:"outputs"`
	Needs       needsList         `yaml:"needs"`
	If          string            `yaml:"if"`
	Uses        string            `yaml:"uses"`
	With        map[string]string `yaml:"with"`
	Environment any               `yaml:"environment"`
	Env         map[string]string `yaml:"env"`
	Steps       []releaseSDKStep  `yaml:"steps"`
}

func readReleaseSDKWorkflow(t *testing.T) (string, map[string]releaseSDKJobDef) {
	t.Helper()
	return readSDKWorkflow(t, releaseSDKWorkflow)
}

// readSDKWorkflow returns the text and the jobs of the workflow at rel.
func readSDKWorkflow(t *testing.T, rel string) (string, map[string]releaseSDKJobDef) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	var wf struct {
		Jobs map[string]releaseSDKJobDef `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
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
	reproText, reproJobs := readSDKWorkflow(t, reproducibleWorkflow)
	packData, err := os.ReadFile(filepath.Join(repoRoot, releaseSDKPackScript))
	if err != nil {
		t.Fatalf("read %s: %v", releaseSDKPackScript, err)
	}
	packScript := string(packData)

	compare, ok := jobs[releaseCompareJob]
	if !ok {
		t.Fatalf("%s has no %s job: the release would carry no compared TypeScript SDK tarball", releaseSDKWorkflow, releaseCompareJob)
	}
	if !slices.Contains(compare.Needs, "create-release") {
		t.Errorf("%s needs %v, want create-release (the release must exist before its upload)", releaseCompareJob, compare.Needs)
	}
	if !strings.Contains(text, "uses: ./"+reproducibleWorkflow) {
		t.Errorf("%s does not call %s", releaseSDKWorkflow, reproducibleWorkflow)
	}

	pack, ok := reproJobs[releaseSDKJob]
	if !ok {
		t.Fatalf("%s has no %s job: the release would carry no TypeScript SDK tarball", reproducibleWorkflow, releaseSDKJob)
	}
	if s := releaseSDKStepWith(pack, "tool-pins.sh", "NODE_SHA256_LINUX_AMD64", "NPM_SHA256", "sha256sum -c"); s == nil {
		t.Errorf("%s installs no Node checked against scripts/tool-pins.sh", releaseSDKJob)
	}
	build := releaseSDKStepWith(pack, "release-sdk-pack.sh")
	if build == nil {
		t.Errorf("%s has no step running %s", releaseSDKJob, releaseSDKPackScript)
	} else if build.WorkingDirectory != "source-${{ matrix.leg }}" || !strings.Contains(build.Run, "\ncd sdk/ts\nbash ") {
		t.Errorf("%s pack step in %q does not pack in the checkout's sdk/ts", releaseSDKJob, build.WorkingDirectory)
	}
	for _, want := range []string{
		"npm ci", `npm pkg set "version=$version"`, "npm run build", "npm pack",
		`sha256sum "$tgz" > "$tgz.sha256"`, "package/dist/index.js",
	} {
		if !strings.Contains(packScript, want) {
			t.Errorf("%s does not run %q", releaseSDKPackScript, want)
		}
	}
	for _, banned := range []string{"npm publish", "registry-url", "NODE_AUTH_TOKEN"} {
		for rel, body := range map[string]string{releaseSDKWorkflow: text, reproducibleWorkflow: reproText, releaseSDKPackScript: packScript} {
			if strings.Contains(body, banned) {
				t.Errorf("%s mentions %q: the SDK goes to the release only, never to an npm registry", rel, banned)
			}
		}
	}

	checksums := jobs["create-checksums"]
	if !slices.Contains(checksums.Needs, releaseCompareJob) {
		t.Errorf("create-checksums needs %v, want %s: checksums.txt would race the SDK comparison", checksums.Needs, releaseCompareJob)
	}
	if releaseSDKStepWith(checksums, "release-assets.sh", `"$tool" sdk "$version"`, `"$tool" upload`, `"$tool" verify "$version" "${sdk[@]}"`) == nil {
		t.Error("create-checksums does not upload and verify the SDK pair before publishing checksums.txt")
	}

	verify, ok := jobs["verify-release-assets"]
	if !ok {
		t.Fatal("release.yml has no verify-release-assets job")
	}
	if !slices.Contains(verify.Needs, "create-checksums") {
		t.Errorf("verify-release-assets needs %v, want create-checksums (the SDK upload)", verify.Needs)
	}
	if releaseSDKStepWith(verify, "release-assets.sh sdk", `release-assets.sh verify-complete "$V" "${sdk[@]}"`) == nil {
		t.Error("verify-release-assets does not require the SDK pair in verify-complete")
	}
	if releaseSDKStepWith(verify, "release-assets.sh verify-hashes") == nil {
		t.Error("verify-release-assets does not check the pinned assets against their .sha256 (verify-hashes)")
	}
}

// TestReproducibleJobsTakeTheDockerRunner: the reproducible jobs build in
// containers, so ci.yml must hand them the preflight's Docker runner list.
// Its plain runner list may name machines that have no Docker daemon.
func TestReproducibleJobsTakeTheDockerRunner(t *testing.T) {
	const ciWorkflow = ".github/workflows/ci.yml"
	_, jobs := readSDKWorkflow(t, ciWorkflow)
	job, ok := jobs[releaseCompareJob]
	if !ok {
		t.Fatalf("%s has no %s job", ciWorkflow, releaseCompareJob)
	}
	if want := "./" + reproducibleWorkflow; job.Uses != want {
		t.Errorf("%s job %s uses %q, want %q", ciWorkflow, releaseCompareJob, job.Uses, want)
	}
	if got := jobs["preflight"].Outputs["runner_docker"]; got != "${{ steps.runner.outputs.runner_docker }}" {
		t.Errorf("%s preflight runner_docker output = %q", ciWorkflow, got)
	}
	const want = `${{ github.server_url == 'https://github.com' && (needs.preflight.outputs.runner_docker || '"ubuntu-latest"') || '"bigdisk"' }}`
	if got := job.With["runner"]; got != want {
		t.Errorf("%s job %s runner = %q, want %q", ciWorkflow, releaseCompareJob, got, want)
	}
}

// reproVersionRead is the only way a reproducible.yml step may read VERSION:
// the caller's version wins over the file.
var reproVersionRead = regexp.MustCompile(`version=\$\{RELEASE_VERSION:-\$\(<VERSION\)\}`)

// reproVersionWord finds any other mention of the VERSION file or variable
// (NODE_VERSION and RELEASE_VERSION are other words).
var reproVersionWord = regexp.MustCompile(`\bVERSION\b`)

// TestReproducibleBuildsTheReleasedVersion: a per-push tag is ahead of the
// VERSION file, and the release uploads the assets by the tag's version. So
// release.yml names the version, and no step of reproducible.yml reads the
// file without that override. The version reaches the shell through env, never
// as an expression inside a script.
func TestReproducibleBuildsTheReleasedVersion(t *testing.T) {
	_, release := readReleaseSDKWorkflow(t)
	if got, want := release[releaseCompareJob].With["version"], "${{ needs.create-release.outputs.version }}"; got != want {
		t.Errorf("%s job %s version = %q, want %q", releaseSDKWorkflow, releaseCompareJob, got, want)
	}

	_, jobs := readSDKWorkflow(t, reproducibleWorkflow)
	for name, job := range jobs {
		reads := 0
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "inputs.version") {
				t.Errorf("%s job %s step %q expands the version input inside its script", reproducibleWorkflow, name, s.Name)
			}
			n := len(reproVersionRead.FindAllString(s.Run, -1))
			reads += n
			if n > 0 && s.Env["RELEASE_VERSION"] != "${{ inputs.version }}" {
				t.Errorf("%s job %s step %q does not take RELEASE_VERSION from the version input", reproducibleWorkflow, name, s.Name)
			}
			rest := reproVersionRead.ReplaceAllString(s.Run, "")
			rest = strings.ReplaceAll(rest, `--build-arg VERSION="$version"`, "")
			if reproVersionWord.MatchString(rest) {
				t.Errorf("%s job %s step %q uses VERSION without the RELEASE_VERSION override", reproducibleWorkflow, name, s.Name)
			}
		}
		if reads != 1 {
			t.Errorf("%s job %s reads the version %d times, want once", reproducibleWorkflow, name, reads)
		}
	}
	if releaseSDKStepWith(jobs["reproducible-build"], `-e RELEASE_VERSION="$RELEASE_VERSION"`) == nil {
		t.Errorf("%s does not hand RELEASE_VERSION to the build container", reproducibleWorkflow)
	}
	if releaseSDKStepWith(jobs[releaseSDKJob], `release-sdk-pack.sh" "$version"`) == nil {
		t.Errorf("%s does not pack the SDK at the released version", reproducibleWorkflow)
	}
}

// reproToolsChoice picks the release tooling of a build step that runs in the
// target checkout.
const reproToolsChoice = `tools=$PWD
if [[ ! -f "$tools/scripts/release-build.sh" || ! -f "$tools/scripts/tool-pins.sh" ]] ||
   ! grep -Fxq RELEASE_TOOLING_VERSION=1 "$tools/scripts/tool-pins.sh"; then
  tools="$GITHUB_WORKSPACE/.release-tools"
fi
`

// TestReproducibleBuildPrefersTheTargetsTooling: a release dispatched from
// main for an older commit must build with that commit's scripts, Dockerfiles
// and tool pins, or a rebuild of the commit gives other bytes. The workflow's
// fixed fallback serves targets that predate the version-stamping contract.
func TestReproducibleBuildPrefersTheTargetsTooling(t *testing.T) {
	_, jobs := readSDKWorkflow(t, reproducibleWorkflow)
	for name, wantSteps := range map[string]int{"reproducible-build": 1, releaseSDKJob: 2, "reproducible-image": 1} {
		steps := 0
		fallbacks := 0
		for _, s := range jobs[name].Steps {
			if s.With["path"] == ".release-tools" {
				fallbacks++
				const fallback = "9fbdced73c630b0e9b8361d3fdf472e1b18f3543"
				if got := s.With["ref"]; got != fallback || !strings.HasPrefix(s.Uses, "actions/checkout@") {
					t.Errorf("%s job %s checks out legacy tooling with %q at %q, want actions/checkout at %s", reproducibleWorkflow, name, s.Uses, got, fallback)
				}
			}
			// Masking the log is not part of the build.
			run := strings.ReplaceAll(s.Run, "bash .release-tools/scripts/ci-mask-lan.sh", "")
			if strings.Contains(run, reproToolsChoice) {
				steps++
				if s.WorkingDirectory != "source-${{ matrix.leg }}" {
					t.Errorf("%s job %s step %q looks for the target's tooling in %q", reproducibleWorkflow, name, s.Name, s.WorkingDirectory)
				}
			}
			if strings.Contains(strings.ReplaceAll(run, reproToolsChoice, ""), ".release-tools") {
				t.Errorf("%s job %s step %q uses the workflow's tooling without looking for the target's", reproducibleWorkflow, name, s.Name)
			}
		}
		if fallbacks != 1 {
			t.Errorf("%s job %s has %d legacy tooling checkouts, want one", reproducibleWorkflow, name, fallbacks)
		}
		if steps != wantSteps {
			t.Errorf("%s job %s chooses its tooling in %d steps, want %d", reproducibleWorkflow, name, steps, wantSteps)
		}
	}
	const guardedCopy = `if [[ "$tools" != "$PWD" ]]; then
  cp "$tools/scripts/release-apt-sources.sh" scripts/release-apt-sources.sh
  cp "$tools/scripts/build-softhsm.sh" scripts/build-softhsm.sh
fi
`
	image := releaseSDKStepWith(jobs["reproducible-image"], `--file "$tools/$file"`, guardedCopy)
	if image == nil {
		t.Fatalf("%s does not build the images from the chosen tooling", reproducibleWorkflow)
	}
	if n := strings.Count(image.Run, "cp \"$tools"); n != 2 {
		t.Errorf("%s copies %d tooling files over the target's checkout, want only the 2 guarded ones", reproducibleWorkflow, n)
	}

	workspace := t.TempDir()
	source := filepath.Join(workspace, "source-a")
	if err := os.MkdirAll(filepath.Join(source, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	choose := func() string {
		t.Helper()
		cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+reproToolsChoice+`printf %s "$tools"`)
		cmd.Dir = source
		cmd.Env = append(os.Environ(), "PWD="+source, "GITHUB_WORKSPACE="+workspace)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("choose the tooling: %v", err)
		}
		return string(out)
	}
	if got, want := choose(), filepath.Join(workspace, ".release-tools"); got != want {
		t.Errorf("a target without release tooling builds with %q, want %q", got, want)
	}
	if err := os.WriteFile(filepath.Join(source, "scripts", "release-build.sh"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(source, "scripts", "tool-pins.sh")
	if err := os.WriteFile(pins, []byte("GO_IMAGE=old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := choose(), filepath.Join(workspace, ".release-tools"); got != want {
		t.Errorf("a target with pre-override tooling builds with %q, want %q", got, want)
	}
	if err := os.WriteFile(pins, []byte("RELEASE_TOOLING_VERSION=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := choose(); got != source {
		t.Errorf("a target with release tooling builds with %q, want its own (%q)", got, source)
	}
}

// TestReproducibleArtifactJobsLeaveTheCallersRunner: ci.yml may hand
// reproducible.yml a self-hosted pool, which TestCIPoolStepsKeepTheLANProxy
// cannot see behind the input. A job that downloads artifacts must therefore
// name its own runner, and one that is hosted on github.com.
func TestReproducibleArtifactJobsLeaveTheCallersRunner(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, reproducibleWorkflow))
	if err != nil {
		t.Fatalf("read %s: %v", reproducibleWorkflow, err)
	}
	var wf poolWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", reproducibleWorkflow, err)
	}
	_, jobs := readSDKWorkflow(t, reproducibleWorkflow)
	compare := releaseSDKStepWith(jobs["reproducible-compare"], "for image in server cli", "binary=xkmsd; else binary=xkmsctl",
		`bash .release-tools/scripts/repro-compare-images.sh "$binary" "$first" "$second"`)
	if compare == nil {
		t.Fatal("the download job must scan both images with the Docker-free OCI comparison")
	}
	labels := poolLabels(t)
	downloads := 0
	for name, job := range wf.Jobs {
		if !slices.ContainsFunc(job.Steps, func(s poolStep) bool {
			return strings.HasPrefix(s.Uses, "actions/download-artifact@")
		}) {
			continue
		}
		downloads++
		// An expression over inputs is opaque here: only a scalar is accepted.
		if job.RunsOn.Kind != yaml.ScalarNode || strings.Contains(job.RunsOn.Value, "inputs") {
			t.Errorf("%s job %s downloads artifacts on the caller's runner (%q)", reproducibleWorkflow, name, job.RunsOn.Value)
		}
		if poolMayRun(job.RunsOn, labels) {
			t.Errorf("%s job %s downloads artifacts on a self-hosted pool (%q)", reproducibleWorkflow, name, job.RunsOn.Value)
		}
	}
	if downloads == 0 {
		t.Errorf("%s has no job that downloads artifacts: nothing compares the legs", reproducibleWorkflow)
	}
}

// TestReleaseScansEveryPlatformImage: Trivy finds a digest only at the top
// level of a layout's index.json, where BuildKit names no platform. So the
// release scans through scripts/release-image-scan.sh, which writes a layout
// per platform, and it does so before the step that logs in to the registry.
func TestReleaseScansEveryPlatformImage(t *testing.T) {
	_, jobs := readReleaseSDKWorkflow(t)
	scan, publish := -1, -1
	for i, s := range jobs["publish-images"].Steps {
		if s.Run == `bash .release-tools/scripts/release-image-scan.sh "verified-images/$IMAGE.tar"` {
			scan = i
		}
		if strings.Contains(s.Run, "skopeo copy") {
			publish = i
			if !strings.Contains(s.Run, `"oci-archive:verified-images/$IMAGE.tar"`) {
				t.Errorf("%s step %q does not publish the scanned archive", releaseSDKWorkflow, s.Name)
			}
		}
		if strings.Contains(s.Run, "--input") {
			t.Errorf("%s step %q calls the scanner without release-image-scan.sh", releaseSDKWorkflow, s.Name)
		}
	}
	if scan < 0 || publish < 0 || scan > publish {
		t.Errorf("%s publish-images scans in step %d and publishes in step %d, want the scan first", releaseSDKWorkflow, scan, publish)
	}
}

// TestReproducibleImagesNameTheRunningRepository: the image tag and source
// label follow the repository the workflow runs in, not a fixed account.
func TestReproducibleImagesNameTheRunningRepository(t *testing.T) {
	text, jobs := readSDKWorkflow(t, reproducibleWorkflow)
	build := releaseSDKStepWith(jobs["reproducible-image"], "owner=${REPOSITORY%%/*}\n",
		`--tag "ghcr.io/${owner,,}/xkms-${IMAGE}:$version"`,
		`--label org.opencontainers.image.source="https://github.com/$REPOSITORY"`)
	if build == nil {
		t.Fatalf("%s does not name the images after the running repository", reproducibleWorkflow)
	}
	if got, want := build.Env["REPOSITORY"], "${{ github.repository }}"; got != want {
		t.Errorf("%s step %q REPOSITORY = %q, want %q", reproducibleWorkflow, build.Name, got, want)
	}
	if fixed := regexp.MustCompile(`(ghcr\.io|github\.com)/[A-Za-z0-9]`).FindString(text); fixed != "" {
		t.Errorf("%s names a fixed account: %q", reproducibleWorkflow, fixed)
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
