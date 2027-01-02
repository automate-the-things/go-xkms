package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// go-xkms#3601: the GitHub release is public before its images are built,
// so a release can lack an image without anything naming it.
// verify-release-assets must therefore ask the registry for both images at
// the release's version, also when an earlier step of the job failed.
func TestReleaseVerifiesItsImages(t *testing.T) {
	const (
		path   = ".github/workflows/release.yml"
		wantIf = "always() && needs.create-release.result == 'success' && github.server_url == 'https://github.com'"
		// The step's command with quotes and line continuations removed.
		wantRun = ".release-tools/scripts/release-assets.sh verify-images ${{ needs.create-release.outputs.version }}" +
			" ${REGISTRY}/${IMAGE_NAME_SERVER} ${REGISTRY}/${IMAGE_NAME_CLI}"
	)
	data, err := os.ReadFile(filepath.Join(repoRoot, path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var wf struct {
		Env  map[string]string `yaml:"env"`
		Jobs map[string]struct {
			Needs    needsList         `yaml:"needs"`
			If       string            `yaml:"if"`
			Env      map[string]string `yaml:"env"`
			Strategy struct {
				Matrix struct {
					Image []string `yaml:"image"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []struct {
				If              string            `yaml:"if"`
				Uses            string            `yaml:"uses"`
				Run             string            `yaml:"run"`
				ContinueOnError any               `yaml:"continue-on-error"`
				With            map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if wf.Env["REGISTRY"] == "" {
		t.Errorf("%s sets no REGISTRY", path)
	}

	verify, ok := wf.Jobs["verify-release-assets"]
	if !ok {
		t.Fatalf("%s has no verify-release-assets job", path)
	}
	// The job waits for both image pushes, and a failed one does not skip it:
	// that is the run whose images are missing.
	for _, job := range []string{"create-release", "publish-images"} {
		if !slices.Contains(verify.Needs, job) {
			t.Errorf("verify-release-assets needs %v, want %s: the image check would not wait for it", verify.Needs, job)
		}
	}
	if verify.If != "always()" {
		t.Errorf("verify-release-assets if = %q, want always(): a failed image build would skip the image check", verify.If)
	}
	// The names checked are the names pushed.
	publish := wf.Jobs["publish-images"]
	pushed := ""
	for _, s := range publish.Steps {
		if strings.HasPrefix(s.Uses, "docker/metadata-action@") {
			pushed = s.With["images"]
		}
	}
	if images := publish.Strategy.Matrix.Image; !slices.Equal(images, []string{"server", "cli"}) {
		t.Errorf("publish-images pushes the images %v, want the two verify-release-assets checks", images)
	}
	for key, image := range map[string]string{
		"IMAGE_NAME_SERVER": "server",
		"IMAGE_NAME_CLI":    "cli",
	} {
		want := strings.ReplaceAll(pushed, "${{ matrix.image }}", image)
		if got := "${{ env.REGISTRY }}/" + verify.Env[key]; got != want {
			t.Errorf("verify-release-assets %s names %q, want %q as publish-images pushes it", key, got, want)
		}
	}

	login, check := -1, -1
	for i, s := range verify.Steps {
		if strings.HasPrefix(s.Uses, "docker/login-action@") {
			login = i
		}
		if strings.Contains(s.Run, "release-assets.sh verify-images") {
			check = i
		}
	}
	if check < 0 {
		t.Fatal("verify-release-assets never runs release-assets.sh verify-images: a release without its container images would pass")
	}
	step := verify.Steps[check]
	run := strings.NewReplacer("\\\n", " ", `"`, "").Replace(step.Run)
	if got := strings.Join(strings.Fields(run), " "); got != wantRun {
		t.Errorf("image check runs %q, want %q", got, wantRun)
	}
	if step.If != wantIf {
		t.Errorf("image check if = %q, want %q", step.If, wantIf)
	}
	if step.ContinueOnError != nil {
		t.Error("image check has continue-on-error: a missing image would not fail the release")
	}

	if login < 0 || login > check {
		t.Fatalf("verify-release-assets logs in to the registry at step %d, want before the image check at step %d", login, check)
	}
	if got := verify.Steps[login].If; got != wantIf {
		t.Errorf("registry login if = %q, want %q", got, wantIf)
	}
	if got := verify.Steps[login].With["registry"]; got != "${{ env.REGISTRY }}" {
		t.Errorf("registry login registry = %q, want ${{ env.REGISTRY }}", got)
	}
}

// verify-images requires the platforms scripts/release-assets.sh lists and
// the release pushes the ones reproducible.yml builds. A platform in one list only
// would go unchecked, or fail every release.
func TestReleaseImagePlatforms(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, releaseSDKScript))
	if err != nil {
		t.Fatalf("read %s: %v", releaseSDKScript, err)
	}
	lists := regexp.MustCompile(`(?m)^IMAGE_PLATFORMS=\(([^)]*)\)$`).FindAllStringSubmatch(string(data), -1)
	if len(lists) != 1 {
		t.Fatalf("%s sets IMAGE_PLATFORMS %d times, want once", releaseSDKScript, len(lists))
	}
	want := strings.Fields(lists[0][1])
	if len(want) == 0 {
		t.Fatalf("%s expects no image platform", releaseSDKScript)
	}
	slices.Sort(want)

	_, jobs := readSDKWorkflow(t, reproducibleWorkflow)
	builds := 0
	for _, s := range jobs["reproducible-image"].Steps {
		if !strings.Contains(s.Run, "docker buildx build ") {
			continue
		}
		for _, m := range regexp.MustCompile(`--platform (\S+)`).FindAllStringSubmatch(s.Run, -1) {
			builds++
			got := strings.Split(m[1], ",")
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("reproducible-image builds platforms %v, want %v as %s expects", got, want, releaseSDKScript)
			}
		}
	}
	if builds != 1 {
		t.Errorf("reproducible-image names the platforms of %d image builds, want 1", builds)
	}
}
