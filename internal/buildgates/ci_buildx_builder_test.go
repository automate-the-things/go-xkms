package buildgates

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// DS-11365 / DS-11374: on a self-hosted runner the Integration job builds its
// integration-images on a per-job docker-container builder (cgroup-parent
// ci.slice, default-load, host network). The make call hands the builder to
// the Makefile as IMAGES_BUILDER, which exports BUILDX_BUILDER for the
// integration-images target alone: the suites' own builds, some of which
// could start FROM a local tag the builder cannot see, stay on the default
// builder. The job's teardown removes the builder.

const (
	buildxJob      = "integration"
	buildxImgJob   = "integration-images"
	buildxAction   = "docker/setup-buildx-action@"
	buildxGuard    = "runner.environment == 'self-hosted'"
	buildxEnv      = "IT_BUILDER"
	buildxArg      = `IMAGES_BUILDER="$IT_BUILDER"`
	buildxMakefile = "../../Makefile"
	buildxExport   = "integration-images: export BUILDX_BUILDER := $(IMAGES_BUILDER)"
)

// buildxCgroupParent is the driver option that keeps a self-hosted runner's
// builds inside ci.slice (DS-11365); ci.slice exists on those hosts alone.
const buildxCgroupParent = "cgroup-parent=ci.slice"

// buildxDriverOpts are the driver options DS-11365 and DS-11374 require;
// DS-11378 pins the BuildKit image by tag and digest.
var buildxDriverOpts = []string{
	buildxCgroupParent, "default-load=true", "network=host",
	"image=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c",
}

// buildxNameParts must each appear in the builder's name (DS-11378), so
// parallel matrix jobs and re-run attempts on one host never share a builder;
// the teardown falls back to the same name when the setup step left no output.
var buildxNameParts = []string{"github.run_id", "github.run_attempt", "strategy.job-index"}

// buildxCgroupSelfHosted is the integration-images job's cgroup-parent line
// (#3011): that job sets its builder up on every runner, and ci.slice exists
// only on the self-hosted hosts, so a hosted runner gets an empty line.
const buildxCgroupSelfHosted = "${{ runner.environment == 'self-hosted' && 'cgroup-parent=ci.slice' || '' }}"

// buildxEveryRunnerJobs set the builder up on a GitHub-hosted runner as well
// (#3011): without it the integration-images job built every layer cold and
// neither read nor wrote the registry layer cache or the Go build cache.
var buildxEveryRunnerJobs = map[string]bool{buildxImgJob: true}

// buildxRemove is the teardown command that removes the job's builder.
const buildxRemove = `docker buildx rm --force "$IT_BUILDER"`

// buildxProblems lists each way the Integration job departs from the rule.
// buildxStep is the part of a workflow step the builder rules read.
type buildxStep struct {
	ID              string            `yaml:"id"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	With            map[string]string `yaml:"with"`
	Env             map[string]string `yaml:"env"`
	Run             string            `yaml:"run"`
	ContinueOnError string            `yaml:"continue-on-error"`
}

// buildcacheAfterCheckProblems lists each way a job's Go build cache save can
// write after an image check that did not pass (#3011 review): the save step
// must come after every step that runs check-run-images, must not run when an
// earlier step failed (no always(), failure() or cancelled() in its if), and
// no check step may let a finding pass (continue-on-error). A step with no
// status function in its if runs only when every earlier step succeeded.
func buildcacheAfterCheckProblems(steps []buildxStep) []string {
	var problems []string
	save := -1
	var checks []int
	for i, s := range steps {
		if strings.Contains(s.Run, "check-run-images") {
			checks = append(checks, i)
			if c := strings.TrimSpace(s.ContinueOnError); c != "" && c != "false" {
				problems = append(problems, "a check-run-images step sets continue-on-error: "+c+", so a finding would not stop the buildcache save step")
			}
		}
		if save < 0 && strings.Contains(s.Run, "buildcache save") {
			save = i
		}
	}
	if save < 0 {
		return problems
	}
	if len(checks) == 0 {
		problems = append(problems, "no step runs check-run-images, so the buildcache save step writes after no image check")
	}
	for _, c := range checks {
		if c > save {
			problems = append(problems, "the buildcache save step comes before a check-run-images step, so a push to main writes the cache before the check passes")
			break
		}
	}
	for _, status := range []string{"always()", "failure()", "cancelled()"} {
		if strings.Contains(steps[save].If, status) {
			problems = append(problems, "the buildcache save step's if carries "+status+", so it writes the cache after a failed check")
		}
	}
	return problems
}

func buildxProblems(body []byte, jobName string) []string {
	var wf struct {
		Jobs map[string]struct {
			Steps []buildxStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	job, ok := wf.Jobs[jobName]
	if !ok {
		return []string{"no " + jobName + " job"}
	}
	var problems []string
	setup, images, teardown := -1, -1, -1
	output := ""
	for i, s := range job.Steps {
		switch {
		case setup < 0 && strings.HasPrefix(s.Uses, buildxAction):
			setup = i
			if s.ID != "" {
				output = "${{ steps." + s.ID + ".outputs.name }}"
			}
		case images < 0 && strings.Contains(s.Run, "integration-images"):
			images = i
		case strings.Contains(s.Run, "docker buildx rm"):
			teardown = i
		}
	}
	if setup < 0 {
		return []string{jobName + " has no " + buildxAction + " step"}
	}
	s := job.Steps[setup]
	if output == "" {
		problems = append(problems, "the builder step has no id, so no later step can name its builder")
	}
	everyRunner := buildxEveryRunnerJobs[jobName]
	switch {
	case everyRunner && strings.Contains(s.If, "runner.environment"):
		problems = append(problems, "the builder step is guarded on the runner, so a hosted runner builds cold and reads and writes no cache (#3011)")
	case !everyRunner && !strings.Contains(s.If, buildxGuard):
		problems = append(problems, "the builder step is not guarded on "+buildxGuard+", so a hosted runner would leave the default builder")
	}
	if s.With["driver"] != "docker-container" {
		problems = append(problems, "the builder driver is "+s.With["driver"]+", want docker-container")
	}
	opts := strings.Fields(s.With["driver-opts"])
	if everyRunner {
		cgroup := false
		for _, l := range strings.Split(s.With["driver-opts"], "\n") {
			l = strings.TrimSpace(l)
			cgroup = cgroup || l == buildxCgroupSelfHosted
			if l == buildxCgroupParent {
				problems = append(problems, "the builder sets "+l+" on every runner; a hosted runner has no ci.slice, want "+buildxCgroupSelfHosted)
			}
		}
		if !cgroup {
			problems = append(problems, "the builder has no driver-opt "+buildxCgroupSelfHosted+", so a self-hosted runner's build escapes ci.slice")
		}
	}
	for _, want := range buildxDriverOpts {
		if everyRunner && want == buildxCgroupParent {
			continue
		}
		found := false
		for _, o := range opts {
			found = found || o == want
		}
		if !found {
			problems = append(problems, "the builder has no driver-opt "+want)
		}
	}
	for _, o := range opts {
		if strings.HasPrefix(o, "image=") && o != buildxDriverOpts[3] {
			problems = append(problems, "the builder pins "+o+", want "+buildxDriverOpts[3])
		}
	}
	name := s.With["name"]
	if name == "" {
		problems = append(problems, "the builder step has no name input, so parallel jobs on one host may share a builder")
	}
	for _, part := range buildxNameParts {
		if name != "" && !strings.Contains(name, part) {
			problems = append(problems, "the builder name "+name+" does not contain "+part)
		}
	}
	if s.With["use"] != "false" {
		problems = append(problems, "the builder step sets use: "+s.With["use"]+"; the host's current builder is shared by every job on it, want use: false")
	}
	if everyRunner {
		for _, verb := range []string{"buildcache restore", "buildcache save"} {
			found := false
			for _, st := range job.Steps {
				if !strings.Contains(st.Run, verb) {
					continue
				}
				found = true
				if strings.Contains(st.If, "runner.environment") {
					problems = append(problems, "the "+verb+" step is guarded on the runner, so a hosted run skips the Go build cache (#3011)")
				}
				if verb == "buildcache save" && !strings.Contains(st.If, "github.event_name == 'push'") {
					problems = append(problems, "the buildcache save step runs on more than a push; merge_group and pull_request runs must write nothing")
				}
			}
			if !found {
				problems = append(problems, jobName+" has no "+verb+" step")
			}
		}
		problems = append(problems, buildcacheAfterCheckProblems(job.Steps)...)
	}
	if images < 0 {
		return append(problems, jobName+" never builds integration-images")
	}
	if images < setup {
		problems = append(problems, "integration-images builds before the builder step")
	}
	img := job.Steps[images]
	if img.Env[buildxEnv] != output {
		problems = append(problems, "the integration-images step's "+buildxEnv+" is "+img.Env[buildxEnv]+", want "+output)
	}
	if !strings.Contains(img.Run, buildxArg) {
		problems = append(problems, "the integration-images make call does not pass "+buildxArg)
	}
	if strings.Contains(img.Run, "BUILDX_BUILDER") {
		problems = append(problems, "the step sets BUILDX_BUILDER for the whole make call, so the suites run on the job's builder; they must keep the default builder (DS-11374)")
	}
	if teardown < 0 {
		return append(problems, jobName+" never removes the builder")
	}
	t := job.Steps[teardown]
	if !strings.Contains(t.If, "always()") {
		problems = append(problems, "the builder is removed in a step without if: always()")
	}
	tb := t.Env[buildxEnv]
	if output != "" && !strings.HasPrefix(tb, strings.TrimSuffix(output, " }}")+" || ") {
		problems = append(problems, "the teardown's "+buildxEnv+" is "+tb+", want "+strings.TrimSuffix(output, " }}")+" || <the builder name> }}")
	}
	for _, part := range buildxNameParts {
		if !strings.Contains(tb, part) {
			problems = append(problems, "the teardown's "+buildxEnv+" has no fallback on "+part+", so a failed setup step leaves its builder behind")
		}
	}
	if !strings.Contains(t.Run, buildxRemove) {
		problems = append(problems, "the teardown does not run "+buildxRemove)
	}
	return problems
}

func TestCIIntegrationBuildsOnAContainerBuilder(t *testing.T) {
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	// The integration-images job builds the run's images once (#2525); a
	// shard builds them itself only when none were handed over. Both build
	// on the job's own builder.
	for _, job := range []string{buildxImgJob, buildxJob} {
		for _, p := range buildxProblems(body, job) {
			t.Error(job + ": " + p)
		}
	}
	mk, err := os.ReadFile(buildxMakefile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mk), buildxExport) {
		t.Errorf("Makefile has no %q, so IMAGES_BUILDER never reaches the integration-images builds", buildxExport)
	}
}

// buildxFixture satisfies the rule; each case below breaks it once.
const buildxFixture = `
jobs:
  integration:
    steps:
      - name: Set up the image builder
        id: buildx
        if: ${{ runner.environment == 'self-hosted' }}
        uses: docker/setup-buildx-action@0000000000000000000000000000000000000000 # v3
        with:
          driver: docker-container
          driver-opts: |
            cgroup-parent=ci.slice
            default-load=true
            network=host
            image=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
          name: xkms-it-${{ github.run_id }}-${{ github.run_attempt }}-${{ strategy.job-index }}
          use: false
          cleanup: false
      - name: make integration-test
        env:
          SUITES: a b
          IT_BUILDER: ${{ steps.buildx.outputs.name }}
        run: |
          make clean-test-containers integration-images $SUITES IMAGES_BUILDER="$IT_BUILDER" X=
      - name: Tear down
        if: always()
        env:
          IT_BUILDER: ${{ steps.buildx.outputs.name || format('xkms-it-{0}-{1}-{2}', github.run_id, github.run_attempt, strategy.job-index) }}
        run: |
          [ -n "${IT_BUILDER:-}" ] || exit 0
          docker buildx rm --force "$IT_BUILDER"
`

func TestCIBuildxProblemsCatchEachBreak(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"none", "", "", ""},
		{"no builder step", "uses: docker/setup-buildx-action@", "uses: docker/other@", "no docker/setup-buildx-action@ step"},
		{"hosted runners too", "        if: ${{ runner.environment == 'self-hosted' }}\n", "", "not guarded"},
		{"default driver", "driver: docker-container", "driver: docker", "want docker-container"},
		{"no cgroup parent", "            cgroup-parent=ci.slice\n", "", "cgroup-parent=ci.slice"},
		{"no default load", "            default-load=true\n", "", "default-load=true"},
		{"no host network", "            network=host\n", "", "network=host"},
		{"made the host's builder", "use: false", "use: true", "want use: false"},
		{"builder not named", "          IT_BUILDER: ${{ steps.buildx.outputs.name }}\n        run: |\n          make", "        run: |\n          make", "integration-images step's IT_BUILDER"},
		{"images on the default builder", ` IMAGES_BUILDER="$IT_BUILDER"`, "", "does not pass"},
		{"suites on the builder", `IMAGES_BUILDER="$IT_BUILDER" X=`, `IMAGES_BUILDER="$IT_BUILDER" BUILDX_BUILDER="$IT_BUILDER" X=`, "keep the default builder"},
		{"builder never removed", `docker buildx rm --force "$IT_BUILDER"`, "true", "never removes the builder"},
		{"removal not always", "        if: always()\n", "", "without if: always()"},
		{"buildkit not pinned", "            image=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c\n", "", "no driver-opt image=moby/buildkit:v0.35.1@sha256:"},
		{"buildkit by tag only", "image=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c", "image=moby/buildkit:v0.35.1", "the builder pins image=moby/buildkit:v0.35.1,"},
		{"builder has no name", "          name: xkms-it-${{ github.run_id }}-${{ github.run_attempt }}-${{ strategy.job-index }}\n", "", "no name input"},
		{"name shared by matrix jobs", "-${{ strategy.job-index }}\n          use:", "\n          use:", "does not contain strategy.job-index"},
		{"name shared by attempts", "-${{ github.run_attempt }}-${{ strategy.job-index }}\n", "-${{ strategy.job-index }}\n", "does not contain github.run_attempt"},
		{"name shared by runs", "xkms-it-${{ github.run_id }}-", "xkms-it-", "does not contain github.run_id"},
		{"teardown skips the output", "${{ steps.buildx.outputs.name || format(", "${{ format(", "the teardown's IT_BUILDER is"},
		{"teardown has no fallback", " || format('xkms-it-{0}-{1}-{2}', github.run_id, github.run_attempt, strategy.job-index) }}", " }}", "has no fallback on github.run_id"},
		{"teardown removes another builder", `docker buildx rm --force "$IT_BUILDER"`, `docker buildx rm --force xkms`, "does not run docker buildx rm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := buildxFixture
			if tc.old != "" {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("fixture has no %q to replace", tc.old)
				}
				src = strings.Replace(src, tc.old, tc.new, 1)
			}
			problems := buildxProblems([]byte(src), buildxJob)
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("valid fixture reported %q", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %q", tc.want, problems)
		})
	}
}

// buildxEveryRunnerFixture is buildxFixture as the integration-images job
// has it (#3011): no runner guard, cgroup-parent on a self-hosted runner
// alone, and the Go build cache restore and save on the job's builder.
func buildxEveryRunnerFixture(t *testing.T) string {
	t.Helper()
	src := buildxFixture
	for _, r := range [][2]string{
		{"  integration:\n", "  " + buildxImgJob + ":\n"},
		{"        if: ${{ runner.environment == 'self-hosted' }}\n", ""},
		{"            cgroup-parent=ci.slice\n", "            " + buildxCgroupSelfHosted + "\n"},
		{"      - name: make integration-test\n", "      - name: Restore the Go build cache\n" +
			"        if: ${{ steps.buildx.outputs.name != '' }}\n" +
			"        run: scripts/ci-registry.sh buildcache restore \"$IT_BUILDER\"\n" +
			"      - name: Check the images carry no private address\n" +
			"        run: make check-run-images IT_IMAGE=\"$IT_IMAGE\"\n" +
			"      - name: Save the Go build cache\n" +
			"        if: ${{ steps.buildx.outputs.name != '' && github.event_name == 'push' }}\n" +
			"        run: scripts/ci-registry.sh buildcache save \"$IT_BUILDER\"\n" +
			"      - name: make integration-test\n"},
	} {
		if !strings.Contains(src, r[0]) {
			t.Fatalf("fixture has no %q to replace", r[0])
		}
		src = strings.Replace(src, r[0], r[1], 1)
	}
	return src
}

func TestCIBuildxEveryRunnerProblemsCatchEachBreak(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"none", "", "", ""},
		{"hosted runner left cold", "      - name: Set up the image builder\n", "      - name: Set up the image builder\n        if: ${{ " + buildxGuard + " }}\n", "builds cold"},
		{"ci.slice on a hosted runner", "            " + buildxCgroupSelfHosted + "\n", "            cgroup-parent=ci.slice\n", "a hosted runner has no ci.slice"},
		{"no cgroup parent on self-hosted", "            " + buildxCgroupSelfHosted + "\n", "", "escapes ci.slice"},
		{"no host network", "            network=host\n", "", "network=host"},
		{"restore on self-hosted alone", "        if: ${{ steps.buildx.outputs.name != '' }}\n", "        if: ${{ runner.environment == 'self-hosted' }}\n", "buildcache restore step is guarded"},
		{"save on self-hosted alone", "        if: ${{ steps.buildx.outputs.name != '' && github.event_name == 'push' }}\n", "        if: ${{ runner.environment == 'self-hosted' && github.event_name == 'push' }}\n", "buildcache save step is guarded"},
		{"save on every event", " && github.event_name == 'push' }}", " }}", "more than a push"},
		{"no restore", "buildcache restore", "true", "no buildcache restore step"},
		{"no save", "buildcache save", "true", "no buildcache save step"},
		{"save with no check", "make check-run-images", "true", "writes after no image check"},
		{"save before a later check", "        run: scripts/ci-registry.sh buildcache save \"$IT_BUILDER\"\n", "        run: scripts/ci-registry.sh buildcache save \"$IT_BUILDER\"\n      - name: Check the handed-over images carry no private address\n        run: make check-run-images IT_IMAGE=\"$IT_IMAGE\"\n", "comes before a check-run-images step"},
		{"save after a failed check", "        if: ${{ steps.buildx.outputs.name != '' && github.event_name == 'push' }}\n", "        if: ${{ always() && steps.buildx.outputs.name != '' && github.event_name == 'push' }}\n", "carries always()"},
		{"check finding ignored", "        run: make check-run-images", "        continue-on-error: true\n        run: make check-run-images", "continue-on-error: true"},
		{"builder never removed", `docker buildx rm --force "$IT_BUILDER"`, "true", "never removes the builder"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := buildxEveryRunnerFixture(t)
			if tc.old != "" {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("fixture has no %q to replace", tc.old)
				}
				src = strings.Replace(src, tc.old, tc.new, 1)
			}
			problems := buildxProblems([]byte(src), buildxImgJob)
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("valid fixture reported %q", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %q", tc.want, problems)
		})
	}
}
