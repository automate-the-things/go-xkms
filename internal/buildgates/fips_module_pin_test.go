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

// go-xkms#3956: the FIPS release artifacts are built on the module NIST
// certificate 5581 names, a release whose binaries do not record it stops
// before the upload, and one sentence describes them everywhere.
const (
	fipsModulePin      = "v1.26.0"
	fipsCheckScript    = "scripts/check-fips-artifacts.sh"
	releaseBuildScript = "scripts/release-build.sh"
	fipsClaim          = "Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode."
)

// buildFIPSProbe builds a trivial program into dir/name with GOFIPS140 set to
// module, and returns its path. go unpacks that module from GOROOT into the
// module cache, and the caller's cache may be read-only, so the probes of one
// dir share a cache inside it. -modcacherw lets t.TempDir remove that cache.
func buildFIPSProbe(t *testing.T, dir, name, module string) string {
	t.Helper()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write probe source: %v", err)
	}
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-modcacherw", "-o", out, src)
	cmd.Env = append(os.Environ(), "GOFIPS140="+module, "CGO_ENABLED=0", "GOMODCACHE="+filepath.Join(dir, "modcache"))
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("GOFIPS140=%s go build: %v\n%s", module, err, msg)
	}
	return out
}

func TestCheckFIPSArtifacts(t *testing.T) {
	dir := t.TempDir()
	pinned := buildFIPSProbe(t, dir, "pinned-fips", fipsModulePin)
	plain := buildFIPSProbe(t, dir, "plain", "off")
	text := filepath.Join(dir, "text-fips")
	if err := os.WriteFile(text, []byte("not a binary\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		files []string
		want  string // a substring of the refusal, or empty when the check passes
	}{
		{"pinned FIPS and plain standard", []string{pinned, plain}, ""},
		{"FIPS artifact on an older module", []string{buildFIPSProbe(t, dir, "old-fips", "v1.0.0")}, "records GOFIPS140=v1.0.0"},
		{"FIPS artifact on latest", []string{buildFIPSProbe(t, dir, "latest-fips", "latest")}, "records GOFIPS140=latest"},
		{"FIPS artifact with no module", []string{buildFIPSProbe(t, dir, "none-fips", "off")}, "records GOFIPS140=(none)"},
		{"standard artifact with a module", []string{buildFIPSProbe(t, dir, "standard", fipsModulePin)}, "a standard artifact records"},
		{"a bad file before a good one", []string{text, pinned}, "go version -m"},
		{"missing file", []string{pinned, filepath.Join(dir, "gone-fips")}, "no such file"},
		{"no files", nil, "usage:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{filepath.Join(repoRoot, fipsCheckScript)}, tc.files...)
			out, err := exec.Command("bash", args...).CombinedOutput()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("check failed: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("check passed, want a refusal with %q\n%s", tc.want, out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Errorf("output lacks %q:\n%s", tc.want, out)
			}
		})
	}
}

func TestReleaseBuildsFIPSOnThePinnedModule(t *testing.T) {
	text, _ := readReleaseSDKWorkflow(t)
	build := strings.Join(readRepoLines(t, releaseBuildScript), "\n")
	exports := regexp.MustCompile(`export GOFIPS140=(v\S+)`).FindAllStringSubmatch(build, -1)
	if len(exports) != 1 || exports[0][1] != fipsModulePin {
		t.Errorf("%s exports %v, want GOFIPS140=%s once", releaseBuildScript, exports, fipsModulePin)
	}
	if !strings.Contains(build, "\n    fips_tag=,fips\n") || strings.Count(build, "${fips_tag}\"") != 3 {
		t.Error("the FIPS leg does not add the fips build tag to all three of its tag lists")
	}

	_, jobs := readSDKWorkflow(t, reproducibleWorkflow)
	job := jobs["reproducible-compare"]
	at := func(match func(releaseSDKStep) bool) int { return slices.IndexFunc(job.Steps, match) }
	collect := at(func(s releaseSDKStep) bool { return strings.Contains(s.Run, "scripts/repro-collect.sh ") })
	check := at(func(s releaseSDKStep) bool { return strings.Contains(s.Run, ".release-tools/"+fipsCheckScript) })
	upload := at(func(s releaseSDKStep) bool { return s.With["name"] == "repro-verified" })
	if collect < 0 || check < collect || upload < check {
		t.Fatalf("reproducible-compare collects at step %d, runs the FIPS check at step %d and hands over at step %d, want that order", collect, check, upload)
	}
	if got := job.Steps[collect].Env["RELEASE_SOURCE"]; got != "." {
		t.Errorf("the collection's RELEASE_SOURCE = %q, want the checkout of the commit: it asks whether the commit has the signer", got)
	}
	run := job.Steps[check].Run
	glob := regexp.MustCompile(`for sidecar in "\$RUNNER_TEMP"/repro-verified/(\S+); do`).FindStringSubmatch(run)
	if glob == nil || !strings.Contains(run, `binaries+=("${sidecar%.sha256}")`) {
		t.Fatal("the FIPS check does not list the collected binaries")
	}
	for _, bin := range []string{"xkmsctl", "xkmsd", "xkms-kubernetes-kms", "xkms-kubernetes-signer"} {
		if ok, err := filepath.Match(glob[1], bin+"-1.0.0-linux-amd64-fips.sha256"); err != nil || !ok {
			t.Errorf("the FIPS check does not read %s", bin)
		}
	}
	if !strings.Contains(run, `check-fips-artifacts.sh "${binaries[@]}"`) {
		t.Error("the FIPS check does not pass every binary it lists to the script")
	}

	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "-fips\\`") && strings.Contains(line, "xkms") && !strings.HasSuffix(line, fipsClaim) {
			t.Errorf("release note does not end in the claim sentence: %s", strings.TrimSpace(line))
		}
	}
	if n := strings.Count(text, fipsClaim); n != 3 {
		t.Errorf("release.yml carries the claim sentence %d times, want 3 (two release notes, the summary)", n)
	}
}

// overclaim matches a text that calls the product FIPS certified, validated
// or compliant.
var overclaim = regexp.MustCompile(`(?i)FIPS( 140(-[23])?)?[- ](certified|validated|compliant)`)

func TestFIPSArtifactTextsMakeOneClaim(t *testing.T) {
	for _, rel := range []string{"README.md", "docs/fips/engineering.md", "docs/release-engineering/user.md"} {
		text := strings.Join(strings.Fields(strings.Join(readRepoLines(t, rel), " ")), " ")
		if !strings.Contains(text, fipsClaim) {
			t.Errorf("%s does not carry the claim sentence", rel)
		}
	}
	for _, rel := range []string{"README.md", releaseSDKWorkflow, reproducibleWorkflow, releaseBuildScript, "Makefile", "docs/README.md", "docs/fips/engineering.md", "docs/release-engineering/user.md"} {
		for i, line := range readRepoLines(t, rel) {
			if m := overclaim.FindString(line); m != "" {
				t.Errorf("%s:%d says %q; the only claim is %q", rel, i+1, m, fipsClaim)
			}
		}
	}
}

func TestMakefileRunsTheFIPSTestsOnThePinnedModule(t *testing.T) {
	out, err := exec.Command("make", "-s", "-n", "-C", repoRoot, "test-fips").CombinedOutput()
	if err != nil {
		t.Fatalf("make -n test-fips: %v\n%s", err, out)
	}
	for _, want := range []string{"GOFIPS140=" + fipsModulePin + " ", "GODEBUG=fips140=only", " fips\""} {
		if !strings.Contains(string(out), want) {
			t.Errorf("make test-fips does not run with %q:\n%s", want, out)
		}
	}
}
