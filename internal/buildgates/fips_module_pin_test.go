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
	fipsModulePin   = "v1.26.0"
	fipsCheckScript = "scripts/check-fips-artifacts.sh"
	fipsClaim       = "Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode."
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
	text, jobs := readReleaseSDKWorkflow(t)
	job := jobs["build-binaries"]

	build := releaseSDKStepWith(job, "export GOFIPS140=")
	if build == nil {
		t.Fatal("build-binaries never exports GOFIPS140")
	}
	exports := regexp.MustCompile(`export GOFIPS140=(\S+)`).FindAllStringSubmatch(build.Run, -1)
	if len(exports) != 1 || exports[0][1] != fipsModulePin {
		t.Errorf("build-binaries exports %v, want GOFIPS140=%s once", exports, fipsModulePin)
	}
	if !strings.Contains(build.Run, `FIPS_TAG=",fips"`) || strings.Count(build.Run, "${FIPS_TAG}") != 3 {
		t.Error("the FIPS leg does not add the fips build tag to all three of its tag lists")
	}

	at := func(sub string) int {
		return slices.IndexFunc(job.Steps, func(s releaseSDKStep) bool { return strings.Contains(s.Run, sub) })
	}
	check, upload := at(".release-tools/scripts/check-fips-artifacts.sh"), at("release-assets.sh upload")
	if check < 0 || upload < 0 || check > upload {
		t.Fatalf("build-binaries runs the FIPS check at step %d and the upload at step %d, want the check first", check, upload)
	}
	for _, bin := range []string{"xkmsctl", "xkmsd", "xkms-kubernetes-kms", "xkms-kubernetes-signer"} {
		if !strings.Contains(job.Steps[check].Run, `"`+bin+`-${V}-${SUFFIX}"`) {
			t.Errorf("the FIPS check does not read %s", bin)
		}
	}
	if !strings.Contains(job.Steps[check].Run, `check-fips-artifacts.sh "${binaries[@]}"`) {
		t.Error("the FIPS check does not pass every binary it lists to the script")
	}
	if !strings.Contains(job.Steps[check].Run, "if [ -d cmd/xkms-kubernetes-signer ]; then\n") {
		t.Error("the FIPS check does not ask whether the tag has the signer")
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
	for _, rel := range []string{"README.md", releaseSDKWorkflow, "Makefile", "docs/README.md", "docs/fips/engineering.md", "docs/release-engineering/user.md"} {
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
