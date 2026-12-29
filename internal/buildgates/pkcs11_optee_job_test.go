package buildgates

// SPEC row pkcs11-optee-token (#4147), slice optee-machine: the PKCS#11
// backend runs against OP-TEE's own token on an emulated machine. The machine
// comes built in go-enclave's fixture image; the CI job pkcs11-optee boots it
// through `make integration-test-pkcs11-optee`.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	opteeTarget = "integration-test-pkcs11-optee"
	opteeJob    = "pkcs11-optee"
	opteeRunner = "scripts/pkcs11-optee.sh"
	opteeSelect = "scripts/pkcs11-optee-selected.sh"
	opteeImage  = "ghcr.io/jeremyhahn/go-enclave-optee-fixture"
)

// opteePin is the one form the image may be named in: its repository and a
// digest, no tag.
var opteePin = regexp.MustCompile(`^` + regexp.QuoteMeta(opteeImage) + `@sha256:[0-9a-f]{64}$`)

// opteeRepoFile returns a file of the repository.
func opteeRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPKCS11OPTEE_ImageIsPinnedByDigest(t *testing.T) {
	var pin string
	for line := range strings.Lines(opteeRepoFile(t, "scripts/tool-pins.sh")) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "OPTEE_FIXTURE_IMAGE="); ok {
			if pin != "" {
				t.Fatal("scripts/tool-pins.sh pins OPTEE_FIXTURE_IMAGE twice")
			}
			pin = v
		}
	}
	if !opteePin.MatchString(pin) {
		t.Fatalf("OPTEE_FIXTURE_IMAGE is %q, want %s", pin, opteePin)
	}

	cmd := exec.Command("make", "-n", "--no-print-directory", "-C", repoRoot, opteeTarget)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", opteeTarget, err, out)
	}
	recipe := string(out)
	for _, want := range []string{
		pin,
		"GOOS=linux GOARCH=arm64 CGO_ENABLED=1",
		"-tags='integration pkcs11 optee'",
		"./test/integration/pkcs11/optee",
		opteeRunner,
	} {
		if !strings.Contains(recipe, want) {
			t.Errorf("make %s lacks %q:\n%s", opteeTarget, want, recipe)
		}
	}
	// ci_teardown_test.go asks no teardown of the job, because the target
	// leaves nothing behind.
	if strings.Count(recipe, "docker ") != 1 || !strings.Contains(recipe, "docker run --rm ") {
		t.Errorf("make %s must start one container that removes itself, and no stack:\n%s", opteeTarget, recipe)
	}
	if n := strings.Count(recipe, opteeImage); n != 1 {
		t.Errorf("make %s names the fixture image %d times, want once, by its pin", opteeTarget, n)
	}

	// The job goes through the target, so it cannot run another image.
	ci := readCIText(t)
	if strings.Contains(ci, opteeImage) {
		t.Errorf("ci.yml names %s itself; the pin is in scripts/tool-pins.sh", opteeImage)
	}
	j, ok := parseWorkflow(t, []byte(ci)).Jobs[opteeJob]
	if !ok {
		t.Fatalf("ci.yml has no job %s", opteeJob)
	}
	ran := false
	for _, step := range j.Steps {
		if strings.TrimSpace(step.Run) == "make "+opteeTarget && step.If == "" {
			ran = true
		}
	}
	if !ran {
		t.Errorf("job %s has no unconditional step `make %s`", opteeJob, opteeTarget)
	}
}

func TestPKCS11OPTEE_PathsSelectTheJob(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event string
		files []string
		want  string
	}{
		{"the backend", "pull_request", []string{"README.md", "pkg/backend/pkcs11/session_pool.go"}, "true"},
		{"a package under the backend", "pull_request", []string{"pkg/backend/pkcs11/sub/x.go"}, "true"},
		{"the suite", "pull_request", []string{"test/integration/pkcs11/optee/token_test.go"}, "true"},
		{"the golden file", "pull_request", []string{"test/integration/pkcs11/optee/testdata/mechanisms.golden"}, "true"},
		{"the runner", "pull_request", []string{opteeRunner}, "true"},
		{"the selection", "pull_request", []string{opteeSelect}, "true"},
		{"the image pin", "pull_request", []string{"scripts/tool-pins.sh"}, "true"},
		{"the target", "pull_request", []string{"Makefile"}, "true"},
		{"the workflow", "pull_request", []string{".github/workflows/ci.yml"}, "true"},
		{"another backend", "pull_request", []string{"pkg/backend/tpm2/tpm2.go", "docs/SPEC.md"}, "false"},
		{"the SoftHSM suite", "pull_request", []string{"test/integration/pkcs11/pkcs11_test.go"}, "false"},
		{"a name that only starts alike", "pull_request", []string{"pkg/backend/pkcs11x/a.go", "tools/Makefile"}, "false"},
		{"a diff that could not be read", "pull_request", nil, "true"},
		{"a push to main", "push", nil, "true"},
		{"the nightly run", "schedule", nil, "true"},
		{"a merge group", "merge_group", []string{"pkg/backend/pkcs11/session_pool.go"}, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(filepath.Join(repoRoot, opteeSelect), tc.event) // #nosec G204 -- a fixed script and test values
			// The workflow prints the names with a trailing newline, so an
			// unreadable diff is one empty line.
			cmd.Stdin = strings.NewReader(strings.Join(tc.files, "\n") + "\n")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s %s: %v\n%s", opteeSelect, tc.event, err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Errorf("%s with %q selected %s, want %s", tc.event, tc.files, got, tc.want)
			}
		})
	}

	if out, err := exec.Command(filepath.Join(repoRoot, opteeSelect)).CombinedOutput(); err == nil {
		t.Errorf("%s without an event answered %q, want a failure", opteeSelect, out)
	}

	// The answer reaches the job: preflight asks the script, runs the job
	// when the script fails, and the job reads that output. TestCIGateTiers...
	// checks the rest of the job's condition.
	ci := readCIText(t)
	if want := opteeSelect + ` "$EVENT") || pkcs11_optee=true`; !strings.Contains(ci, want) {
		t.Errorf("ci.yml's preflight lacks %q", want)
	}
	j := parseWorkflow(t, []byte(ci)).Jobs[opteeJob]
	if !slices.Contains(j.Needs, "preflight") {
		t.Errorf("job %s does not need preflight", opteeJob)
	}
	if want := "needs.preflight.outputs.pkcs11_optee != 'false'"; !strings.Contains(condition(j.If), want) {
		t.Errorf("job %s's if: is %q, want it to hold %q", opteeJob, condition(j.If), want)
	}
}

// opteeFixture is a stand-in for the fixture image: a checkout whose Makefile
// answers optee-pin, and optee-run with a console and a status the test sets.
type opteeFixture struct {
	checkouts, cache, program string
	// stored is the file the token leaves in the storage directory.
	stored string
}

func newOPTEEFixture(t *testing.T, console, status string) opteeFixture {
	t.Helper()
	dir := t.TempDir()
	f := opteeFixture{
		checkouts: filepath.Join(dir, "checkouts"),
		cache:     filepath.Join(dir, "cache"),
		program:   filepath.Join(dir, "a.test"),
		stored:    filepath.Join(dir, "stored"),
	}
	// optee-run refuses a share without the program or with a storage
	// directory that is not empty, and writes down the guest's command. The
	// override is mk/optee.mk's own: make leaves a $ in the command alone.
	write := map[string]string{
		filepath.Join(f.checkouts, "v1", "Makefile"): "override OPTEE_GUEST_CMD := $(value OPTEE_GUEST_CMD)\n" +
			"export OPTEE_GUEST_CMD\n\n" +
			"optee-pin:\n\t@echo 9.9.9\n\n" +
			"optee-run:\n" +
			"\t@test -x \"$(OPTEE_SHARE)/pkcs11-optee.test\" && test -f \"$(OPTEE_SHARE)/run.sh\"\n" +
			"\t@rmdir \"$(OPTEE_SHARE)/tee\" && mkdir \"$(OPTEE_SHARE)/tee\"\n" +
			"\t@cp ../../stored \"$(OPTEE_SHARE)/tee/\" 2>/dev/null || true\n" +
			"\t@printf 'guest command: %s\\n' \"$$OPTEE_GUEST_CMD\"\n" +
			"\t@cat ../../console\n" +
			"\t@exit " + status + "\n",
		filepath.Join(dir, "console"):                    console,
		filepath.Join(f.cache, "9.9.9", ".tfw-built-ta"): "",
		f.program: "#!/bin/sh\n",
		f.stored:  "dirf.db",
	}
	for name, body := range write {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// run starts the runner on the stand-in and returns its output and status.
func (f opteeFixture) run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(filepath.Join(repoRoot, opteeRunner), append([]string{f.program}, args...)...) // #nosec G204 -- a fixed script and test paths
	cmd.Env = append(os.Environ(), "OPTEE_CHECKOUTS="+f.checkouts, "OPTEE_CACHE="+f.cache, "TMPDIR="+t.TempDir())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &exit):
		return string(out), exit.ExitCode()
	default:
		t.Fatalf("%s: %v", opteeRunner, err)
		return "", 0
	}
}

// passingConsole is a serial console: every line ends with a carriage return.
const passingConsole = "[    1.0] Booting Linux\r\n=== RUN   TestA\r\n--- PASS: TestA (0.10s)\r\nPASS\r\n"

func TestPKCS11OPTEE_RunnerPassesOnlyATestRun(t *testing.T) {
	for _, tc := range []struct {
		name    string
		console string
		status  string
		want    string // the refusal; empty for a pass
	}{
		{"the tests pass", passingConsole, "0", ""},
		{"a test fails in the guest", "--- FAIL: TestA (0.10s)\r\nFAIL\r\n", "1", "failed with status"},
		{"the status is lost", "--- FAIL: TestA (0.10s)\r\nFAIL\r\n", "0", "shows a failed test"},
		{"a subtest fails and the status is lost", "--- PASS: TestB (0.10s)\r\n    --- FAIL: TestA/x (0.10s)\r\nPASS\r\n", "0", "shows a failed test"},
		{"the machine stops after the tests", passingConsole, "3", "failed with status"},
		{"the console has no summary line", "[    1.0] Booting Linux\r\n--- PASS: TestA (0.10s)\r\n", "0", "no summary line"},
		{"the program runs no test", "testing: warning: no tests to run\r\nPASS\r\n", "0", "ran no test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, status := newOPTEEFixture(t, tc.console, tc.status).run(t)
			if tc.want == "" {
				if status != 0 || !strings.Contains(out, "the tests passed on OP-TEE 9.9.9") {
					t.Errorf("status %d, want 0 and the release that ran:\n%s", status, out)
				}
				return
			}
			if status != 1 || !strings.Contains(out, tc.want) {
				t.Errorf("status %d, want 1 and %q:\n%s", status, tc.want, out)
			}
		})
	}
}

// A token that keeps its data in the guest passes every test and loses its
// keys with the machine.
func TestPKCS11OPTEE_RunnerNeedsTheTokensStorage(t *testing.T) {
	f := newOPTEEFixture(t, passingConsole, "0")
	if err := os.Remove(f.stored); err != nil {
		t.Fatal(err)
	}
	out, status := f.run(t)
	if want := "wrote nothing to the storage directory"; status != 1 || !strings.Contains(out, want) {
		t.Errorf("status %d, want 1 and %q:\n%s", status, want, out)
	}
}

func TestPKCS11OPTEE_RunnerQuotesTheTestFlags(t *testing.T) {
	out, status := newOPTEEFixture(t, passingConsole, "0").run(t, "-test.run", "^(TestA|Test'B)$")
	if status != 0 {
		t.Fatalf("status %d:\n%s", status, out)
	}
	if want := `guest command: sh /mnt/host/run.sh -test.v '-test.run' '^(TestA|Test'\''B)$'`; !strings.Contains(out, want) {
		t.Errorf("the guest was not given %s:\n%s", want, out)
	}
}

func TestPKCS11OPTEE_RunnerRefusesWithoutABuiltMachine(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(f opteeFixture) error
		want  string
	}{
		{"the release is not built", func(f opteeFixture) error {
			return os.Remove(filepath.Join(f.cache, "9.9.9", ".tfw-built-ta"))
		}, "OP-TEE 9.9.9 is not built"},
		{"no checkout", func(f opteeFixture) error {
			return os.RemoveAll(filepath.Join(f.checkouts, "v1"))
		}, "no trusted-firmware checkout"},
		{"two checkouts", func(f opteeFixture) error {
			return os.CopyFS(filepath.Join(f.checkouts, "v2"), os.DirFS(filepath.Join(f.checkouts, "v1")))
		}, "more than one checkout"},
		{"no test program", func(f opteeFixture) error {
			return os.Remove(f.program)
		}, "no test program"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOPTEEFixture(t, passingConsole, "0")
			if err := tc.spoil(f); err != nil {
				t.Fatal(err)
			}
			out, status := f.run(t)
			if status != 1 || !strings.Contains(out, tc.want) {
				t.Errorf("status %d, want 1 and %q:\n%s", status, tc.want, out)
			}
			if strings.Contains(out, "guest command:") {
				t.Errorf("the runner started a machine:\n%s", out)
			}
		})
	}
}

func TestPKCS11OPTEE_TargetFailsWithoutCrossCompiler(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "aarch64-linux-gnu-gcc")
	cmd := exec.Command("make", "--no-print-directory", "-C", repoRoot, opteeTarget, "PKCS11_OPTEE_CC="+missing) // #nosec G204 -- a fixed target and a test path
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("make %s succeeded without the cross compiler:\n%s", opteeTarget, out)
	}
	if !strings.Contains(string(out), "cross compiler "+missing+" not found") {
		t.Errorf("make %s must name the missing cross compiler; got:\n%s", opteeTarget, out)
	}
}
