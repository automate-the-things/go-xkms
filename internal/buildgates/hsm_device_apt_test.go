package buildgates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Issue #3831: the hsm-device job's apt step called apt-get with no download
// timeout and no retry, and one stalled download held it to the step's
// timeout-minutes. The step installs through apt-deps.sh, and the worst case
// of the limits it passes stays under timeout-minutes, so the script gives up
// and names the missing packages before the runner kills the step.

const (
	hsmDeviceAptJob  = "hsm-device"
	hsmDeviceAptStep = "Install the arm64 cross compiler and qemu"
	aptDepsScript    = ".github/scripts/apt-deps.sh"
)

var (
	// sudo drops the step's environment, so the knobs count only on sudo's
	// own command line.
	aptDepsCall = regexp.MustCompile(`^sudo (?:env )?((?:[A-Z_]+=\S+ )*)\.github/scripts/apt-deps\.sh((?: [a-z0-9.+-]+)+)$`)

	aptDepsAttempts  = regexp.MustCompile(`(?m)^attempts="\$\{APT_DEPS_ATTEMPTS:-(\d+)\}"$`)
	aptDepsBackoff   = regexp.MustCompile(`(?m)^backoff="\$\{APT_DEPS_BACKOFF:-(\d+)\}"$`)
	aptDepsSeconds   = regexp.MustCompile(`(?m)^attempt_seconds="\$\{APT_DEPS_ATTEMPT_SECONDS:-(\d+)\}"$`)
	aptDepsKillGrace = regexp.MustCompile(`(?m)^\ttimeout --kill-after=(\d+) "\$attempt_seconds" "\$@"$`)
)

// aptDepsWorstSeconds is how long apt-deps.sh runs when every call reaches
// its limit: 2 calls on the first attempt and 3 on each retry, each cut off
// after the bound plus the kill grace, and a pause before each retry that
// doubles.
func aptDepsWorstSeconds(attempts, bound, grace, backoff int) int {
	worst := (3*attempts - 1) * (bound + grace)
	for range attempts - 1 {
		worst += backoff
		backoff *= 2
	}
	return worst
}

// hsmDeviceAptProblems reports how the hsm-device job's apt step in workflow
// breaks issue #3831's rules; script is the text of apt-deps.sh, whose
// defaults hold for each knob the step does not pass.
func hsmDeviceAptProblems(workflow []byte, script string) []string {
	var wf timeoutWorkflow
	if err := yaml.Unmarshal(workflow, &wf); err != nil {
		return []string{fmt.Sprintf("parse: %v", err)}
	}
	run, found := "", false
	var stepTimeout any
	for _, s := range wf.Jobs[hsmDeviceAptJob].Steps {
		if s.Name == hsmDeviceAptStep {
			run, stepTimeout, found = s.Run, s.TimeoutMinutes, true
		}
	}
	if !found {
		return []string{fmt.Sprintf("%s: no step %q", hsmDeviceAptJob, hsmDeviceAptStep)}
	}
	call := strings.Join(strings.Fields(strings.ReplaceAll(run, "\\\n", " ")), " ")
	m := aptDepsCall.FindStringSubmatch(call)
	if m == nil {
		return []string{fmt.Sprintf("step %q is not one sudo call of %s: %q", hsmDeviceAptStep, aptDepsScript, call)}
	}
	knobs := map[string]string{}
	for _, assignment := range strings.Fields(m[1]) {
		name, value, _ := strings.Cut(assignment, "=")
		knobs[name] = value
	}

	var problems []string
	number := func(knob string, inScript *regexp.Regexp) int {
		value := knobs[knob]
		if value == "" {
			d := inScript.FindStringSubmatch(script)
			if d == nil {
				problems = append(problems, fmt.Sprintf("%s has no line that matches %s", aptDepsScript, inScript))
				return 0
			}
			value = d[1]
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			problems = append(problems, fmt.Sprintf("step %q: %s: %v", hsmDeviceAptStep, knob, err))
		}
		return n
	}
	attempts := number("APT_DEPS_ATTEMPTS", aptDepsAttempts)
	backoff := number("APT_DEPS_BACKOFF", aptDepsBackoff)
	bound := number("APT_DEPS_ATTEMPT_SECONDS", aptDepsSeconds)
	grace := number("", aptDepsKillGrace)
	if len(problems) > 0 {
		return problems
	}
	// timeout(1) reads 0 as no limit.
	if attempts < 1 || bound < 1 {
		return []string{fmt.Sprintf("step %q: %d attempts of %ds are not a limit", hsmDeviceAptStep, attempts, bound)}
	}
	if knobs["APT_DEPS_NO_INSTALL_RECOMMENDS"] != "1" {
		problems = append(problems, fmt.Sprintf("step %q does not pass APT_DEPS_NO_INSTALL_RECOMMENDS=1 through sudo", hsmDeviceAptStep))
	}
	minutes, ok := stepTimeout.(int)
	if !ok {
		return append(problems, fmt.Sprintf("step %q: timeout-minutes %v is not an integer", hsmDeviceAptStep, stepTimeout))
	}
	if worst := aptDepsWorstSeconds(attempts, bound, grace, backoff); worst >= minutes*60 {
		problems = append(problems, fmt.Sprintf("step %q: apt-deps.sh can run %ds, which reaches timeout-minutes %d (%ds)", hsmDeviceAptStep, worst, minutes, minutes*60))
	}
	return problems
}

func readAptDepsScript(t *testing.T) string {
	t.Helper()
	script, err := os.ReadFile(filepath.Join(cachesRoot, filepath.FromSlash(aptDepsScript)))
	if err != nil {
		t.Fatal(err)
	}
	return string(script)
}

func TestHSMDeviceAptStepGivesUpBeforeItsTimeout(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join(cachesRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range hsmDeviceAptProblems(workflow, readAptDepsScript(t)) {
		t.Error(p)
	}
}

func TestHSMDeviceAptStep_CanFail(t *testing.T) {
	script := readAptDepsScript(t)
	// The sum in the script's own comment for its defaults.
	if got := aptDepsWorstSeconds(5, 40, 10, 2); got != 730 {
		t.Fatalf("worst case of the defaults is %ds, want 730s", got)
	}
	step := func(minutes, run string) []byte {
		return []byte("jobs:\n  hsm-device:\n    steps:\n      - name: " + hsmDeviceAptStep +
			"\n        timeout-minutes: " + minutes + "\n        run: |\n          " + run + "\n")
	}
	const (
		quiet = "APT_DEPS_NO_INSTALL_RECOMMENDS=1 "
		call  = ".github/scripts/apt-deps.sh qemu-user"
	)
	// 5 calls x (50s + 10s) + 2s = 302s.
	limits := quiet + "APT_DEPS_ATTEMPTS=2 APT_DEPS_ATTEMPT_SECONDS=50 "
	for name, body := range map[string][]byte{
		"sudo env":             step("6", "sudo env "+limits+call),
		"sudo NAME=value":      step("6", "sudo "+limits+call),
		"continued line":       step("6", "sudo "+limits+"\\\n            "+call),
		"defaults, 730s < 13m": step("13", "sudo "+quiet+call),
	} {
		if p := hsmDeviceAptProblems(body, script); len(p) != 0 {
			t.Errorf("%s: %q", name, p)
		}
	}
	for name, tc := range map[string]struct {
		body []byte
		want string
	}{
		"apt-get":                    {step("10", "sudo apt-get install -y qemu-user"), "is not one sudo call"},
		"apt-get before the script":  {step("10", "sudo apt-get update\n          sudo "+quiet+call), "is not one sudo call"},
		"knobs before sudo":          {step("6", limits+"sudo "+call), "is not one sudo call"},
		"limits reach the timeout":   {step("5", "sudo "+limits+call), "reaches timeout-minutes"},
		"defaults reach the timeout": {step("12", "sudo "+quiet+call), "reaches timeout-minutes"},
		"no bound":                   {step("10", "sudo "+quiet+"APT_DEPS_ATTEMPT_SECONDS=0 "+call), "are not a limit"},
		"bound is not a number":      {step("10", "sudo "+quiet+"APT_DEPS_ATTEMPT_SECONDS=1m "+call), "APT_DEPS_ATTEMPT_SECONDS"},
		"recommended packages":       {step("13", "sudo "+call), "APT_DEPS_NO_INSTALL_RECOMMENDS=1"},
		"timeout is an expression":   {step("${{ env.T }}", "sudo "+limits+call), "is not an integer"},
		"no step":                    {[]byte("jobs:\n  hsm-device:\n    steps:\n      - run: true\n"), "no step"},
	} {
		if p := strings.Join(hsmDeviceAptProblems(tc.body, script), "\n"); !strings.Contains(p, tc.want) {
			t.Errorf("%s: problems %q, want one with %q", name, p, tc.want)
		}
	}
	// 302s is over 5 minutes and under 6; exactly the limit is refused too.
	if p := hsmDeviceAptProblems(step("5", "sudo "+quiet+"APT_DEPS_ATTEMPTS=1 APT_DEPS_ATTEMPT_SECONDS=140 "+call), script); len(p) == 0 {
		t.Error("a worst case equal to timeout-minutes passes")
	}
	if p := hsmDeviceAptProblems(step("13", "sudo "+quiet+call), "#!/bin/sh\n"); len(p) == 0 {
		t.Error("a script without the default lines passes")
	}
}
