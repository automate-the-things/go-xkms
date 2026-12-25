package buildgates

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// govulncheckAllowScript is the gate under test, relative to this package.
const govulncheckAllowScript = "../../scripts/govulncheck-allow.sh"

// govulncheckFixtures holds the canned scans the fake govulncheck prints.
const govulncheckFixtures = "testdata/govulncheck"

// fakeGovulncheckEnv makes the test binary act as govulncheck (see TestMain).
const fakeGovulncheckEnv = "BUILDGATES_FAKE_GOVULNCHECK"

// TestMain lets the test binary stand in for govulncheck when the gate runs
// it with fakeGovulncheckEnv set, so the stub needs no executable file.
func TestMain(m *testing.M) {
	if os.Getenv(fakeGovulncheckEnv) == "1" {
		os.Exit(fakeGovulncheck(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeGovulncheck stands in for govulncheck: it insists on JSON output and
// prints the canned scan the test names, so the gate needs no network.
func fakeGovulncheck(args []string) int {
	if !strings.Contains(" "+strings.Join(args, " ")+" ", " -format json ") {
		fmt.Fprintf(os.Stderr, "fake govulncheck: want -format json, got: %s\n", strings.Join(args, " "))
		return 2
	}
	if os.Getenv("FAKE_GOVULNCHECK_FAIL") != "" {
		fmt.Fprintln(os.Stderr, "fake govulncheck: scan failed")
		return 1
	}
	dir := os.Getenv("FAKE_GOVULNCHECK_DIR")
	if dir == "" {
		dir = govulncheckFixtures
	}
	scan, err := fs.ReadFile(os.DirFS(dir), os.Getenv("FAKE_GOVULNCHECK_JSON"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake govulncheck:", err)
		return 1
	}
	if _, err := os.Stdout.Write(scan); err != nil {
		return 1
	}
	return 0
}

// govulncheckGate returns the gate command with the test binary as its
// govulncheck; the caller appends the per-case flags to cmd.Args.
func govulncheckGate(t *testing.T, scan string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", govulncheckAllowScript)
	cmd.Env = append(os.Environ(),
		fakeGovulncheckEnv+"=1",
		"GOVULNCHECK_BIN="+self,
		"FAKE_GOVULNCHECK_JSON="+scan,
	)
	return cmd
}

const allow6911 = "GO-2026-6911 2026-12-04 https://github.com/jeremyhahn/go-xkms/issues/2326\n"

// TestGovulncheckAllowScript drives scripts/govulncheck-allow.sh over canned
// govulncheck JSON: an allowlisted reached id passes, and an unlisted reached
// id, an expired entry, a stale (no longer reached) entry or a failed scan
// each fail the gate.
func TestGovulncheckAllowScript(t *testing.T) {
	for _, c := range []struct {
		name    string
		allow   string
		scan    string
		today   string
		fail    bool
		want    []string
		refusal string
	}{
		{
			name: "an allowlisted reached id passes", allow: allow6911, scan: "reached.json", today: "2026-11-20",
			want: []string{"allowlisted GO-2026-6911 until 2026-12-04", "issues/2326"},
		},
		{
			name: "the expiry day itself still passes", allow: allow6911, scan: "reached.json", today: "2026-12-04",
			want: []string{"allowlisted GO-2026-6911"},
		},
		{
			name: "comments and blank lines are ignored", allow: "# tracked\n\n" + allow6911, scan: "reached.json", today: "2026-11-20",
			want: []string{"allowlisted GO-2026-6911"},
		},
		{
			name: "a reached id not in the allowlist fails", allow: allow6911, scan: "unlisted.json", today: "2026-11-20",
			refusal: "GO-2026-7777 is reached and not allowlisted",
		},
		{
			name: "an expired entry fails", allow: allow6911, scan: "reached.json", today: "2026-12-05",
			refusal: "GO-2026-6911 expired on 2026-12-04",
		},
		{
			name: "a listed id that is not reached fails", allow: allow6911, scan: "clean.json", today: "2026-11-20",
			refusal: "GO-2026-6911 is allowlisted but no longer reached",
		},
		{
			name: "a malformed entry fails", allow: "GO-2026-6911 2026-12-04\n", scan: "reached.json", today: "2026-11-20",
			refusal: "malformed entry",
		},
		{
			name: "an impossible month and day fail", allow: "GO-2026-6911 2099-99-99 https://github.com/jeremyhahn/go-xkms/issues/2326\n", scan: "reached.json", today: "2026-11-20",
			refusal: "malformed entry",
		},
		{
			name: "a day past the end of the month fails", allow: "GO-2026-6911 2026-02-30 https://github.com/jeremyhahn/go-xkms/issues/2326\n", scan: "reached.json", today: "2026-11-20",
			refusal: "malformed entry",
		},
		{
			name: "February 29 of a common year fails", allow: "GO-2026-6911 2027-02-29 https://github.com/jeremyhahn/go-xkms/issues/2326\n", scan: "reached.json", today: "2026-11-20",
			refusal: "malformed entry",
		},
		{
			name: "February 29 of a leap year passes", allow: "GO-2026-6911 2028-02-29 https://github.com/jeremyhahn/go-xkms/issues/2326\n", scan: "reached.json", today: "2026-11-20",
			want: []string{"allowlisted GO-2026-6911 until 2028-02-29"},
		},
		{
			name: "a bare https:// URL fails", allow: "GO-2026-6911 2026-12-04 https://\n", scan: "reached.json", today: "2026-11-20",
			refusal: "malformed entry",
		},
		{
			name: "a URL without a path fails", allow: "GO-2026-6911 2026-12-04 https://github.com\n", scan: "reached.json", today: "2026-11-20",
			refusal: "malformed entry",
		},
		{
			name: "an impossible --today fails", allow: allow6911, scan: "reached.json", today: "2026-13-01",
			refusal: "is not a calendar date",
		},
		{
			name: "a failed scan fails", allow: allow6911, scan: "reached.json", today: "2026-11-20", fail: true,
			refusal: "govulncheck failed",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			allow := filepath.Join(t.TempDir(), "allow")
			if err := os.WriteFile(allow, []byte(c.allow), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := govulncheckGate(t, c.scan)
			cmd.Args = append(cmd.Args, "--allow-file", allow, "--today", c.today, "-tags=x", "./...")
			if c.fail {
				cmd.Env = append(cmd.Env, "FAKE_GOVULNCHECK_FAIL=1")
			}
			out, err := cmd.CombinedOutput()
			if c.refusal == "" {
				if err != nil {
					t.Fatalf("the gate refused: %v\n%s", err, out)
				}
				for _, w := range c.want {
					if !strings.Contains(string(out), w) {
						t.Fatalf("the output lacks %q:\n%s", w, out)
					}
				}
				return
			}
			if err == nil {
				t.Fatalf("the gate passed; want a refusal containing %q:\n%s", c.refusal, out)
			}
			if !strings.Contains(string(out), c.refusal) {
				t.Fatalf("the refusal lacks %q:\n%s", c.refusal, out)
			}
		})
	}
}

// TestGovulncheckAllowScriptIgnoresEnvironment proves that make vuln, which
// passes no --allow-file or --today, is bound to the checked-in allowlist and
// the current UTC date: GOVULNCHECK_ALLOW_FILE and GOVULNCHECK_TODAY in the
// caller's environment cannot accept a reached id or revive an expired entry.
// reachedTwiceScan is a scan with one id reached from two places, each with
// its position, and a second id whose only frame carries no position.
const reachedTwiceScan = `{"finding":{"osv":"GO-2026-6911","trace":[
  {"module":"example.com/lib","package":"example.com/lib/transport","function":"Start","receiver":"*StreamableHTTP","position":{"filename":"transport/http.go","line":7,"column":1}},
  {"module":"example.com/lib","package":"example.com/lib/client","function":"Dial","position":{"filename":"client/client.go","line":9,"column":2}},
  {"module":"example.com/app","package":"example.com/app/pkg/a","function":"Open","receiver":"*Conn","position":{"filename":"pkg/a/a.go","line":41,"column":13}},
  {"module":"example.com/app","package":"example.com/app/cmd","function":"main","position":{"filename":"cmd/main.go","line":5,"column":3}}]}}
{"finding":{"osv":"GO-2026-6911","trace":[
  {"module":"example.com/lib","package":"example.com/lib/transport","function":"Start","receiver":"*StreamableHTTP"},
  {"module":"example.com/app","package":"example.com/app/pkg/b","function":"Run","position":{"filename":"pkg/b/b.go","line":88,"column":4}}]}}
{"finding":{"osv":"GO-2026-7777","trace":[
  {"module":"example.com/other","package":"example.com/other/pkg","function":"Parse"}]}}
`

// TestGovulncheckAllowScriptPrintsWhereReached: for every reached finding,
// allowlisted or not, the gate prints the package, function and position in
// the scanned module that reaches the vulnerable symbol. Printing a place
// accepts nothing: the unlisted id still fails the gate.
func TestGovulncheckAllowScriptPrintsWhereReached(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "scan.json"), []byte(reachedTwiceScan), 0o600); err != nil {
		t.Fatal(err)
	}
	const vulnerable = "example.com/lib/transport.(*StreamableHTTP).Start"
	placesOf6911 := []string{
		"GO-2026-6911 reached at pkg/a/a.go:41:13 in example.com/app/pkg/a.(*Conn).Open, reaches " + vulnerable,
		"GO-2026-6911 reached at pkg/b/b.go:88:4 in example.com/app/pkg/b.Run, reaches " + vulnerable,
	}
	for _, c := range []struct {
		name  string
		allow string
		fail  bool
		want  []string
	}{
		{
			name: "an unlisted id fails and its place is printed", allow: allow6911, fail: true,
			want: append([]string{
				"GO-2026-7777 is reached and not allowlisted",
				"GO-2026-7777 reached at an unknown position in example.com/other/pkg.Parse",
			}, placesOf6911...),
		},
		{
			name:  "allowlisted ids pass and their places are printed",
			allow: allow6911 + "GO-2026-7777 2026-12-04 https://github.com/jeremyhahn/go-xkms/issues/2326\n",
			want:  placesOf6911,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			allow := filepath.Join(t.TempDir(), "allow")
			if err := os.WriteFile(allow, []byte(c.allow), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := govulncheckGate(t, "scan.json")
			cmd.Env = append(cmd.Env, "FAKE_GOVULNCHECK_DIR="+dir)
			cmd.Args = append(cmd.Args, "--allow-file", allow, "--today", "2026-11-20", "./...")
			out, err := cmd.CombinedOutput()
			if (err != nil) != c.fail {
				t.Fatalf("gate error = %v, want failure %v:\n%s", err, c.fail, out)
			}
			for _, w := range c.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("the output lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestGovulncheckAllowScriptIgnoresEnvironment(t *testing.T) {
	allow := filepath.Join(t.TempDir(), "allow")
	if err := os.WriteFile(allow, []byte(allow6911), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, args []string, env ...string) string {
		t.Helper()
		cmd := govulncheckGate(t, "reached.json")
		cmd.Args = append(cmd.Args, args...)
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("the gate passed under an environment override:\n%s", out)
		}
		return string(out)
	}
	t.Run("GOVULNCHECK_ALLOW_FILE does not replace the checked-in allowlist", func(t *testing.T) {
		// The checked-in allowlist does not list GO-2026-6911.
		out := run(t, []string{"./..."}, "GOVULNCHECK_ALLOW_FILE="+allow, "GOVULNCHECK_TODAY=2026-11-20")
		if !strings.Contains(out, "GO-2026-6911 is reached and not allowlisted") {
			t.Fatalf("the refusal does not come from the checked-in allowlist:\n%s", out)
		}
	})
	t.Run("GOVULNCHECK_TODAY does not replace the UTC date", func(t *testing.T) {
		// The entry expired on 2026-12-04, before any date this test runs on.
		out := run(t, []string{"--allow-file", allow, "./..."}, "GOVULNCHECK_TODAY=2026-11-20")
		if !strings.Contains(out, "GO-2026-6911 expired on 2026-12-04") {
			t.Fatalf("the refusal does not use the UTC date:\n%s", out)
		}
	})
}

// TestGovulncheckAllowFile checks that the checked-in allowlist holds no entry.
func TestGovulncheckAllowFile(t *testing.T) {
	data, err := os.ReadFile("../../.govulncheck-allow")
	if err != nil {
		t.Fatal(err)
	}
	var entries []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entries = append(entries, line)
	}
	if len(entries) != 0 {
		t.Fatalf("allowlist entries = %q; want none", entries)
	}
}
