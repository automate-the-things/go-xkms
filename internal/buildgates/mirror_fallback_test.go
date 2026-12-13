package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// aptFallbackDef is the shell function every apt_proxy RUN calls apt-get
// through: it runs apt-get with the proxy options in $p and, when that fails,
// clears $p, refreshes the lists upstream and runs the command again, so a
// LAN apt cache that is down slows a build instead of failing it (main runs
// 47405409430 and 47405039093: "No route to host", then "Unable to locate
// package"). apt still checks the signed Release files either way.
const aptFallbackDef = `aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }`

// TestAptRunsFallBackUpstream pins every apt_proxy RUN to aptFallbackDef and
// to calling apt-get only through it.
func TestAptRunsFallBackUpstream(t *testing.T) {
	for _, f := range aptBuilt {
		df := readCacheFile(t, f)
		n := 0
		for _, run := range cacheRun.FindAllString(df, -1) {
			if !strings.Contains(run, aptSecret) {
				continue
			}
			n++
			head := strings.SplitN(run, "\n", 3)[:1]
			if !strings.Contains(run, aptFallbackDef) {
				t.Errorf("%s: an apt_proxy RUN (%s) does not define aptx: a down apt cache fails the build", f, strings.Join(head, " "))
				continue
			}
			if strings.Contains(strings.ReplaceAll(run, aptFallbackDef, ""), "apt-get") {
				t.Errorf("%s: an apt_proxy RUN (%s) calls apt-get outside aptx, with no upstream fallback", f, strings.Join(head, " "))
			}
		}
		if n == 0 {
			t.Errorf("%s: no apt_proxy RUN found: the parse found nothing to check", f)
		}
	}
}

// fakeAptGet behaves like apt-get through a dead proxy: update "succeeds"
// with no lists (apt only warns), every other proxied command fails, and
// every command without the proxy succeeds unless FAKE_FAIL is set.
const fakeAptGet = `#!/bin/sh
echo "$*" >> "$FAKE_DIR/calls"
case "$*" in
*Proxy=*' update') exit 0 ;;
*Proxy=*) exit 100 ;;
esac
exit "${FAKE_FAIL:-0}"
`

func TestAptFallbackDef(t *testing.T) {
	const proxy = "-o Acquire::http::Proxy=http://proxy.invalid"
	for _, c := range []struct {
		name, p, fail string
		wantCode      int
		wantCalls     []string
	}{
		{"a dead proxy", proxy, "", 0, []string{
			proxy + " update", proxy + " install -y curl", "update", "install -y curl", "install -y git",
		}},
		{"no proxy", "", "", 0, []string{"update", "install -y curl", "install -y git"}},
		{"a failing apt with no proxy", "", "100", 100, []string{"update"}},
		{"a dead proxy and a failing upstream", proxy, "100", 100, []string{proxy + " update", proxy + " install -y curl", "update"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "apt-get"), []byte(fakeAptGet), 0o755); err != nil { // #nosec G306 -- the stub must be executable
				t.Fatal(err)
			}
			script := "p='" + c.p + "'; " + aptFallbackDef + "; aptx update && aptx install -y curl && aptx install -y git"
			cmd := exec.Command("sh", "-c", script) // #nosec G204 -- a fixed test script
			cmd.Env = []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"), "FAKE_DIR=" + dir, "FAKE_FAIL=" + c.fail}
			out, err := cmd.CombinedOutput()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.wantCode {
				t.Fatalf("exit %d; want %d\n%s", code, c.wantCode, out)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if got, want := string(calls), strings.Join(c.wantCalls, "\n")+"\n"; got != want {
				t.Fatalf("apt-get calls:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// fakeApkDeadMirror fails like apk against a mirror that refuses connections
// (exit 99, "stale/unavailable repositories") and succeeds once the
// repositories file names dl-cdn again.
const fakeApkDeadMirror = `#!/bin/sh
echo run >> "$FAKE_DIR/runs"
case "$(cat "$APK_REPOSITORIES")" in
*dl-cdn.alpinelinux.org*) exit 0 ;;
esac
exit 99
`

func TestApkMirrorFallsBackUpstream(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(cachesRoot, apkHelper))
	if err != nil {
		t.Fatal(err)
	}
	const repos = "https://dl-cdn.alpinelinux.org/alpine/v3.24/main\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apk"), []byte(fakeApkDeadMirror), 0o755); err != nil { // #nosec G306 -- the stub must be executable
		t.Fatal(err)
	}
	rf := filepath.Join(dir, "repositories")
	if err := os.WriteFile(rf, []byte(repos), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script, "add", "git") // #nosec G204 -- the repository's own script
	cmd.Env = []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"), "APK_REPOSITORIES=" + rf,
		"APK_MIRROR=http://127.0.0.1:9/alpine", "FAKE_DIR=" + dir}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("apk-mirror with a dead mirror: %v\n%s", err, out)
	}
	if runs, _ := os.ReadFile(filepath.Join(dir, "runs")); string(runs) != "run\nrun\n" {
		t.Fatalf("apk ran %q; want twice (mirror, then upstream)", runs)
	}
	if strings.Contains(string(out), "127.0.0.1") {
		t.Fatalf("the output names the mirror: %s", out)
	}
	if after, _ := os.ReadFile(rf); string(after) != repos {
		t.Fatalf("the repositories file was left as %q", after)
	}
}
