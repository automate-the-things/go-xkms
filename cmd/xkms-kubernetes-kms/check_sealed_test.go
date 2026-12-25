// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build kubernetes

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// userGuide is the plugin's user guide, which carries the migration scan
// (check-sealed.sh) operators run before they remove the old providers.
const userGuide = "../../docs/kubernetes-kms-plugin/user.md"

// checkSealedScript returns the check-sealed.sh block of the user guide, its
// list indent removed.
func checkSealedScript(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(userGuide)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	at := -1
	for i, l := range lines {
		if strings.Contains(l, "Save it as `check-sealed.sh`") {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatalf("%s names no check-sealed.sh", userGuide)
	}
	var script []string
	in := false
	for _, l := range lines[at+1:] {
		trimmed := strings.TrimSpace(l)
		if !in {
			if trimmed == "```sh" {
				in = true
			}
			continue
		}
		if trimmed == "```" {
			return strings.Join(script, "\n") + "\n"
		}
		script = append(script, strings.TrimPrefix(l, "   "))
	}
	t.Fatalf("%s: no closed sh block after check-sealed.sh", userGuide)
	return ""
}

// fakeKubectl prints the Secret list in $FAKE_DIR/api, or fails when
// $FAKE_DIR/kubectl-fails exists.
const fakeKubectl = `#!/bin/sh
[ -e "$FAKE_DIR/kubectl-fails" ] && { echo "kubectl: refused" >&2; exit 1; }
cat "$FAKE_DIR/api"
`

// fakeEtcdctl lists the keys in $FAKE_DIR/keys (or fails when
// $FAKE_DIR/list-fails exists), and prints a key's value from
// $FAKE_DIR/values/<key with / as _>, failing when it has none. It says so
// when a value is written to a regular file.
const fakeEtcdctl = `#!/bin/sh
shift
key=$1
case "$*" in
*--keys-only*)
  [ -e "$FAKE_DIR/list-fails" ] && { echo "etcdctl: refused" >&2; exit 1; }
  cat "$FAKE_DIR/keys"; exit $? ;;
esac
f="$FAKE_DIR/values/$(echo "$key" | tr / _)"
[ -e "$f" ] || { echo "etcdctl: no value" >&2; exit 1; }
[ -f /dev/stdout ] && echo "etcdctl: value written to a file" >&2
cat "$f"
`

// fakeWc counts like wc, then removes the scan's etcd list when
// $FAKE_DIR/lose-list exists: the record loop's input can no longer be opened.
const fakeWc = `#!/bin/sh
real=$(PATH=$REAL_PATH command -v wc)
"$real" "$@" || exit $?
[ -e "$FAKE_DIR/lose-list" ] && rm -f "$TMPDIR"/*/have
exit 0
`

type scanFixture struct {
	api     string            // kubectl's NS NAME lines
	keys    string            // etcdctl's key listing
	values  map[string]string // etcd value by key
	markers []string          // kubectl-fails, list-fails, lose-list
}

const sealedValue = "k8s:enc:kms:v2:xkms:\x0a\x10sealed"

// runScan runs the user guide's scan under sh against the fixture and
// returns its exit code and combined output.
func runScan(t *testing.T, script string, fx scanFixture) (int, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	fake := filepath.Join(dir, "fake")
	tmp := filepath.Join(dir, "tmp")
	for _, d := range []string{bin, filepath.Join(fake, "values"), tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "kubectl"), fakeKubectl, 0o755)
	write(filepath.Join(bin, "etcdctl"), fakeEtcdctl, 0o755)
	write(filepath.Join(bin, "wc"), fakeWc, 0o755)
	write(filepath.Join(fake, "api"), fx.api, 0o644)
	write(filepath.Join(fake, "keys"), fx.keys, 0o644)
	for k, v := range fx.values {
		write(filepath.Join(fake, "values", strings.ReplaceAll(k, "/", "_")), v, 0o644)
	}
	for _, m := range fx.markers {
		write(filepath.Join(fake, m), "", 0o644)
	}
	scriptPath := filepath.Join(dir, "check-sealed.sh")
	write(scriptPath, script, 0o644)

	realPath := os.Getenv("PATH")
	cmd := exec.Command("sh", scriptPath)
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+realPath,
		"REAL_PATH="+realPath,
		"FAKE_DIR="+fake,
		"TMPDIR="+tmp,
	)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("sh %s: %v", scriptPath, err)
		}
		code = ee.ExitCode()
	}
	return code, out.String()
}

func goodFixture() scanFixture {
	return scanFixture{
		api:  "default   a\nkube-system   b\n",
		keys: "/registry/secrets/default/a\n\n/registry/secrets/kube-system/b\n\n",
		values: map[string]string{
			"/registry/secrets/default/a":     sealedValue,
			"/registry/secrets/kube-system/b": sealedValue,
		},
	}
}

// TestCheckSealedScan runs the user guide's migration scan: it prints
// "scan complete" only when every record etcd holds for the API's Secrets is
// sealed by the plugin, and any failing step, the record loop's own input
// included, stops it with "scan failed" (#3476).
func TestCheckSealedScan(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	script := checkSealedScript(t)

	t.Run("all sealed", func(t *testing.T) {
		code, out := runScan(t, script, goodFixture())
		if code != 0 || !strings.Contains(out, "scan complete: all 2 records sealed by the plugin") {
			t.Fatalf("exit %d, want 0 and scan complete:\n%s", code, out)
		}
	})

	// A record the migration did not seal is a Secret in plain form: the scan
	// holds each value in memory and never writes one to a file.
	t.Run("values never on disk", func(t *testing.T) {
		fx := goodFixture()
		fx.values["/registry/secrets/default/a"] = "k8s\x00\x0aplain secret"
		code, out := runScan(t, script, fx)
		if code == 0 || !strings.Contains(out, "not sealed by the plugin: /registry/secrets/default/a") {
			t.Fatalf("exit %d, want the plain record named:\n%s", code, out)
		}
		if strings.Contains(out, "value written to a file") {
			t.Fatalf("the scan wrote a record's value to a file:\n%s", out)
		}
	})

	fails := map[string]struct {
		edit func(*scanFixture)
		want string
	}{
		"kubectl fails":          {func(f *scanFixture) { f.markers = []string{"kubectl-fails"} }, "cannot list Secrets"},
		"etcd list fails":        {func(f *scanFixture) { f.markers = []string{"list-fails"} }, "cannot list etcd"},
		"etcd empty":             {func(f *scanFixture) { f.api, f.keys = "", "" }, "no Secrets in etcd"},
		"names differ":           {func(f *scanFixture) { f.api += "default   c\n" }, "etcd and the API hold different Secrets"},
		"value read fails":       {func(f *scanFixture) { delete(f.values, "/registry/secrets/kube-system/b") }, "cannot read /registry/secrets/kube-system/b"},
		"record not sealed":      {func(f *scanFixture) { f.values["/registry/secrets/default/a"] = "k8s:enc:aescbc:v1:old:x" }, "records not sealed by the plugin"},
		"record loop input lost": {func(f *scanFixture) { f.markers = []string{"lose-list"} }, "cannot read the etcd list"},
	}
	for name, tc := range fails {
		t.Run(name, func(t *testing.T) {
			fx := goodFixture()
			tc.edit(&fx)
			code, out := runScan(t, script, fx)
			if code == 0 || strings.Contains(out, "scan complete") {
				t.Fatalf("exit %d, want a failure without scan complete:\n%s", code, out)
			}
			if !strings.Contains(out, "scan failed: "+tc.want) {
				t.Fatalf("want scan failed: %s, got:\n%s", tc.want, out)
			}
		})
	}
}
