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

//go:build integration && initceremony

package initceremony

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// singleNodeAssetsEnv names a directory that holds a release's assets and
// the runbook. It is set only in the clean container of `make
// integration-test-initceremony`, where the test is root and installs to /.
// Unset, the test builds the assets and installs below a temporary directory
// with DESTDIR, which needs neither root nor a container.
const singleNodeAssetsEnv = "XKMS_SINGLE_NODE_ASSETS"

const (
	singleNodeRunbook = "single-node.md"
	singleNodeVersion = "0.0.0-test"
	singleNodePIN     = "so-pin-0123456789"
	singleNodeVault   = "vault passphrase 1"
	singleNodeSecret  = "wiki-s3cret-value"
)

// systemctlShim stands in for systemd, which no container here runs: it
// starts and stops the ExecStart of the installed unit as the unit's User,
// with the runtime directory systemd gives and removes around each run. The
// process outlives the shim that started it, and PID 1 of a container need not
// reap it: a zombie has exited, so stop counts it as stopped.
// SHIM_STOP_POLLS is how often stop looks, every 0.1 s, before it gives up.
const systemctlShim = `#!/bin/bash
set -euo pipefail
unit=/etc/systemd/system/xkmsd.service
get() { sed -n "s/^$1=//p" "$unit"; }
user=$(get User) run=/run/xkms pidfile="$SHIM_DIR/pid"
start() {
	if [ "$(id -u)" -eq 0 ]; then install -d -o "$user" -g "$user" -m "$(get RuntimeDirectoryMode)" "$run"; else mkdir -p "$run"; fi
	cd "$(get WorkingDirectory)"
	env -u XKMS_SO_PIN runuser -u "$user" -- $(get ExecStart) </dev/null >>"$SHIM_DIR/xkmsd.log" 2>&1 &
	echo $! >"$pidfile"
}
running() { kill -0 "$1" 2>/dev/null && [[ "$(ps -o stat= -p "$1")" != Z* ]]; }
stop() {
	local pid; pid=$(cat "$pidfile")
	pkill -TERM -P "$pid" || kill -TERM "$pid"
	for _ in $(seq "${SHIM_STOP_POLLS:-300}"); do running "$pid" || { rm -rf "$run"; return 0; }; sleep 0.1; done
	echo "xkmsd did not stop" >&2; exit 1
}
case "$*" in
"daemon-reload") ;;
"enable --now xkmsd") start ;;
"restart xkmsd") stop; start ;;
"stop xkmsd") stop ;;
*) echo "systemctl shim: unexpected: $*" >&2; exit 1 ;;
esac
`

// runuserShim runs the command as the caller, for the run without root. As
// for a command run from root's shell, HOME and, for `xkmsd init`, the current
// directory are closed to the user it runs as.
const runuserShim = `#!/bin/bash
[ "$1 $3" = '-u --' ] || exit 1
shift 3
mkdir -p "$SHIM_DIR/root" && chmod 700 "$SHIM_DIR/root"
if [ "$2" = init ]; then cd "$SHIM_DIR/root"; fi
chmod 000 "$SHIM_DIR/root"
HOME="$SHIM_DIR/root" exec "$@"
`

// singleNodeAssets returns the directory with the release's files: the one
// the environment names, or one built here with the names a release has.
func singleNodeAssets(t *testing.T) string {
	t.Helper()
	if dir := os.Getenv(singleNodeAssetsEnv); dir != "" {
		return dir
	}
	bins, root, dir := buildBinaries(t), projectRoot(t), t.TempDir()
	suffix := "-" + singleNodeVersion + "-linux-" + runtime.GOARCH
	files := map[string]string{
		"xkmsd" + suffix:         bins.xkmsd,
		"xkmsctl" + suffix:       bins.xkmsctl,
		"install.sh":             filepath.Join(root, "configs/install.sh"),
		"xkmsd.service":          filepath.Join(root, "configs/xkmsd.service"),
		"xkmsd-single-node.yaml": filepath.Join(root, "configs/xkmsd-single-node.yaml"),
		singleNodeRunbook:        filepath.Join(root, "docs/deployment", singleNodeRunbook),
	}
	var sums strings.Builder
	for name, src := range files {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		writeSingleNodeFile(t, filepath.Join(dir, name), string(data), 0o644)
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
	}
	writeSingleNodeFile(t, filepath.Join(dir, "checksums.txt"), sums.String(), 0o644)
	return dir
}

func writeSingleNodeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// runbookBlocks returns the runbook's marked bash blocks by name.
func runbookBlocks(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the runbook: %v", err)
	}
	blocks := map[string]string{}
	for _, m := range regexp.MustCompile("(?s)<!-- run: ([a-z0-9-]+) -->\n```bash\n(.*?)```").FindAllStringSubmatch(string(data), -1) {
		blocks[m[1]] = m[2]
	}
	return blocks
}

// TestSingleNodeInstall follows docs/deployment/single-node.md with the
// release's files on a host that has none of them: it installs, initializes,
// generates a key, stores a vault entry, restarts, and reads both back. The
// passphrase node must be sealed after the restart and opened by the
// runbook's one command; the tpm2 node must need no command.
func TestSingleNodeInstall(t *testing.T) {
	assets := singleNodeAssets(t)
	for _, strategy := range []string{"passphrase", "tpm2"} {
		t.Run(strategy, func(t *testing.T) { runSingleNode(t, assets, strategy) })
	}
}

func runSingleNode(t *testing.T, assets, strategy string) {
	clean := os.Getenv(singleNodeAssetsEnv) != ""
	shims := t.TempDir()
	rebase := func(s string) string { return s }
	path := shims + ":" + os.Getenv("PATH")
	env := append(os.Environ(), "SHIM_DIR="+shims)
	if clean {
		if err := clearSingleNodeHost(singleNodePaths); err != nil {
			t.Fatalf("this is not a clean container: %v", err)
		}
		t.Cleanup(func() { removeSingleNode(t) })
	} else {
		dest := t.TempDir()
		port := strconv.Itoa(freePort(t))
		paths := regexp.MustCompile(`/(etc/xkms|etc/systemd|var/lib/xkms|run/xkms|usr/bin/xkms)`)
		rebase = func(s string) string {
			return strings.ReplaceAll(paths.ReplaceAllString(s, dest+"/$1"), "8443", port)
		}
		path = shims + ":" + dest + "/usr/bin:" + os.Getenv("PATH")
		env = append(env, "DESTDIR="+dest)
		writeSingleNodeFile(t, filepath.Join(shims, "runuser"), runuserShim, 0o755)
	}
	env = append(env, "PATH="+path)
	writeSingleNodeFile(t, filepath.Join(shims, "systemctl"), rebase(systemctlShim), 0o755)

	blocks := runbookBlocks(t, filepath.Join(assets, singleNodeRunbook))
	block := func(name string) string {
		b, ok := blocks[name]
		if !ok {
			t.Fatalf("the runbook has no block %q", name)
		}
		return rebase(b)
	}
	bash := func(stdin, script string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-c", "set -euo pipefail\n"+script)
		cmd.Dir, cmd.Env, cmd.Stdin = assets, env, strings.NewReader(stdin)
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := bash("", block("install")); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	config, unit := rebase("/etc/xkms/xkmsd.yaml"), rebase("/etc/systemd/system/xkmsd.service")
	if !clean {
		// The files name the paths of a real install; move them below dest.
		for _, f := range []string{config, unit} {
			rewriteSingleNodeFile(t, f, rebase)
		}
	} else if out, err := bash("", `[ "$(stat -c '%U:%G %a' /etc/xkms/xkmsd.yaml /var/lib/xkms | xargs)" = "root:xkms 640 xkms:xkms 750" ]`); err != nil {
		t.Fatalf("owner or mode of the installed config or data directory is wrong: %v\n%s", err, out)
	}

	unseal, sealed := block("unseal"), "true"
	if strategy == "tpm2" {
		if out, err := bash("", block("tpm2")); err != nil {
			t.Fatalf("choose tpm2: %v\n%s", err, out)
		}
		port, err := launchSwtpm(t)
		if err != nil {
			t.Fatalf("swtpm: %v", err)
		}
		// The one difference from a host with a TPM: a software TPM over TCP.
		rewriteSingleNodeFile(t, config, func(s string) string {
			return strings.Replace(s, "    device_path: \"/dev/tpmrm0\"\n", fmt.Sprintf(
				"    device_path: \"/dev/tpmrm0\"\n    use_simulator: true\n    simulator_host: \"127.0.0.1\"\n    simulator_port: %d\n", port), 1)
		})
		unseal, sealed = "", ""
	}

	t.Cleanup(func() {
		if out, err := bash("", "systemctl stop xkmsd"); err != nil {
			t.Errorf("stop xkmsd: %v\n%s", err, out)
		}
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(shims, "xkmsd.log"))
			t.Logf("xkmsd log (tail):\n%s", log[max(0, len(log)-6000):])
		}
	})
	stateProbe := ""
	if sealed != "" {
		stateProbe = rebase("\necho; echo \"STATE $(curl -fsS --retry 60 --retry-delay 1 --retry-connrefused --cacert /var/lib/xkms/unified-tls/cert.pem https://localhost:8443/v1/barrier/status)\"\n")
	}
	script := strings.Join([]string{
		block("init"), block("start"), unseal, block("client"), block("use"),
		"echo RESTARTED; systemctl restart xkmsd", stateProbe, unseal,
		// The runbook's wait, before the first command after the restart.
		block("client"), block("read-back"),
	}, "\n")
	out, err := bash(strings.Join([]string{singleNodePIN, singleNodeVault, singleNodeSecret, ""}, "\n"), script)
	if err != nil {
		t.Fatalf("follow the runbook: %v\n%s", err, out)
	}
	_, after, _ := strings.Cut(out, "RESTARTED")
	if sealed != "" && !regexp.MustCompile(`STATE .*"sealed":\s*true`).MatchString(after) {
		t.Errorf("the passphrase node is not sealed after a restart:\n%s", after)
	}
	for _, want := range []string{"signing-1", singleNodeSecret} {
		if !strings.Contains(after, want) {
			t.Errorf("%q is not read back after the restart:\n%s", want, after)
		}
	}
	info, err := os.Stat(rebase("/var/lib/xkms/admin-key.pem"))
	if err != nil {
		t.Fatalf("administrator key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("administrator key mode = %o, want 600", info.Mode().Perm())
	}
}

func rewriteSingleNodeFile(t *testing.T, path string, edit func(string) string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	changed := edit(string(data))
	if changed == string(data) {
		t.Fatalf("%s: nothing to rewrite, the file is not the one this test knows", path)
	}
	writeSingleNodeFile(t, path, changed, 0o640)
}

// singleNodePaths are what an install and a run of the node leave on a host.
var singleNodePaths = []string{
	"/etc/xkms", "/var/lib/xkms", "/run/xkms", "/usr/bin/xkmsd", "/usr/bin/xkmsctl", "/etc/systemd/system/xkmsd.service",
}

// clearSingleNodeHost returns an error that names the first of paths the host
// already has, or that it cannot check. An empty directory is no install and is removed: the
// devcontainer image has an empty /etc/xkms and /run/xkms of its own user.
func clearSingleNodeHost(paths []string) error {
	for _, p := range paths {
		// Rmdir removes nothing but an empty directory.
		if err := syscall.Rmdir(p); err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("%s exists before the install: %w", p, err)
		}
	}
	return nil
}

// TestSingleNodeCleanHost proves the check in front of the install in the
// clean container, which only runs there.
func TestSingleNodeCleanHost(t *testing.T) {
	dir := t.TempDir()
	empty, full, file := filepath.Join(dir, "empty"), filepath.Join(dir, "full"), filepath.Join(dir, "file")
	for _, d := range []string{empty, full} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeSingleNodeFile(t, filepath.Join(full, "xkmsd.yaml"), "old", 0o644)
	writeSingleNodeFile(t, file, "old", 0o644)

	if err := clearSingleNodeHost([]string{filepath.Join(dir, "absent"), empty}); err != nil {
		t.Errorf("a host with an empty directory is refused: %v", err)
	}
	if _, err := os.Lstat(empty); !os.IsNotExist(err) {
		t.Errorf("the empty directory is still there: %v", err)
	}
	for _, p := range []string{full, file} {
		if err := clearSingleNodeHost([]string{p}); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("a host with %s = %v, want a refusal that names it", p, err)
		}
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("a refused host lost %s: %v", p, err)
		}
	}
}

// TestSingleNodeSystemctlStop proves the stop of the systemctl stand-in: it
// returns for a process that exited and that nobody reaps, as under a
// container's PID 1, and fails for one that keeps running.
func TestSingleNodeSystemctlStop(t *testing.T) {
	for _, tc := range []struct {
		name, script, polls string
		stops               bool
	}{
		{"exited and not reaped", "echo ready; exec sleep 300", "300", true},
		{"keeps running", "trap '' TERM; echo ready; exec sleep 300", "20", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			unit, run, shim := filepath.Join(dir, "xkmsd.service"), filepath.Join(dir, "run"), filepath.Join(dir, "systemctl")
			writeSingleNodeFile(t, unit, "[Service]\nUser=xkms\n", 0o644)
			writeSingleNodeFile(t, shim, strings.NewReplacer(
				"/etc/systemd/system/xkmsd.service", unit, "/run/xkms", run).Replace(systemctlShim), 0o755)
			if err := os.Mkdir(run, 0o755); err != nil {
				t.Fatal(err)
			}

			// This process is the parent and waits only in the cleanup, so the
			// child stays a zombie once it has exited.
			child := exec.Command("bash", "-c", tc.script)
			ready, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = child.Process.Kill()
				_ = child.Wait()
			})
			if _, err := ready.Read(make([]byte, 1)); err != nil {
				t.Fatalf("the child did not start: %v", err)
			}
			writeSingleNodeFile(t, filepath.Join(dir, "pid"), strconv.Itoa(child.Process.Pid)+"\n", 0o644)

			stop := exec.Command("bash", shim, "stop", "xkmsd")
			stop.Env = append(os.Environ(), "SHIM_DIR="+dir, "SHIM_STOP_POLLS="+tc.polls)
			out, err := stop.CombinedOutput()
			_, statErr := os.Stat(run)
			if tc.stops {
				if err != nil || !os.IsNotExist(statErr) {
					t.Errorf("stop of an exited process = %v, runtime directory: %v\n%s", err, statErr, out)
				}
				return
			}
			if err == nil || !strings.Contains(string(out), "xkmsd did not stop") || statErr != nil {
				t.Errorf("stop of a running process = %v, runtime directory: %v, want a failure\n%s", err, statErr, out)
			}
		})
	}
}

// removeSingleNode empties the container for the next subtest.
func removeSingleNode(t *testing.T) {
	t.Helper()
	for _, p := range singleNodePaths {
		if err := os.RemoveAll(p); err != nil {
			t.Errorf("remove %s: %v", p, err)
		}
	}
}

// TestSingleNodeInstallRefuses proves install.sh changes nothing when the
// files beside it do not name one install, and keeps a configuration.
func TestSingleNodeInstallRefuses(t *testing.T) {
	if os.Getenv(singleNodeAssetsEnv) != "" {
		t.Fatalf("%s is set: this test installs below a temporary directory", singleNodeAssetsEnv)
	}
	assets := singleNodeAssets(t)
	install := func(dest string) (string, error) {
		cmd := exec.Command("bash", filepath.Join(assets, "install.sh"))
		cmd.Env = append(os.Environ(), "DESTDIR="+dest)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	refused := func(why string) {
		t.Helper()
		dest := t.TempDir()
		out, err := install(dest)
		if err == nil || !strings.Contains(out, why) {
			t.Errorf("install.sh = %v, want a refusal with %q:\n%s", err, why, out)
		}
		if left, err := os.ReadDir(dest); err != nil || len(left) != 0 {
			t.Errorf("a refused install left %v (%v)", left, err)
		}
	}

	if os.Geteuid() != 0 {
		// An empty DESTDIR is an install to this host, which needs root.
		if out, err := install(""); err == nil || !strings.Contains(out, "must run as root") {
			t.Errorf("install.sh without root = %v, want a refusal:\n%s", err, out)
		}
	}

	// The runbook's block, typed into a shell that goes on after a failed
	// command: a file that is absent, has no line in checksums.txt or fails its
	// checksum must stop the install.
	runBlock := func(dest string) (string, error) {
		cmd := exec.Command("bash", "-c", runbookBlocks(t, filepath.Join(assets, singleNodeRunbook))["install"])
		cmd.Dir, cmd.Env = assets, append(os.Environ(), "DESTDIR="+dest)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	sums := filepath.Join(assets, "checksums.txt")
	release, err := os.ReadFile(sums)
	if err != nil {
		t.Fatal(err)
	}
	xkmsd, xkmsctl := "xkmsd-"+singleNodeVersion+"-linux-"+runtime.GOARCH, "xkmsctl-"+singleNodeVersion+"-linux-"+runtime.GOARCH
	for _, name := range []string{xkmsd, xkmsctl, "install.sh", "xkmsd.service", "xkmsd-single-node.yaml"} {
		file, away := filepath.Join(assets, name), filepath.Join(t.TempDir(), "away")
		absent := name + ": "
		if strings.HasSuffix(name, runtime.GOARCH) {
			absent = strings.TrimSuffix(name, singleNodeVersion+"-linux-"+runtime.GOARCH) + "*-linux-*: not downloaded"
		}
		for _, tc := range []struct {
			fault, why    string
			spoil, repair func() error
		}{
			{"altered", name + ": FAILED", func() error {
				if err := os.Rename(file, away); err != nil {
					return err
				}
				return os.WriteFile(file, []byte("altered"), 0o600)
			}, func() error { return os.Rename(away, file) }},
			{"absent", absent, func() error { return os.Rename(file, away) }, func() error { return os.Rename(away, file) }},
			{"not in checksums.txt", name + ": not downloaded, or not in checksums.txt", func() error {
				line := regexp.MustCompile(`(?m)^[0-9a-f]{64}  ` + regexp.QuoteMeta(name) + "\n")
				return os.WriteFile(sums, line.ReplaceAll(release, nil), 0o600)
			}, func() error { return os.WriteFile(sums, release, 0o600) }},
		} {
			if err := tc.spoil(); err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			if out, err := runBlock(dest); err == nil || !strings.Contains(out, tc.why) {
				t.Errorf("install with %s %s = %v, want a refusal with %q:\n%s", name, tc.fault, err, tc.why, out)
			}
			if left, err := os.ReadDir(dest); err != nil || len(left) != 0 {
				t.Errorf("installed with %s %s: %v (%v)", name, tc.fault, left, err)
			}
			if err := tc.repair(); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The FIPS build's two names end in -fips.
	rename := func(from, to string) {
		t.Helper()
		for _, name := range []string{xkmsd, xkmsctl} {
			if err := os.Rename(filepath.Join(assets, name+from), filepath.Join(assets, name+to)); err != nil {
				t.Fatal(err)
			}
		}
	}
	rename("", "-fips")
	writeSingleNodeFile(t, sums, strings.ReplaceAll(string(release), runtime.GOARCH+"\n", runtime.GOARCH+"-fips\n"), 0o644)
	if out, err := runBlock(t.TempDir()); err != nil {
		t.Errorf("install of the FIPS build: %v\n%s", err, out)
	}
	rename("-fips", "")
	writeSingleNodeFile(t, sums, string(release), 0o644)

	second := filepath.Join(assets, "xkmsd-0.0.1-linux-"+runtime.GOARCH+"-fips")
	writeSingleNodeFile(t, second, "", 0o644)
	refused("more than one xkmsd")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	config := filepath.Join(dest, "etc/xkms/xkmsd.yaml")
	if out, err := install(dest); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	writeSingleNodeFile(t, config, "mine", 0o640)
	if out, err := install(dest); err != nil {
		t.Fatalf("second install: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(config); err != nil || string(got) != "mine" {
		t.Errorf("a second install changed the configuration: %q, %v", got, err)
	}

	if err := os.Remove(filepath.Join(assets, "xkmsd-single-node.yaml")); err != nil {
		t.Fatal(err)
	}
	refused("xkmsd-single-node.yaml is not in")
	if err := os.Remove(filepath.Join(assets, xkmsctl)); err != nil {
		t.Fatal(err)
	}
	refused("no xkmsctl-")

	// A bin/ beside the download is not a source checkout's.
	bin := filepath.Join(filepath.Dir(assets), "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSingleNodeFile(t, filepath.Join(bin, "xkmsctl"), "", 0o755)
	refused("no xkmsctl-")
}

// TestSingleNodeInstallFromCheckout proves install.sh takes the binaries of
// bin/ when it is run from configs/ of a source checkout.
func TestSingleNodeInstallFromCheckout(t *testing.T) {
	root, checkout, dest := projectRoot(t), t.TempDir(), t.TempDir()
	for _, dir := range []string{"configs", "bin"} {
		if err := os.Mkdir(filepath.Join(checkout, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"go.mod", "configs/install.sh", "configs/xkmsd.service", "configs/xkmsd-single-node.yaml"} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		writeSingleNodeFile(t, filepath.Join(checkout, name), string(data), 0o644)
	}
	for _, name := range []string{"xkmsd", "xkmsctl"} {
		writeSingleNodeFile(t, filepath.Join(checkout, "bin", name), name, 0o755)
	}
	cmd := exec.Command("bash", filepath.Join(checkout, "configs/install.sh"))
	cmd.Env = append(os.Environ(), "DESTDIR="+dest)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install from a checkout: %v\n%s", err, out)
	}
	for _, name := range []string{"xkmsd", "xkmsctl"} {
		if got, err := os.ReadFile(filepath.Join(dest, "usr/bin", name)); err != nil || string(got) != name {
			t.Errorf("%s = %q, %v, want the one of bin/", name, got, err)
		}
	}
}

// TestSingleNodeDownload proves the runbook's download stops at the first file
// it cannot get and says which.
// TestSingleNodeChooseTPM2 proves the runbook's tpm2 block succeeds only when
// the barrier strategy of the configuration is tpm2 afterwards, and that it
// changes no other strategy.
func TestSingleNodeChooseTPM2(t *testing.T) {
	root := projectRoot(t)
	block := runbookBlocks(t, filepath.Join(root, "docs/deployment", singleNodeRunbook))["tpm2"]
	installed, err := os.ReadFile(filepath.Join(root, "configs/xkmsd-single-node.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const (
		passphrase = "  strategy: \"passphrase\"\n"
		tpm2       = "  strategy: \"tpm2\"\n"
		refusal    = "the barrier strategy is not tpm2"
	)
	chosen := strings.Replace(string(installed), passphrase, tpm2, 1)
	if chosen == string(installed) {
		t.Fatal("the installed configuration does not have the passphrase strategy")
	}
	shamir := strings.Replace(string(installed), passphrase, "  strategy: \"shamir\"\n", 1)
	for _, tc := range []struct {
		name, config, want string
		chosen             bool
	}{
		{"as installed", string(installed), chosen, true},
		{"already chosen", chosen, chosen, true},
		{"another strategy", shamir, shamir, false},
		{"tpm2 only outside the barrier", "pin:\n" + tpm2 + shamir, "pin:\n" + tpm2 + shamir, false},
		{"passphrase outside the barrier", "pin:\n" + passphrase + string(installed), "pin:\n" + passphrase + chosen, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := filepath.Join(t.TempDir(), "xkmsd.yaml")
			writeSingleNodeFile(t, config, tc.config, 0o640)
			// A shell without `set -e`, as the reader's.
			out, err := exec.Command("bash", "-c", strings.ReplaceAll(block, "/etc/xkms/xkmsd.yaml", config)).CombinedOutput()
			if tc.chosen && err != nil {
				t.Errorf("choose tpm2: %v\n%s", err, out)
			}
			if !tc.chosen && (err == nil || !strings.Contains(string(out), refusal)) {
				t.Errorf("choose tpm2 = %v, want a failure with %q:\n%s", err, refusal, out)
			}
			if got, err := os.ReadFile(config); err != nil || string(got) != tc.want {
				t.Errorf("the configuration is not the expected one (%v):\n%s", err, got)
			}
		})
	}
}

func TestSingleNodeDownload(t *testing.T) {
	block := runbookBlocks(t, filepath.Join(projectRoot(t), "docs/deployment", singleNodeRunbook))["download"]
	script := strings.Replace(block, "VERSION=<version>", "VERSION="+singleNodeVersion, 1)
	if script == block {
		t.Fatalf("the download block does not set VERSION:\n%s", block)
	}
	cmd := exec.Command("bash", "-c", `curl() { echo "GET ${!###*/}"; [[ "$*" != *xkmsd.service ]]; }`+"\n"+script)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("download: %v\n%s", err, out)
	}
	suffix := "-" + singleNodeVersion + "-linux-" + runtime.GOARCH
	want := "GET xkmsd" + suffix + "\nGET xkmsctl" + suffix + "\nGET install.sh\nGET xkmsd.service\n" +
		"the download of xkmsd.service failed, nothing after it is downloaded\n"
	if string(out) != want {
		t.Errorf("download =\n%s\nwant\n%s", out, want)
	}
}
