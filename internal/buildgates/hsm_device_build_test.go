package buildgates

// SPEC row hsm-device-protocol (#1573): the HSM device node is the headless
// xkmsd built for linux/arm64 (the NXP FRDM-IMX95-PRO). `make
// build-hsm-device` builds it, and unlike the arm64 leg of
// release-server-noui it has no `|| echo` fallback: a missing cross compiler
// or a failed compile fails the target.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hsmDeviceBuildLine returns the `go build` command `make -n
// build-hsm-device` prints.
func hsmDeviceBuildLine(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("make", "-n", "--no-print-directory", "-C", repoRoot, "build-hsm-device")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n build-hsm-device: %v\n%s", err, out)
	}
	var builds []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, " build ") && strings.Contains(line, "./cmd/xkmsd/") {
			builds = append(builds, line)
		}
	}
	if len(builds) != 1 {
		t.Fatalf("make -n build-hsm-device: want exactly one go build of ./cmd/xkmsd/, got %d:\n%s", len(builds), out)
	}
	return builds[0]
}

func TestBuildHSMDeviceBuildsHeadlessArm64Xkmsd(t *testing.T) {
	line := hsmDeviceBuildLine(t)
	for _, want := range []string{
		"GOOS=linux",
		"GOARCH=arm64",
		"CGO_ENABLED=1",
		"CC=aarch64-linux-gnu-gcc",
		"pkcs11",
		" noui\"",
		"xkmsd-noui-linux-arm64",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("build-hsm-device go build lacks %q:\n%s", want, line)
		}
	}
	if strings.Contains(line, "||") {
		t.Errorf("build-hsm-device must fail on a cross-compile error, but its go build has a fallback:\n%s", line)
	}
}

func TestBuildHSMDeviceFailsWithoutCrossCompiler(t *testing.T) {
	binDir := t.TempDir()
	missing := filepath.Join(t.TempDir(), "aarch64-linux-gnu-gcc")
	cmd := exec.Command("make", "--no-print-directory", "-C", repoRoot, "build-hsm-device",
		"HSM_DEVICE_CC="+missing, "BIN_DIR="+binDir) // #nosec G204 -- a fixed target and test paths
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("make build-hsm-device succeeded without the cross compiler %s:\n%s", missing, out)
	}
	if !strings.Contains(string(out), "cross compiler "+missing+" not found") {
		t.Errorf("make build-hsm-device must name the missing cross compiler; got:\n%s", out)
	}
	if _, statErr := os.Stat(filepath.Join(binDir, "release", "xkmsd-noui-linux-arm64")); statErr == nil {
		t.Errorf("make build-hsm-device left a binary although the cross compiler is missing")
	}
}
