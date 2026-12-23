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

package buildgates

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestPairingUSBVariants builds and tests pkg/pairingproto and the SDK's
// re-export sdk/go/pairingproto with and without the build tag usb. No other
// CI target passes the tag, so without this gate the libusb transport and
// its SDK aliases would never compile in CI. The tagged cases need cgo,
// libusb-1.0-0-dev and pkg-config (Dockerfile.ci installs them).
func TestPairingUSBVariants(t *testing.T) {
	mods := []struct {
		name, dir, pkg string
		listFiles      bool
	}{
		{"pkg", repoRoot, "./pkg/pairingproto", true},
		{"sdk", filepath.Join(repoRoot, "sdk", "go"), "./pairingproto", false},
	}
	for _, m := range mods {
		for _, tag := range []string{"", "usb"} {
			label := "untagged"
			if tag != "" {
				label = "tag_" + tag
			}
			t.Run(m.name+"/"+label, func(t *testing.T) {
				// -tags= is always passed so tags from GOFLAGS cannot
				// select the variant.
				tagsFlag := "-tags=" + tag
				if m.listFiles {
					files := goListFiles(t, m.dir, tagsFlag, m.pkg)
					has := func(f string) bool { return slices.Contains(files, f) }
					if !has("aoa.go") {
						t.Errorf("go list %s %s: GoFiles %v lack aoa.go", tagsFlag, m.pkg, files)
					}
					hasReal, hasStub := has("usb_transport.go"), has("usb_transport_stub.go")
					if tag == "usb" && (!hasReal || hasStub) {
						t.Errorf("go list %s %s: GoFiles %v, want usb_transport.go and not usb_transport_stub.go", tagsFlag, m.pkg, files)
					}
					if tag == "" && (hasReal || !hasStub) {
						t.Errorf("go list %s %s: GoFiles %v, want usb_transport_stub.go and not usb_transport.go", tagsFlag, m.pkg, files)
					}
				}
				args := []string{"test", "-count=1", tagsFlag, m.pkg}
				out, err := goCmd(m.dir, args...).CombinedOutput()
				if err != nil {
					hint := ""
					if tag == "usb" {
						hint = " (the usb variant needs cgo, libusb-1.0-0-dev and pkg-config)"
					}
					t.Fatalf("go %s in %s: %v%s\n%s", strings.Join(args, " "), m.dir, err, hint, out)
				}
			})
		}
	}
}

// goCmd returns a go command in dir with cgo on and the make test-selection
// variables dropped from the environment.
func goCmd(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(envWithoutGoTestPkgs(), "CGO_ENABLED=1")
	return cmd
}

// goListFiles returns the GoFiles of pkg under tagsFlag.
func goListFiles(t *testing.T, dir, tagsFlag, pkg string) []string {
	t.Helper()
	args := []string{"list", tagsFlag, "-f", `{{join .GoFiles " "}}`, pkg}
	out, err := goCmd(dir, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("go %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return strings.Fields(string(out))
}
