package buildgates

import (
	"regexp"
	"testing"
)

// TestMakefileHasNoAgsimTarget keeps the removed AVR trusted-firmware
// simulator out of the Makefile: row 1491 deleted the agsim target, so a
// target that still names it as a prerequisite fails with "No rule to make
// target 'agsim'".
func TestMakefileHasNoAgsimTarget(t *testing.T) {
	src := readMakefile(t)
	re := regexp.MustCompile(`(?m)^[A-Za-z0-9_.%-]+:[^=\n]*\bagsim\b`)
	if m := re.FindString(src); m != "" {
		t.Errorf("Makefile target still depends on the removed agsim target: %q", m)
	}
}
