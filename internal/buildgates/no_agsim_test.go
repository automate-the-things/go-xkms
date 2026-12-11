package buildgates

import (
	"regexp"
	"testing"
)

// TestMakefileHasNoAgsimTarget keeps the removed AVR trusted-firmware
// simulator out of the Makefile: row 1491 deleted the agsim target, so a
// target that still names it as a prerequisite fails with "No rule to make
// target 'agsim'".
// agsimDependencyRe matches a Makefile rule whose prerequisites name the
// removed agsim target, whatever the number of targets the rule declares.
var agsimDependencyRe = regexp.MustCompile(`(?m)^[A-Za-z0-9_.%-]+(?:[ \t]+[A-Za-z0-9_.%-]+)*[ \t]*:[^=\n]*\bagsim\b`)

func TestMakefileHasNoAgsimTarget(t *testing.T) {
	src := readMakefile(t)
	if m := agsimDependencyRe.FindString(src); m != "" {
		t.Errorf("Makefile target still depends on the removed agsim target: %q", m)
	}
}

func TestAgsimDependencyPattern(t *testing.T) {
	for _, rule := range []string{
		"test-acme: agsim",
		"test-acme coverage-acme: agsim",
		"a b\tc: build agsim lint",
	} {
		if !agsimDependencyRe.MatchString(rule) {
			t.Errorf("rule %q depends on agsim but is not matched", rule)
		}
	}
	for _, line := range []string{
		"AGSIM := agsim",
		"test-acme coverage-acme: build",
		"\t$(MAKE) agsim-free",
	} {
		if agsimDependencyRe.MatchString(line) {
			t.Errorf("line %q is not a rule depending on agsim but is matched", line)
		}
	}
}
