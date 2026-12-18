package buildgates

import (
	"os/exec"
	"strings"
	"testing"
)

// kubernetesKMSDocShellBlocks returns the ```sh blocks of
// docs/kubernetes-kms-plugin/user.md, the scripts operators run before they
// remove their old encryption providers.
func kubernetesKMSDocShellBlocks(t *testing.T) []string {
	t.Helper()
	doc := docsPathsRead(t, "docs/kubernetes-kms-plugin/user.md")
	var blocks []string
	var cur []string
	in := false
	for _, line := range strings.Split(doc, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case !in && trim == "```sh":
			in, cur = true, nil
		case in && trim == "```":
			in = false
			blocks = append(blocks, strings.Join(cur, "\n")+"\n")
		case in:
			cur = append(cur, line)
		}
	}
	if len(blocks) == 0 {
		t.Fatal("docs/kubernetes-kms-plugin/user.md has no sh block")
	}
	return blocks
}

// TestKubernetesKMSDocShellContinuations asserts every line continuation in
// the user guide's sh scripts is a single trailing backslash (#3452): a
// doubled one escapes itself, ends the command at the newline and runs the
// next line as a command of its own.
func TestKubernetesKMSDocShellContinuations(t *testing.T) {
	for i, block := range kubernetesKMSDocShellBlocks(t) {
		for n, line := range strings.Split(block, "\n") {
			if trail := len(line) - len(strings.TrimRight(line, `\`)); trail > 1 {
				t.Errorf("sh block %d line %d ends in %d backslashes; want one: %q", i+1, n+1, trail, line)
			}
		}
	}
}

// TestKubernetesKMSDocShellParses asserts every sh block of the user guide
// parses with sh -n.
func TestKubernetesKMSDocShellParses(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	for i, block := range kubernetesKMSDocShellBlocks(t) {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(block)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("sh block %d does not parse: %v\n%s", i+1, err, out)
		}
	}
}
