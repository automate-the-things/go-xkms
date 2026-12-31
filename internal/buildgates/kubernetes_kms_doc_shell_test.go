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

// TestKubernetesKMSDocMigrationKeepsOtherResources asserts the staged
// migration tells the operator to keep every other entry of the resources
// list: a configuration written from its examples alone drops the rules of
// the other resources, and the API server can no longer read what their
// providers stored.
func TestKubernetesKMSDocMigrationKeepsOtherResources(t *testing.T) {
	doc := docsPathsRead(t, "docs/kubernetes-kms-plugin/user.md")
	start := strings.Index(doc, "### A cluster with existing Secrets")
	end := strings.Index(doc, "## Rotate the key")
	if start < 0 || end < start {
		t.Fatal("user.md has no migration section before Rotate the key")
	}
	section := doc[start:end]
	for _, want := range []string{
		"Keep every other entry of the configuration's `resources` list",
		"# ...every other entry of the current resources list, unchanged",
		"add the `secrets` entry before it",
		"take `secrets` out of that entry into an entry of its own before it, and leave the other resources in the original entry with their providers unchanged",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the migration section does not say %q", want)
		}
	}
}

// TestKubernetesKMSDocStatusMatchesCode asserts the user guide states the
// health check Service.Status makes: it looks at the key's own state and at
// the state of its current version, and the guide names both.
func TestKubernetesKMSDocStatusMatchesCode(t *testing.T) {
	doc := docsPathsRead(t, "docs/kubernetes-kms-plugin/user.md")
	if strings.Contains(doc, "when the key is not enabled") {
		t.Error("user.md names only the key's state as what Status checks; it checks the key and its current version")
	}
	for _, want := range []string{
		"when the key itself is disabled",
		"when its current version is not enabled",
		"The key or its current version is not enabled",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("user.md does not say %q; Status is unhealthy when the key or its current version is not enabled", want)
		}
	}
}
