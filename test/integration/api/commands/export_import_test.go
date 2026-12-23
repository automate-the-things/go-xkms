package commands

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMatrix_ImportsTheExportArtifact: a key-export cell that only checks
// for nonempty bytes passes while the export is unusable, so the matrix
// imports the very file key-export wrote (Codex P1, PR #2324 round 9).
func TestMatrix_ImportsTheExportArtifact(t *testing.T) {
	all := AllCommands()
	i := slices.IndexFunc(all, func(d CommandDefinition) bool { return d.Name == "key-import-exported" })
	if i < 0 {
		t.Fatal("no key-import-exported definition")
	}
	def := all[i]
	if !slices.Equal(def.Command, []string{"key", "import"}) {
		t.Errorf("key-import-exported runs %v, want key import", def.Command)
	}
	if !slices.Contains(def.SetupSteps, "key-export") {
		t.Errorf("key-import-exported setup %v does not include key-export", def.SetupSteps)
	}
	reads := false
	for _, a := range def.RequiredArgs {
		if strings.HasSuffix(a.Value, "/"+matrixExportedFile) {
			reads = true
		}
	}
	if !reads {
		t.Errorf("key-import-exported args %+v do not read %s", def.RequiredArgs, matrixExportedFile)
	}
	if e := slices.IndexFunc(all, func(d CommandDefinition) bool { return d.Name == "key-export" }); e < 0 || e > i {
		t.Errorf("key-export at %d must run before key-import-exported at %d", e, i)
	}
}

// TestVerifyExportedWrappedKey_NeedsAlgorithm: an export file the CLI
// cannot import (no wrapping algorithm) fails the verifier.
func TestVerifyExportedWrappedKey_NeedsAlgorithm(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, matrixExportedFile), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"WrappedKey":"d3JhcHBlZA=="}`)
	if err := VerifyExportedWrappedKey(dir); err == nil {
		t.Error("an export without Algorithm passed")
	}
	write(`{"WrappedKey":"d3JhcHBlZA==","Algorithm":"RSAES_OAEP_SHA_256","ImportToken":"dG9r"}`)
	if err := VerifyExportedWrappedKey(dir); err != nil {
		t.Errorf("a complete export failed: %v", err)
	}
}
