package commands

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTLSFamilyRunsTLSGet: xkmsctl registers "tls get <key-id>", not
// "tls cert", so the TLS cell must invoke tls get, after steps that store
// a seeded certificate and chain, and check that the output is that
// certificate and chain (Codex P1, PR #2324 round 9).
func TestTLSFamilyRunsTLSGet(t *testing.T) {
	all := AllCommands()
	byName := map[string]int{}
	for i, d := range all {
		byName[d.Name] = i
	}
	i := slices.IndexFunc(all, func(d CommandDefinition) bool {
		return d.Category == CategoryTLS && slices.Equal(d.Command, []string{"tls", "get"})
	})
	if i < 0 {
		t.Fatal("no TLS definition runs tls get")
	}
	if slices.ContainsFunc(all, func(d CommandDefinition) bool { return slices.Equal(d.Command, []string{"tls", "cert"}) }) {
		t.Error("a definition still runs tls cert, which xkmsctl does not register")
	}
	def := all[i]
	if def.VerifyStdout == nil {
		t.Error("tls get output is not checked against the seeded certificate")
	}
	seeds := map[string]bool{}
	for _, step := range def.SetupSteps {
		j, ok := byName[step]
		if !ok || j > i {
			t.Errorf("setup step %q missing or after tls get", step)
			continue
		}
		for _, a := range all[j].RequiredArgs {
			for _, f := range []string{matrixTLSLeafFile, matrixTLSCAFile} {
				if strings.HasSuffix(a.Value, "/"+f) {
					seeds[f] = true
				}
			}
		}
	}
	if !seeds[matrixTLSLeafFile] || !seeds[matrixTLSCAFile] {
		t.Errorf("tls get setup steps %v do not store both seeded files (%v)", def.SetupSteps, seeds)
	}
}

// TestVerifyTLSGetOutput: the check passes only when tls get printed the
// seeded leaf and CA certificates.
func TestVerifyTLSGetOutput(t *testing.T) {
	dir := t.TempDir()
	if err := SeedTLSCertificates(dir); err != nil {
		t.Fatal(err)
	}
	leaf, err := os.ReadFile(filepath.Join(dir, matrixTLSLeafFile))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, matrixTLSCAFile))
	if err != nil {
		t.Fatal(err)
	}
	good := "TLS Certificate:\n" + string(leaf) + "\nCertificate Chain:\n" + string(ca)
	if err := VerifyTLSGetOutput(dir, good); err != nil {
		t.Errorf("matching output failed: %v", err)
	}
	if err := VerifyTLSGetOutput(dir, "TLS Certificate:\n"+string(leaf)); err == nil {
		t.Error("output without the chain passed")
	}
	other := t.TempDir()
	if err := SeedTLSCertificates(other); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTLSGetOutput(other, good); err == nil {
		t.Error("output of a different certificate passed")
	}
}
