package commands

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMatrix_AdminChainOrder pins that the admin mutation cells form one
// chain: admin-create runs first, get/disable/enable act on the admin it
// created, and admin-delete removes it last.
func TestMatrix_AdminChainOrder(t *testing.T) {
	chain := []string{"admin-create", "admin-get", "admin-disable", "admin-enable", "admin-delete"}
	index := map[string]int{}
	byName := map[string]CommandDefinition{}
	for i, cmd := range AllCommands() {
		index[cmd.Name] = i
		byName[cmd.Name] = cmd
	}
	for _, name := range chain {
		if _, ok := index[name]; !ok {
			t.Fatalf("no command %s", name)
		}
	}
	for _, name := range chain[1:] {
		if index["admin-create"] >= index[name] {
			t.Errorf("admin-create (%d) does not come before %s (%d)", index["admin-create"], name, index[name])
		}
		if !slices.Equal(byName[name].SetupSteps, []string{"admin-create"}) {
			t.Errorf("%s: SetupSteps %v, want [admin-create]", name, byName[name].SetupSteps)
		}
	}
	for _, name := range chain[1 : len(chain)-1] {
		if index[name] >= index["admin-delete"] {
			t.Errorf("%s (%d) does not come before admin-delete (%d)", name, index[name], index["admin-delete"])
		}
	}

	create := byName["admin-create"]
	var method, certFile string
	for _, arg := range append(slices.Clone(create.RequiredArgs), create.OptionalArgs...) {
		switch arg.Flag {
		case "method":
			method = arg.Value
		case "cert-file":
			certFile = arg.Value
		}
	}
	if method != "mtls" {
		t.Errorf("admin-create --method = %q, want mtls", method)
	}
	if want := MatrixWorkDir + "/" + MatrixAdminCertFile; certFile != want {
		t.Errorf("admin-create --cert-file = %q, want %q", certFile, want)
	}
	if !strings.HasPrefix(certFile, MatrixWorkDir+"/") {
		t.Errorf("admin-create --cert-file %q is not under the run's work dir", certFile)
	}
}

// TestSeedAdminCertificate_WritesFreshCert pins that the admin certificate
// is generated at test time with a fresh key on every call, so the SPKI
// thumbprint admin create binds is unique per run and transport.
func TestSeedAdminCertificate_WritesFreshCert(t *testing.T) {
	readKey := func(dir string) []byte {
		t.Helper()
		if err := SeedAdminCertificate(dir); err != nil {
			t.Fatalf("SeedAdminCertificate: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, MatrixAdminCertFile))
		if err != nil {
			t.Fatalf("read seeded cert: %v", err)
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("seeded file is not a PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse seeded cert: %v", err)
		}
		if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			t.Errorf("seeded cert lacks client-auth key usage: %v", cert.ExtKeyUsage)
		}
		return cert.RawSubjectPublicKeyInfo
	}
	first := readKey(t.TempDir())
	second := readKey(t.TempDir())
	if bytes.Equal(first, second) {
		t.Error("two seeded admin certificates share a public key")
	}
}
