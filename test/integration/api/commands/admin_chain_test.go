package commands

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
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
	readKey := func(seed func(string) error, dir, name string) []byte {
		t.Helper()
		if err := seed(dir); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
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
	dir := t.TempDir()
	first := readKey(SeedAdminCertificate, dir, MatrixAdminCertFile)
	second := readKey(SeedAdminCertificate, t.TempDir(), MatrixAdminCertFile)
	if bytes.Equal(first, second) {
		t.Error("two seeded admin certificates share a public key")
	}
	if tenant := readKey(SeedTenantAdminCertificate, dir, MatrixTenantAdminCertFile); bytes.Equal(first, tenant) {
		t.Error("the tenant admin and the admin chain share a public key")
	}
}

// TestSeedAdminCertificate_UnwritableDir covers the refusal path of both
// seeders.
func TestSeedAdminCertificate_UnwritableDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	for name, seed := range map[string]func(string) error{
		MatrixAdminCertFile: SeedAdminCertificate, MatrixTenantAdminCertFile: SeedTenantAdminCertificate,
	} {
		if err := seed(missing); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("seed %s into a missing directory = %v, want fs.ErrNotExist", name, err)
		}
	}
}

// commandFlags returns the flag values the matrix passes for the command.
func commandFlags(t *testing.T, name string) map[string]string {
	t.Helper()
	for _, cmd := range AllCommands() {
		if cmd.Name != name {
			continue
		}
		flags := map[string]string{}
		for _, arg := range append(slices.Clone(cmd.RequiredArgs), cmd.OptionalArgs...) {
			flags[arg.Flag] = arg.Value
		}
		return flags
	}
	t.Fatalf("no command %s", name)
	return nil
}

// TestMatrix_TenantCreateNamesFirstAdmin pins the flags tenant create
// requires: a tenant is created with its first admin, on that admin's own
// certificate.
func TestMatrix_TenantCreateNamesFirstAdmin(t *testing.T) {
	flags := commandFlags(t, "tenant-create")
	if flags["admin-username"] == "" {
		t.Error("tenant-create passes no --admin-username")
	}
	if want := MatrixWorkDir + "/" + MatrixTenantAdminCertFile; flags["admin-cert"] != want {
		t.Errorf("tenant-create --admin-cert = %q, want %q", flags["admin-cert"], want)
	}
}

// TestMatrix_SSHCellsAddressCallersTenant pins the address of every ssh cell:
// the CLI's default owner is not the caller, and the server answers it as a
// missing key.
func TestMatrix_SSHCellsAddressCallersTenant(t *testing.T) {
	for _, cmd := range SSHCommands() {
		flags := commandFlags(t, cmd.Name)
		if flags["scope"] != "tenant" || flags["owner"] != matrixSSHTenant {
			t.Errorf("%s addresses scope %q owner %q, want tenant %q", cmd.Name, flags["scope"], flags["owner"], matrixSSHTenant)
		}
	}
}
