// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build integration

// Package acmeadmin drives the real xkmsctl binary against a running xkmsd
// to exercise the ACME admin plane end to end: "xkmsctl acme ..." for
// status/stats/cert/account/eab, and "xkmsctl tenant ..." for tenant
// lifecycle (a separate command group — see tenant.go's doc comment for
// why one process needs both).
//
// This package replaces test/integration/cactl (go-xkms#949): go-trusted-ca's
// cactl binary no longer exists in this repository. xkmsd serves the ACME
// admin plane over REST, gRPC, QUIC and MCP (docs/acme-issuance/api.md,
// "Transport adapters"), so every "xkmsctl acme" case runs once per entry
// of XKMSCTL_ACME_TRANSPORTS (forEachACMETransport); the docker-compose
// stack lists all four. Unix sockets are not exercised here.
//
// TENANT ROUTE OWNERSHIP (see cli_test.go's testCLITenantLifecycle doc
// comment): xkmsd's core route table (pkg/api/rest/routes.go) is the one
// owner of the tenant collection "/api/v1/tenants/" and of GET/DELETE
// "/api/v1/tenants/{id}". The ACME admin plane (pkg/apimodule/
// admin_module.go, cmd/xkmsd/admin.go's adminAPIPrefixes) mounts only its
// tenant sub-resources (status, CA, EAB, roles, users) and the rename PUT,
// so "xkmsctl tenant ..." and "xkmsctl acme ..." reach the same tenant.
//
// Environment variables:
//   - XKMSCTL_BINARY: path to the xkmsctl binary (default: xkmsctl, resolved from PATH)
//   - XKMSCTL_ACME_SERVER: ACME admin REST base URL (default: https://localhost:8443);
//     the bootstrap TOFU CA fetch always uses it
//   - XKMSCTL_ACME_TRANSPORTS: "name=address" entries, comma or space separated
//     (e.g. "rest=https://xkmsd:8443 grpc=grpcs://xkmsd:9443"); each ACME case
//     runs once per entry. Unset: one entry, XKMSCTL_ACME_TRANSPORT=XKMSCTL_ACME_SERVER
//   - XKMSCTL_SERVER: xkmsd's own control-plane address, for "tenant" commands (default: https://localhost:8443)
//   - XKMSCTL_TRANSPORT: transport for "tenant" commands (default: rest)
//   - XKMSCTL_TLS_CERT / XKMSCTL_TLS_KEY / XKMSCTL_TLS_CA: mTLS client material.
//     Normally left unset: main_test.go's TestMain derives all three itself
//     (TOFU CA fetch + the qrdb first-boot admin credential — see its doc
//     comment) and only fills in what the caller did not already set.
//   - XKMSCTL_ADMIN_CRED_DIR: directory holding the qrdb first-boot
//     administrator's admin-cert.pem/admin-key.pem (default: /data/storage),
//     consumed by main_test.go, not this file.
package acmeadmin

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// defaultTimeout bounds every xkmsctl invocation this package makes.
const defaultTimeout = 30 * time.Second

// testTenantPrefix marks tenants this suite creates, for identification in
// server-side logs; cleanup is unconditional (each test deletes what it
// creates), not name-pattern-based.
const testTenantPrefix = "integration-test-"

// xkmsctlConfig holds the connection material for both xkmsctl command
// groups this suite drives.
type xkmsctlConfig struct {
	Binary string

	// ACME admin plane ("xkmsctl acme ...").
	ACMEServer    string
	ACMETransport string

	// xkmsd's own control plane ("xkmsctl tenant ...").
	Server    string
	Transport string

	// mTLS client material, shared by both command groups.
	TLSCert   string
	TLSKey    string
	TLSCACert string

	Timeout time.Duration
}

// newXkmsctlConfig builds the configuration from environment variables.
func newXkmsctlConfig() *xkmsctlConfig {
	return &xkmsctlConfig{
		Binary:        getEnvOrDefault("XKMSCTL_BINARY", "xkmsctl"),
		ACMEServer:    getEnvOrDefault("XKMSCTL_ACME_SERVER", "https://localhost:8443"),
		ACMETransport: getEnvOrDefault("XKMSCTL_ACME_TRANSPORT", "rest"),
		Server:        getEnvOrDefault("XKMSCTL_SERVER", "https://localhost:8443"),
		Transport:     getEnvOrDefault("XKMSCTL_TRANSPORT", "rest"),
		TLSCert:       os.Getenv("XKMSCTL_TLS_CERT"),
		TLSKey:        os.Getenv("XKMSCTL_TLS_KEY"),
		TLSCACert:     os.Getenv("XKMSCTL_TLS_CA"),
		Timeout:       defaultTimeout,
	}
}

func getEnvOrDefault(key, defaultValue string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultValue
}

// acmeTarget is one ACME admin transport the suite drives: the name its
// subtests carry and the --acme-server address that selects it.
type acmeTarget struct {
	Name    string
	Address string
}

// acmeTargets returns the ACME admin transports to drive, from
// XKMSCTL_ACME_TRANSPORTS: whitespace- or comma-separated name=address
// entries, e.g. "rest=https://xkmsd:8443 grpc=grpcs://xkmsd:9443". Unset, it
// is the one target XKMSCTL_ACME_SERVER/XKMSCTL_ACME_TRANSPORT name. A name
// is also passed as --acme-transport, which routes an address without a
// scheme, so it is one of rest, grpc, quic or mcp.
func acmeTargets(cfg *xkmsctlConfig) ([]acmeTarget, error) {
	spec := strings.TrimSpace(os.Getenv("XKMSCTL_ACME_TRANSPORTS"))
	if spec == "" {
		return []acmeTarget{{Name: cfg.ACMETransport, Address: cfg.ACMEServer}}, nil
	}

	var targets []acmeTarget
	for _, entry := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		name, address, ok := strings.Cut(entry, "=")
		if !ok || name == "" || address == "" {
			return nil, fmt.Errorf("XKMSCTL_ACME_TRANSPORTS entry %q is not name=address", entry)
		}
		targets = append(targets, acmeTarget{Name: name, Address: address})
	}
	return targets, nil
}

// forEachACMETransport runs fn once per ACME admin transport (acmeTargets),
// each as a subtest named after the transport with its own copy of cfg
// pointed at that transport's address.
func forEachACMETransport(t *testing.T, cfg *xkmsctlConfig, fn func(t *testing.T, cfg *xkmsctlConfig)) {
	t.Helper()
	targets, err := acmeTargets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		t.Run(target.Name, func(t *testing.T) {
			targetCfg := *cfg
			targetCfg.ACMEServer = target.Address
			targetCfg.ACMETransport = target.Name
			fn(t, &targetCfg)
		})
	}
}

// tlsArgs returns the shared --tls-cert/--tls-key/--tls-ca flags, common to
// every xkmsctl command group.
func tlsArgs(cfg *xkmsctlConfig) []string {
	var args []string
	if cfg.TLSCert != "" {
		args = append(args, "--tls-cert", cfg.TLSCert)
	}
	if cfg.TLSKey != "" {
		args = append(args, "--tls-key", cfg.TLSKey)
	}
	if cfg.TLSCACert != "" {
		args = append(args, "--tls-ca", cfg.TLSCACert)
	}
	return args
}

// xkmsctlError reports a failed xkmsctl invocation with its captured output.
type xkmsctlError struct {
	Err    error
	Stdout string
	Stderr string
	Args   []string
}

func (e *xkmsctlError) Error() string {
	return fmt.Sprintf("xkmsctl command failed: %v\nargs: %v\nstdout: %s\nstderr: %s",
		e.Err, e.Args, e.Stdout, e.Stderr)
}

func (e *xkmsctlError) Unwrap() error { return e.Err }

// run executes xkmsctl with the given full argument list and returns stdout.
func run(cfg *xkmsctlConfig, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, cfg.Binary, args...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", &xkmsctlError{Err: err, Stdout: stdout.String(), Stderr: stderr.String(), Args: args}
	}
	return stdout.String(), nil
}

// runAcme runs "xkmsctl [tls flags] --acme-server ... --acme-transport rest
// acme <args...>".
func runAcme(cfg *xkmsctlConfig, args ...string) (string, error) {
	full := append([]string{}, tlsArgs(cfg)...)
	full = append(full, "--acme-server", cfg.ACMEServer, "--acme-transport", cfg.ACMETransport, "acme")
	full = append(full, args...)
	return run(cfg, full...)
}

// runTenant runs "xkmsctl [tls flags] --server ... --transport rest tenant
// <args...>". Tenant lifecycle has no verb under "xkmsctl acme" (there is
// no ACME-admin-scoped tenant command group); it is xkmsd's own
// control-plane command, backed by the same embedded qrdb node the ACME
// admin plane delegates tenant identity to (pkg/acme/admin/tenant_service.go,
// SetTenantService), so a tenant created here is visible to "acme eab ...".
func runTenant(cfg *xkmsctlConfig, args ...string) (string, error) {
	full := append([]string{}, tlsArgs(cfg)...)
	full = append(full, "--server", cfg.Server, "--transport", cfg.Transport, "tenant")
	full = append(full, args...)
	return run(cfg, full...)
}

// requireSuccess runs xkmsctl and fails the test if it does not succeed.
func requireSuccess(t testingT, cfg *xkmsctlConfig, group string, args ...string) string {
	t.Helper()
	var (
		out string
		err error
	)
	switch group {
	case "acme":
		out, err = runAcme(cfg, args...)
	case "tenant":
		out, err = runTenant(cfg, args...)
	default:
		t.Fatalf("unknown command group %q", group)
	}
	if err != nil {
		t.Fatalf("xkmsctl %s %v should succeed: %v", group, args, err)
	}
	return out
}

// requireFail runs xkmsctl and fails the test if it succeeds.
func requireFail(t testingT, cfg *xkmsctlConfig, group string, args ...string) *xkmsctlError {
	t.Helper()
	var err error
	switch group {
	case "acme":
		_, err = runAcme(cfg, args...)
	case "tenant":
		_, err = runTenant(cfg, args...)
	default:
		t.Fatalf("unknown command group %q", group)
	}
	if err == nil {
		t.Fatalf("xkmsctl %s %v should fail", group, args)
	}
	xerr, ok := err.(*xkmsctlError)
	if !ok {
		t.Fatalf("error should be *xkmsctlError, got %T", err)
	}
	return xerr
}

// testingT is the subset of *testing.T this harness needs, so requireSuccess/
// requireFail can be shared by top-level tests and t.Run subtests alike.
type testingT interface {
	Helper()
	Fatalf(format string, args ...interface{})
}

// findXkmsctlBinary resolves cfg.Binary to a runnable path, trying the
// configured value, PATH resolution, and a couple of common build output
// locations, in that order. Returns a typed not-found error rather than
// panicking so callers can report it through the normal test-failure path.
func findXkmsctlBinary(cfg *xkmsctlConfig) error {
	candidates := []string{
		cfg.Binary,
		"xkmsctl",
		"./xkmsctl",
		"../../../cmd/xkmsctl/xkmsctl",
		"/usr/local/bin/xkmsctl",
	}

	for _, candidate := range candidates {
		resolved, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		cfg.Binary = resolved
		return nil
	}

	return caerrors.NotFoundError("xkmsctl binary not found")
}
