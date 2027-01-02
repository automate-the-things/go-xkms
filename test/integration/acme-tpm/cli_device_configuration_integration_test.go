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

//go:build integration && tpm2

package tpm_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	acmeserver "github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	acmesdk "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// cliDeviceConfigMAC is the MAC the device spec names and the seeded
// configuration matches.
const cliDeviceConfigMAC = "02:00:5e:10:26:15"

// cliEnroll01Port is the port the server dials for an enroll-01 challenge
// (pkg/acme/server/handlers/challenge.go's default). It cannot be
// ephemeral: a held port fails the test with the CLI's bind error.
const cliEnroll01Port = "8080"

// cliDeviceConfigSuite is an in-process ACME server composed as xkmsd
// composes it (handlers.RestService behind cmd/xkmsd buildACMERouter's
// routes), with a device-configuration store the test seeds. The suite's
// docker xkmsd cannot be seeded: its store lives inside the acme-server
// container and the EK to match is the swtpm's, known only once the test
// has provisioned it (docs/plans/2615.md slice 3e).
type cliDeviceConfigSuite struct {
	URL       string
	RootPEM   string
	Store     *deviceconfig.Store
	finalizes atomic.Int64
}

// newCLIDeviceConfigSuite starts the suite server. A nil store answers
// every device noDeviceConfiguration (endorse-01).
func newCLIDeviceConfigSuite(t *testing.T, withStore bool) *cliDeviceConfigSuite {
	t.Helper()

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	storageFactory, err := acmeobjstore.NewFactoryFromKVStore(kv)
	require.NoError(t, err)

	realCA, caCleanup := newTestCA(t)
	t.Cleanup(caCleanup)

	suite := &cliDeviceConfigSuite{}
	if withStore {
		suite.Store, err = deviceconfig.NewStore(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
	}

	srv := httptest.NewUnstartedServer(nil)
	baseURL := "https://" + srv.Listener.Addr().String()

	challengeClient := acmesdk.NewACMEChallengeClient(acmesdk.ACMEChallengeClientConfig{
		AllowPrivateTargets: true, // the device answers on loopback
	})
	params := &handlers.Params{
		AllowLoopbackIdentifier: true,
		AttestingVerifiers:      acmesdk.ACMEAttestingVerifiers(challengeClient, true, true, nil, nil),
		BaseRESTURI:             baseURL,
		CA:                      realCA,
		CAAIdentities:           []string{"acme.test.example.com"},
		ChallengeMap:            make(map[string]common.ChallengeVerifierFunc),
		DeviceConfigurations:    suite.Store,
		Logger: slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelError,
		})),
		StorageFactory: storageFactory,
		TermsOfService: baseURL + "/tos",
	}
	svc, err := handlers.NewRestService(params)
	require.NoError(t, err)

	srv.Config.Handler = suite.router(svc)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	suite.URL = baseURL

	suite.RootPEM = string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: srv.Certificate().Raw,
	}))
	return suite
}

// router routes svc as cmd/xkmsd buildACMERouter does (directory path
// "/acme"), and counts finalize requests so a test can show nothing was
// issued.
func (s *cliDeviceConfigSuite) router(svc handlers.RestServicer) http.Handler {
	const p = "/acme"
	r := mux.NewRouter()
	r.Use(acmeserver.RequestBodyMiddleware)
	r.Use(svc.TenantAuthMiddleware)
	r.HandleFunc(p+"/directory", svc.DirectoryHandler).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(p+"/new-nonce", svc.NewNonceHandler).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(p+"/new-account", svc.NewAccountHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/account/{id:[0-9]+}", svc.AccountHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/new-order", svc.NewOrderHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/order/{id:[0-9]+}", svc.OrderHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/order/{id:[0-9]+}/finalize", func(w http.ResponseWriter, req *http.Request) {
		s.finalizes.Add(1)
		svc.OrderFinalizeHandler(w, req)
	}).Methods(http.MethodPost)
	r.HandleFunc(p+"/order/{id:[0-9]+}/device-configuration", svc.OrderDeviceConfigurationHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/authz/{id:[0-9]+}", svc.AuthorizationHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/challenge/{id:[0-9]+}", svc.ChallengeHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/cert/{id:[0-9a-fA-F]+}", svc.CertificateHandler).Methods(http.MethodPost)
	r.HandleFunc(p+"/ca-bundle", svc.CABundleHandler).Methods(http.MethodGet, http.MethodHead)
	return r
}

// swtpmCommandAddress is the swtpm command channel the suite dials.
func swtpmCommandAddress() string {
	host := os.Getenv("TPM_SOCKET_HOST")
	if host == "" {
		host = "localhost"
	}
	port := os.Getenv("TPM_SOCKET_PORT")
	if port == "" {
		port = "2321"
	}
	return net.JoinHostPort(host, port)
}

// provisionSwtpmForCLI provisions the suite's swtpm and returns its EK
// certificate (issued by swtpmTestEKIssuer, which newTestCA trusts) as PEM
// and the EK public key in PKIX DER. The connection is closed before it
// returns: the CLI opens the same swtpm.
func provisionSwtpmForCLI(t *testing.T) (string, []byte) {
	t.Helper()
	RequireSwtpm(t)
	conn := NewSwtpmConnection(t, "cli-device-config")
	defer conn.Close()
	require.NoError(t, conn.InitializeTPM())
	require.NoError(t, conn.Provision())
	ekCert := conn.GetEKCertificate()
	require.NotNil(t, ekCert)
	ekDER, err := x509.MarshalPKIXPublicKey(ekCert.PublicKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ekCert.Raw})), ekDER
}

// buildAcmeClientCLI builds cmd/acme-client once per test.
func buildAcmeClientCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "trusted-acme-client")
	require.NoError(t, xkmsdtest.Build(filepath.Join("..", "..", ".."), "", bin, "./cmd/acme-client"))
	return bin
}

// writeCLIDeviceConfig writes the CLI configuration: one account on the
// suite server and device edge01, which names cliDeviceConfigMAC and opens
// the swtpm through its command address with the given EK certificate.
func writeCLIDeviceConfig(t *testing.T, suite *cliDeviceConfigSuite, ekCertPEM string) string {
	t.Helper()
	dir := t.TempDir()

	tpmCfg := xkmssdk.DefaultTPMConfig
	tpmCfg.CommandAddress = swtpmCommandAddress()
	// The swtpm is the device's TPM, already provisioned by
	// provisionSwtpmForCLI: the CLI opens it as hardware (no simulator
	// provisioning) and installs the configured EK certificate.
	tpmCfg.UseSimulator = false
	raw, err := yaml.Marshal(&tpmCfg)
	require.NoError(t, err)
	var tpmMap map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &tpmMap))

	cfg := map[string]any{
		"logging": map[string]any{"level": "info"},
		"storage": map[string]any{"options": map[string]any{"path": filepath.Join(dir, "storage")}},
		"accounts": map[string]any{
			"suite": map[string]any{
				"directory":     suite.URL + "/acme/directory",
				"email":         "device-config-cli@example.com",
				"key":           map[string]any{"algorithm": "ECDSA", "store": "software"},
				"trusted_roots": []string{suite.RootPEM},
			},
		},
		"devices": map[string]any{
			"edge01": map[string]any{
				"account":     "suite",
				"common-name": "edge01.example.com",
				"identifier":  "127.0.0.1",
				"mac":         cliDeviceConfigMAC,
				"challenge": map[string]any{
					"listen-host": "127.0.0.1",
					"port":        cliEnroll01Port,
					"timeout":     "60s",
				},
				"tpm": map[string]any{
					"key-dir":            filepath.Join(dir, "tpm-keys"),
					"ek-certificate-pem": ekCertPEM,
					"config":             tpmMap,
				},
			},
		},
	}
	out, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	path := filepath.Join(dir, "trusted-acme-client.yaml")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

// runCLIDeviceEnroll runs `device enroll edge01 --config-out out` and
// returns its stdout and its stderr, captured apart, and its exit error.
func runCLIDeviceEnroll(t *testing.T, bin, cfgPath, out string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--config", cfgPath, "device", "enroll", "edge01", "--config-out", out)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// TestCLIDeviceEnroll_WritesTheDeviceConfiguration: a device whose tenant
// pre-defined its configuration (MAC and EK) completes enroll-01 through
// the CLI and --config-out holds the template, at 0600 (docs/SPEC.md
// device-configuration).
func TestCLIDeviceEnroll_WritesTheDeviceConfiguration(t *testing.T) {
	ekCertPEM, ekDER := provisionSwtpmForCLI(t)
	bin := buildAcmeClientCLI(t)
	suite := newCLIDeviceConfigSuite(t, true)

	template := []byte("hostname: edge01\nntp: pool.ntp.org\n")
	require.NoError(t, suite.Store.Put(context.Background(), &deviceconfig.DeviceConfiguration{
		TenantID:    qrdbsdk.SystemTenantID,
		MAC:         cliDeviceConfigMAC,
		EKPublicKey: ekDER,
		Template:    template,
	}))

	cfgPath := writeCLIDeviceConfig(t, suite, ekCertPEM)
	out := filepath.Join(t.TempDir(), "device.conf")
	stdout, stderr, err := runCLIDeviceEnroll(t, bin, cfgPath, out)
	require.NoError(t, err, "device enroll: %s%s", stdout, stderr)
	require.Positive(t, suite.finalizes.Load(), "the order must be finalized")

	got, err := os.ReadFile(out)
	require.NoError(t, err, "read the device configuration: %s%s", stdout, stderr)
	require.Equal(t, template, got)
	info, err := os.Stat(out)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// TestCLIDeviceEnroll_NoConfigurationNamesEndorse01: a device its tenant
// defined no configuration for fails enrollment naming endorse-01; nothing
// is finalized (issued) and no configuration file is written.
func TestCLIDeviceEnroll_NoConfigurationNamesEndorse01(t *testing.T) {
	ekCertPEM, ekDER := provisionSwtpmForCLI(t)
	bin := buildAcmeClientCLI(t)
	suite := newCLIDeviceConfigSuite(t, true)

	// Another device's configuration: same tenant, another MAC.
	require.NoError(t, suite.Store.Put(context.Background(), &deviceconfig.DeviceConfiguration{
		TenantID:    qrdbsdk.SystemTenantID,
		MAC:         "02:00:5e:ff:ff:ff",
		EKPublicKey: ekDER,
		Template:    []byte("hostname: other\n"),
	}))

	cfgPath := writeCLIDeviceConfig(t, suite, ekCertPEM)
	out := filepath.Join(t.TempDir(), "device.conf")
	stdout, stderr, err := runCLIDeviceEnroll(t, bin, cfgPath, out)
	require.Error(t, err, "device enroll must fail: %s%s", stdout, stderr)
	require.Contains(t, stderr, "endorse-01", "the failure must name endorse-01")
	require.NotContains(t, stderr, "Endorsement request:", "the endorsement request goes to stdout, not stderr")
	require.Zero(t, suite.finalizes.Load(), "nothing may be finalized")

	// Handed to endorse-01: the CLI prints the swtpm's endorsement request.
	const label = "  Endorsement request: "
	_, rest, found := strings.Cut(stdout, label)
	require.True(t, found, "the CLI must print the endorse-01 endorsement request: %s", stdout)
	encoded, _, _ := strings.Cut(rest, "\n")
	req, err := endorsement.ParseRequest(strings.TrimSpace(encoded))
	require.NoError(t, err)
	require.Equal(t, ekDER, req.EKPublic, "the request names the swtpm's EK")
	require.Equal(t, cliDeviceConfigMAC, req.MAC.String(), "the request names the device's MAC")
	_, statErr := os.Stat(out)
	require.True(t, os.IsNotExist(statErr), fmt.Sprintf("no configuration file may be written, stat: %v", statErr))
}
