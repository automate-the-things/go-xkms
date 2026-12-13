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
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	acmeserver "github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	acmesdk "github.com/jeremyhahn/go-xkms/sdk/go/acme"
)

// The device-configuration download (enroll-01 then the order's
// device-configuration resource) driven through the acme-client CLI's
// `device enroll --config-out` command, the binary an operator runs.
//
// The suite's docker xkmsd cannot be seeded with a configuration (its
// datastore lives inside its container, and the EK to match is the swtpm's,
// known only once the test has provisioned it), so these tests mount an
// in-process suite server: the same handlers.RestService xkmsd composes,
// over a device-configuration store the test seeds before it runs the CLI.

// deviceConfigSuiteServer is the in-process ACME server these tests enroll
// against.
type deviceConfigSuiteServer struct {
	directoryURL string
	rootPEM      string // the server's TLS certificate, PEM (trusted_roots takes PEM content)
	store        *deviceconfig.Store
}

func startDeviceConfigSuiteServer(t *testing.T) *deviceConfigSuiteServer {
	t.Helper()

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	storageFactory, err := acmeobjstore.NewFactoryFromKVStore(kv)
	require.NoError(t, err)
	store, err := deviceconfig.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)

	realCA, caCleanup := newTestCA(t)
	t.Cleanup(caCleanup)

	// The router is built once the listener's URL, which the service
	// advertises, is known.
	var router atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, ok := router.Load().(http.Handler)
		if !ok {
			http.Error(w, "router not ready", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// The device's challenge server listens on loopback, which the
	// challenge client refuses unless private targets are allowed.
	challengeClient := acmesdk.NewACMEChallengeClient(acmesdk.ACMEChallengeClientConfig{
		AllowPrivateTargets: true,
	})
	svc, err := handlers.NewRestService(&handlers.Params{
		AllowLoopbackIdentifier: true,
		AttestingVerifiers:      acmesdk.ACMEAttestingVerifiers(challengeClient, true, true, nil),
		BaseRESTURI:             srv.URL,
		CA:                      realCA,
		CAAIdentities:           []string{"acme.test.example.com"},
		ChallengeMap:            make(map[string]common.ChallengeVerifierFunc),
		DeviceConfigurations:    store,
		Logger:                  slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		StorageFactory:          storageFactory,
		TermsOfService:          "https://acme.test.example.com/tos",
	})
	require.NoError(t, err)
	router.Store(deviceConfigSuiteRouter(svc, "/acme"))

	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	return &deviceConfigSuiteServer{
		directoryURL: srv.URL + "/acme/directory",
		rootPEM:      string(rootPEM),
		store:        store,
	}
}

// deviceConfigSuiteRouter mounts the routes enroll-01 and the
// device-configuration download use, with xkmsd's request middleware.
func deviceConfigSuiteRouter(svc handlers.RestServicer, prefix string) http.Handler {
	r := mux.NewRouter()
	r.Use(acmeserver.RequestBodyMiddleware)
	r.Use(svc.TenantAuthMiddleware)
	r.HandleFunc(prefix+"/directory", svc.DirectoryHandler).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(prefix+"/new-nonce", svc.NewNonceHandler).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(prefix+"/new-account", svc.NewAccountHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/account/{id:[0-9]+}", svc.AccountHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/new-order", svc.NewOrderHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/order/{id:[0-9]+}", svc.OrderHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/order/{id:[0-9]+}/finalize", svc.OrderFinalizeHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/order/{id:[0-9]+}/device-configuration", svc.OrderDeviceConfigurationHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/authz/{id:[0-9]+}", svc.AuthorizationHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/challenge/{id:[0-9]+}", svc.ChallengeHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/cert/{id:[0-9a-fA-F]+}", svc.CertificateHandler).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/ca-bundle", svc.CABundleHandler).Methods(http.MethodGet, http.MethodHead)
	return r
}

var (
	acmeClientBinOnce sync.Once
	acmeClientBin     string
	acmeClientBinErr  error
)

// acmeClientBinary returns the acme-client binary the tests run:
// ACME_CLIENT_BIN when set, else one built once from ./cmd/acme-client of
// this module.
func acmeClientBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("ACME_CLIENT_BIN"); bin != "" {
		return bin
	}
	acmeClientBinOnce.Do(func() {
		out, err := exec.Command("go", "env", "GOMOD").Output()
		if err != nil {
			acmeClientBinErr = fmt.Errorf("go env GOMOD: %w", err)
			return
		}
		root := filepath.Dir(strings.TrimSpace(string(out)))
		dir, err := os.MkdirTemp("", "acme-client-bin-*")
		if err != nil {
			acmeClientBinErr = err
			return
		}
		bin := filepath.Join(dir, "trusted-acme-client")
		tags := os.Getenv("ACME_CLIENT_BUILD_TAGS")
		if tags == "" {
			tags = "codec_cbor,codec_json,codec_msgpack,gms_pure_go"
		}
		build := exec.Command("go", "build", "-tags", tags, "-o", bin, "./cmd/acme-client")
		build.Dir = root
		if msg, err := build.CombinedOutput(); err != nil {
			acmeClientBinErr = fmt.Errorf("build acme-client: %w\n%s", err, msg)
			return
		}
		acmeClientBin = bin
	})
	require.NoError(t, acmeClientBinErr)
	return acmeClientBin
}

// enroll01DevicePort is the port the server dials for enroll-01: it is
// fixed (a challenge type carries no port), so the device's challenge
// server must listen on it.
const enroll01DevicePort = "8080"

// requireEnroll01PortFree fails the test with the bind error when another
// process holds the enroll-01 port on loopback: the server would dial that
// process, and a skipped test would hide that nothing ran.
func requireEnroll01PortFree(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", enroll01DevicePort))
	require.NoError(t, err, "bind the enroll-01 device port %s on loopback: the device must answer there, so a held port fails the test", enroll01DevicePort)
	require.NoError(t, l.Close())
}

// randomMAC returns a locally administered unicast EUI-48 address.
func randomMAC(t *testing.T) net.HardwareAddr {
	t.Helper()
	mac := make(net.HardwareAddr, 6)
	_, err := rand.Read(mac)
	require.NoError(t, err)
	mac[0] = (mac[0] | 0x02) &^ 0x01
	return mac
}

// provisionedSwtpmEK provisions the suite's swtpm for deviceID and returns
// its EK certificate, closing the test's own connection: the swtpm serves
// one connection at a time and the CLI opens the next one.
func provisionedSwtpmEK(t *testing.T, deviceID string) *x509.Certificate {
	t.Helper()
	swtpm := NewSwtpmConnection(t, deviceID)
	defer swtpm.Close()
	require.NoError(t, swtpm.InitializeTPM(), "initialize the swtpm")
	require.NoError(t, swtpm.Provision(), "provision the swtpm")
	ekCert := swtpm.GetEKCertificate()
	require.NotNil(t, ekCert, "the provisioned swtpm has an EK certificate")
	return ekCert
}

// writeDeviceCLIConfig writes the acme-client configuration naming the
// device spec "edge01": the suite server's directory, the swtpm over TCP
// with its EK certificate, and the device's MAC.
func writeDeviceCLIConfig(t *testing.T, server *deviceConfigSuiteServer, ekCert *x509.Certificate, deviceID string, mac net.HardwareAddr) string {
	t.Helper()
	host := os.Getenv("TPM_SOCKET_HOST")
	if host == "" {
		host = "localhost"
	}
	port := os.Getenv("TPM_SOCKET_PORT")
	if port == "" {
		port = "2321"
	}
	tpmCfg := xkmssdk.DefaultTPMConfig
	tpmCfg.UseSimulator = false
	tpmCfg.Device = ""
	tpmCfg.CommandAddress = net.JoinHostPort(host, port)

	dir := t.TempDir()
	cfg := map[string]interface{}{
		"logging": map[string]interface{}{"level": "error"},
		"storage": map[string]interface{}{
			// One CLI run per test: in-memory client state is enough.
			"backend": "memory",
		},
		"accounts": map[string]interface{}{
			"suite-ca": map[string]interface{}{
				"directory":     server.directoryURL,
				"email":         "device-config-cli@example.com",
				"key":           map[string]interface{}{"algorithm": "ECDSA", "store": "software"},
				"trusted_roots": []string{server.rootPEM},
			},
		},
		"devices": map[string]interface{}{
			"edge01": map[string]interface{}{
				"account":     "suite-ca",
				"common-name": deviceID,
				"identifier":  "127.0.0.1",
				"mac":         mac.String(),
				"tpm": map[string]interface{}{
					"key-dir":            filepath.Join(dir, "tpm-keys"),
					"ek-certificate-pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ekCert.Raw})),
					"config":             &tpmCfg,
				},
				"challenge": map[string]interface{}{
					"listen-host": "127.0.0.1",
					"port":        enroll01DevicePort,
					"timeout":     "60s",
				},
			},
		},
	}
	data, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	path := filepath.Join(dir, "acme-client.yaml")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// runDeviceEnroll runs `acme-client --config <cfg> device enroll edge01
// --config-out <out>` and returns its combined output.
func runDeviceEnroll(t *testing.T, configPath, configOut string) string {
	t.Helper()
	out, err := runDeviceEnrollCLI(t, configPath, configOut, t.TempDir())
	require.NoError(t, err, "device enroll failed:\n%s", out)
	return out
}

// runDeviceEnrollCLI runs `device enroll edge01 --config-out configOut` with
// HOME at home and returns its combined output and exit error.
func runDeviceEnrollCLI(t *testing.T, configPath, configOut, home string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, acmeClientBinary(t),
		"--config", configPath, "device", "enroll", "edge01", "--config-out", configOut)
	cmd.Env = append(os.Environ(), "HOME="+home)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// certificateFiles lists the files under each root that hold a certificate
// other than the device's own EK certificate (which the CLI's TPM store may
// keep): any such file is a certificate the enrollment issued.
func certificateFiles(t *testing.T, ekCert *x509.Certificate, roots ...string) []string {
	t.Helper()
	var found []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if holdsCertificateOtherThan(data, ekCert) {
				found = append(found, path)
			}
			return nil
		})
		require.NoError(t, err, "walk %s", root)
	}
	return found
}

// holdsCertificateOtherThan reports whether data (PEM, or a single DER
// certificate) holds a certificate other than ekCert.
func holdsCertificateOtherThan(data []byte, ekCert *x509.Certificate) bool {
	if cert, err := x509.ParseCertificate(data); err == nil {
		return !bytes.Equal(cert.Raw, ekCert.Raw)
	}
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return false
		}
		if block.Type == "CERTIFICATE" && !bytes.Equal(block.Bytes, ekCert.Raw) {
			return true
		}
	}
}

// TestCLIDeviceEnroll_WritesTheDeviceConfiguration: a device whose tenant
// defined a configuration for its EK and MAC enrolls through the CLI, which
// writes the template to --config-out at mode 0600.
func TestCLIDeviceEnroll_WritesTheDeviceConfiguration(t *testing.T) {
	RequireSwtpm(t)
	requireEnroll01PortFree(t)

	server := startDeviceConfigSuiteServer(t)
	deviceID := fmt.Sprintf("device-config-%d.example.com", time.Now().UnixNano())
	ekCert := provisionedSwtpmEK(t, deviceID)
	ekDER, err := x509.MarshalPKIXPublicKey(ekCert.PublicKey)
	require.NoError(t, err)

	mac := randomMAC(t)
	template := []byte("hostname: " + deviceID + "\nntp: pool.example.com\n")
	require.NoError(t, server.store.Put(context.Background(), &deviceconfig.DeviceConfiguration{
		// The suite server is single-tenant: its accounts carry no
		// tenant, so the CA issues for (and the download resolves in) the
		// system tenant.
		TenantID:    qrdbsdk.SystemTenantID,
		MAC:         mac.String(),
		EKPublicKey: ekDER,
		Template:    template,
	}))

	configPath := writeDeviceCLIConfig(t, server, ekCert, deviceID, mac)
	configOut := filepath.Join(t.TempDir(), "device-config.yaml")
	out := runDeviceEnroll(t, configPath, configOut)

	got, err := os.ReadFile(configOut)
	require.NoError(t, err, "the CLI wrote the configuration; output:\n%s", out)
	require.Equal(t, template, got, "the written file holds the template")
	st, err := os.Stat(configOut)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "the configuration file mode")
	require.Contains(t, out, configOut, "the output names the written file")
}

// TestCLIDeviceEnroll_NoConfigurationNamesEndorse01: a device its tenant
// defined no configuration for is not enrolled: the CLI fails naming
// endorse-01, and nothing is issued or written.
func TestCLIDeviceEnroll_NoConfigurationNamesEndorse01(t *testing.T) {
	RequireSwtpm(t)
	requireEnroll01PortFree(t)

	server := startDeviceConfigSuiteServer(t)
	deviceID := fmt.Sprintf("device-noconfig-%d.example.com", time.Now().UnixNano())
	ekCert := provisionedSwtpmEK(t, deviceID)

	configPath := writeDeviceCLIConfig(t, server, ekCert, deviceID, randomMAC(t))
	configOut := filepath.Join(t.TempDir(), "device-config.yaml")
	home := t.TempDir()
	out, err := runDeviceEnrollCLI(t, configPath, configOut, home)

	require.Error(t, err, "device enroll fails for a device the server holds no configuration for; output:\n%s", out)
	require.Contains(t, out, "endorse-01", "the error names endorse-01")
	require.NotContains(t, out, "enrolled successfully", "the device is not enrolled")
	require.NotContains(t, out, "IDevID Subject", "no certificate is issued")
	_, statErr := os.Stat(configOut)
	require.True(t, os.IsNotExist(statErr), "no configuration file is written; stat: %v", statErr)
	require.Empty(t, certificateFiles(t, ekCert, filepath.Dir(configPath), filepath.Dir(configOut), home),
		"no certificate file is written")
}
