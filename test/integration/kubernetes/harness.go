//go:build integration && kubernetes

// Package kubernetes holds the acceptance tests of the Kubernetes rows
// (kubernetes-kms-plugin, kubernetes-token-signer, kubernetes-pki) and the
// harness they share: an unmodified kube-apiserver with its own etcd, each in
// a container from a stock image pinned by digest (versions.go).
//
// The harness drives the docker CLI. The containers share the network
// namespace of the test process, so the API server is reached on 127.0.0.1:
// when the test runs inside a container (the devcontainer the Makefile target
// uses), they join that container's network and its mounts (--volumes-from),
// so a plugin socket the test serves under one of those mounts is at the same
// path inside the API server; when the test runs on a host, they use the host
// network and the directory of each socket is bind-mounted at its own path.
package kubernetes

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// PeerContainerEnv names the container whose network and mounts the harness's
// containers share. Unset, the harness uses the container the test runs in
// (found from /.dockerenv and the hostname), or the host network outside one.
const PeerContainerEnv = "XKMS_K8S_PEER_CONTAINER"

// configDir is where the harness's generated files sit inside the API server
// container. They are copied in before it starts, so they need no mount.
const configDir = "/etc/xkms-harness"

// harnessLabel labels every container one harness starts, with the
// harness's own id.
const harnessLabel = "xkms-kubernetes-harness"

// RunEnv names the run that owns the harness's containers: the Makefile sets
// it to the run's compose namespace, go-xkms-<run id> (go-xkms-ci-<run>-... on
// CI). Every container name starts with it, so the CI stale-stack reaper
// (scripts/reap-stale-ci-stacks.sh, prefix go-xkms-ci-) recovers a stopped one
// a dead job left (a timeout or a cancellation the test process could not
// clean up after), and every container carries it in harnessRunLabel. The
// reaper leaves a running container alone: reapOrphans removes that one once
// its peer has ended (harnessPeerLabel).
const RunEnv = "XKMS_K8S_RUN"

// harnessRunLabel labels every container with the run that owns it (RunEnv).
const harnessRunLabel = harnessLabel + ".run"

// harnessPeerLabel labels every container that shares a peer container
// (PeerContainerEnv) with that container's full id. The CI stale-stack reaper
// never removes a running container, and a harness container whose test
// process died keeps running; once its peer, the test's own container, is
// gone or stopped, the job that owned it has ended, and reapOrphans removes
// it.
const harnessPeerLabel = harnessLabel + ".peer"

// defaultRun is the run outside make: the Makefile's own default namespace.
const defaultRun = "go-xkms-local"

// runScope returns the run that owns this test's containers (RunEnv).
func runScope() (string, error) {
	run := os.Getenv(RunEnv)
	if run == "" {
		return defaultRun, nil
	}
	for _, r := range run {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-') {
			return "", fmt.Errorf("%s=%q: a run is [A-Za-z0-9_.-]", RunEnv, run)
		}
	}
	return run, nil
}

// containerNames are the etcd and API server containers of harness id in run.
func containerNames(run, id string) (etcd, api string) {
	return run + "-k8s-etcd-" + id, run + "-k8s-apiserver-" + id
}

// ownerLabels are the labels of every container of harness id in run.
func ownerLabels(run, id, peer string) []string {
	labels := []string{"--label", harnessLabel + "=" + id, "--label", harnessRunLabel + "=" + run}
	if peer != "" {
		labels = append(labels, "--label", harnessPeerLabel+"="+peer)
	}
	return labels
}

// Config is one API server to start.
type Config struct {
	// Minor is the Kubernetes minor and its pinned images.
	Minor Minor
	// KMSSockets are the Unix sockets of KMS v2 plugins, the API server's
	// providers for Secrets in this order: the first encrypts, every one
	// decrypts, and no other provider is configured. Empty: Secrets are not
	// encrypted at rest.
	KMSSockets []string
	// TokenSignerSocket is the Unix socket of an external service-account
	// token signer (--service-account-signing-endpoint). Empty: the API
	// server signs with a key file the harness generates.
	TokenSignerSocket string
	// ClientCAFile is a PEM file of CA certificates whose client certificates
	// the API server authenticates, in addition to the harness's own admin
	// CA. Empty: the admin CA only.
	ClientCAFile string
}

// Harness is one running API server and its etcd.
type Harness struct {
	cfg      Config
	id       string
	etcd     string
	api      string
	port     int
	peer     string
	client   *http.Client
	baseURL  string
	stopped  bool
	stopErrs error
}

// Start starts etcd and an unmodified API server of cfg.Minor and returns
// without waiting for readiness (WaitReady waits). The containers are removed
// when the test ends if Stop was not called.
func Start(ctx context.Context, t testing.TB, cfg Config) (*Harness, error) {
	t.Helper()
	if cfg.Minor.APIServerImage == "" || cfg.Minor.EtcdImage == "" {
		return nil, errors.New("config names no minor")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("the Kubernetes harness needs the docker CLI: %w", err)
	}
	for _, s := range append(append([]string{}, cfg.KMSSockets...), cfg.TokenSignerSocket) {
		if s != "" && !filepath.IsAbs(s) {
			return nil, fmt.Errorf("socket path %q is not absolute", s)
		}
	}

	run, err := runScope()
	if err != nil {
		return nil, err
	}
	peer, err := peerContainer(ctx)
	if err != nil {
		return nil, err
	}
	if err := reapOrphans(ctx); err != nil {
		return nil, fmt.Errorf("remove the containers of ended jobs: %w", err)
	}
	ports, err := freePorts(3)
	if err != nil {
		return nil, err
	}
	// Released after the harness's containers are gone: cleanups run last
	// registered first, and h.Stop's is registered below.
	t.Cleanup(func() { releasePorts(ports) })
	idBytes := make([]byte, 4)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(idBytes)

	work := t.TempDir()
	admin, serverCA, err := writePKI(work, cfg.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("generate certificates: %w", err)
	}
	if len(cfg.KMSSockets) > 0 {
		if err := os.WriteFile(filepath.Join(work, "encryption.yaml"), encryptionConfig(cfg.KMSSockets), 0o600); err != nil {
			return nil, err
		}
	}

	etcdName, apiName := containerNames(run, id)
	h := &Harness{
		cfg:     cfg,
		id:      id,
		etcd:    etcdName,
		api:     apiName,
		port:    ports[0],
		peer:    peer,
		baseURL: "https://127.0.0.1:" + strconv.Itoa(ports[0]),
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      serverCA,
				Certificates: []tls.Certificate{admin},
			}},
		},
	}
	t.Cleanup(func() { _ = h.Stop(context.Background()) })

	for _, img := range []string{cfg.Minor.EtcdImage, cfg.Minor.APIServerImage} {
		if _, err := docker(ctx, "pull", "--quiet", img); err != nil {
			return nil, err
		}
	}

	etcdArgs := append(append([]string{"run", "--detach", "--name", h.etcd}, ownerLabels(run, id, peer)...),
		h.networkArgs()...)
	etcdArgs = append(etcdArgs, "--tmpfs", "/var/lib/etcd", "--entrypoint", "/usr/local/bin/etcd", cfg.Minor.EtcdImage,
		"--name=harness",
		"--data-dir=/var/lib/etcd/data",
		fmt.Sprintf("--listen-client-urls=http://127.0.0.1:%d", ports[1]),
		fmt.Sprintf("--advertise-client-urls=http://127.0.0.1:%d", ports[1]),
		fmt.Sprintf("--listen-peer-urls=http://127.0.0.1:%d", ports[2]),
		fmt.Sprintf("--initial-advertise-peer-urls=http://127.0.0.1:%d", ports[2]),
		fmt.Sprintf("--initial-cluster=harness=http://127.0.0.1:%d", ports[2]),
	)
	if _, err := docker(ctx, etcdArgs...); err != nil {
		return nil, fmt.Errorf("start etcd: %w", err)
	}

	apiArgs := append(append([]string{"create", "--name", h.api}, ownerLabels(run, id, peer)...), h.networkArgs()...)
	apiArgs = append(apiArgs, h.mountArgs()...)
	apiArgs = append(apiArgs, "--entrypoint", "/usr/local/bin/kube-apiserver", cfg.Minor.APIServerImage)
	apiArgs = append(apiArgs, apiServerFlags(cfg, ports[0], ports[1])...)
	if _, err := docker(ctx, apiArgs...); err != nil {
		return nil, fmt.Errorf("create API server: %w", err)
	}
	if _, err := docker(ctx, "cp", work+string(filepath.Separator)+".", h.api+":"+configDir); err != nil {
		return nil, fmt.Errorf("copy API server configuration: %w", err)
	}
	if _, err := docker(ctx, "start", h.api); err != nil {
		return nil, fmt.Errorf("start API server: %w", err)
	}
	return h, nil
}

// apiServerFlags are the flags of a minimal secure API server: TLS on
// 127.0.0.1, client certificates from client-ca.crt, RBAC, and the
// encryption and token-signing configuration cfg asks for.
func apiServerFlags(cfg Config, port, etcdPort int) []string {
	f := []string{
		fmt.Sprintf("--etcd-servers=http://127.0.0.1:%d", etcdPort),
		"--bind-address=127.0.0.1",
		"--advertise-address=127.0.0.1",
		// The loopback advertise address is no valid endpoint of the
		// kubernetes Service, so the harness keeps no endpoint for it.
		"--endpoint-reconciler-type=none",
		fmt.Sprintf("--secure-port=%d", port),
		"--tls-cert-file=" + configDir + "/server.crt",
		"--tls-private-key-file=" + configDir + "/server.key",
		"--client-ca-file=" + configDir + "/client-ca.crt",
		"--authorization-mode=RBAC",
		"--service-cluster-ip-range=10.96.0.0/16",
		"--service-account-issuer=https://kubernetes.default.svc.cluster.local",
		"--profiling=false",
	}
	if cfg.TokenSignerSocket != "" {
		f = append(f, "--service-account-signing-endpoint="+cfg.TokenSignerSocket)
	} else {
		f = append(f,
			"--service-account-key-file="+configDir+"/sa.key",
			"--service-account-signing-key-file="+configDir+"/sa.key",
		)
	}
	if len(cfg.KMSSockets) > 0 {
		f = append(f, "--encryption-provider-config="+configDir+"/encryption.yaml")
	}
	return f
}

// encryptionConfig makes the KMS v2 plugins the only providers for Secrets.
func encryptionConfig(sockets []string) []byte {
	var b strings.Builder
	b.WriteString("apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - resources:\n      - secrets\n    providers:\n")
	for i, s := range sockets {
		fmt.Fprintf(&b, "      - kms:\n          apiVersion: v2\n          name: xkms-%d\n          endpoint: unix://%s\n          timeout: 10s\n", i+1, s)
	}
	return []byte(b.String())
}

func (h *Harness) networkArgs() []string {
	if h.peer != "" {
		return []string{"--network", "container:" + h.peer}
	}
	return []string{"--network", "host"}
}

func (h *Harness) mountArgs() []string {
	if h.peer != "" {
		return []string{"--volumes-from", h.peer}
	}
	seen := map[string]bool{}
	var args []string
	for _, s := range append(append([]string{}, h.cfg.KMSSockets...), h.cfg.TokenSignerSocket) {
		if s == "" {
			continue
		}
		d := filepath.Dir(s)
		if !seen[d] {
			seen[d] = true
			args = append(args, "--volume", d+":"+d)
		}
	}
	return args
}

// URL is the API server's base URL.
func (h *Harness) URL() string { return h.baseURL }

// Client is an HTTP client that trusts the API server's certificate and
// authenticates as a member of system:masters.
func (h *Harness) Client() *http.Client { return h.client }

// WaitReady polls /readyz until the API server reports ready or ctx ends.
func (h *Harness) WaitReady(ctx context.Context) error {
	var last error
	for {
		code, body, err := h.get(ctx, "/readyz")
		switch {
		case err != nil:
			last = err
		case code == http.StatusOK:
			return nil
		default:
			last = fmt.Errorf("/readyz: %d %s", code, strings.TrimSpace(string(body)))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last: %v)", ctx.Err(), last)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Version is the gitVersion the API server reports, "v1.36.8".
func (h *Harness) Version(ctx context.Context) (string, error) {
	code, body, err := h.get(ctx, "/version")
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("/version: %d", code)
	}
	var v struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", fmt.Errorf("/version: %w", err)
	}
	return v.GitVersion, nil
}

// CheckAdmin reads the default namespace as the admin client, which only an
// authenticated and authorized client may.
func (h *Harness) CheckAdmin(ctx context.Context) error {
	code, body, err := h.get(ctx, "/api/v1/namespaces/default")
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("GET namespace default: %d %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}

func (h *Harness) get(ctx context.Context, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.baseURL+path, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, err
}

// Logs returns the end of both containers' logs, for a failure message.
func (h *Harness) Logs(ctx context.Context) string {
	var b strings.Builder
	for _, c := range []struct{ name, tail string }{{h.api, "80"}, {h.etcd, "20"}} {
		out, err := docker(ctx, "logs", "--tail", c.tail, c.name)
		fmt.Fprintf(&b, "--- %s ---\n%s", c.name, out)
		if err != nil {
			fmt.Fprintf(&b, "(%v)\n", err)
		}
	}
	return b.String()
}

// Running lists the containers of this harness that still exist.
func (h *Harness) Running(ctx context.Context) []string {
	out, err := docker(ctx, "ps", "--all", "--quiet", "--filter", "label="+harnessLabel+"="+h.id)
	if err != nil {
		return []string{err.Error()}
	}
	return strings.Fields(out)
}

// Stop removes the API server and etcd containers. It is safe to call twice.
func (h *Harness) Stop(ctx context.Context) error {
	if h.stopped {
		return h.stopErrs
	}
	h.stopped = true
	var errs []error
	for _, c := range []string{h.api, h.etcd} {
		if out, err := docker(ctx, "rm", "--force", "--volumes", c); err != nil && !strings.Contains(out, "No such container") {
			errs = append(errs, err)
		}
	}
	h.stopErrs = errors.Join(errs...)
	return h.stopErrs
}

// docker runs the docker CLI and returns its combined output.
func docker(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// peerContainer is the container whose network and mounts the harness's
// containers share, or "" to use the host network.
func peerContainer(ctx context.Context) (string, error) {
	name := os.Getenv(PeerContainerEnv)
	if name == "" {
		if _, err := os.Stat("/.dockerenv"); err != nil {
			return "", nil
		}
		host, err := os.Hostname()
		if err != nil {
			return "", err
		}
		name = host
	}
	out, err := docker(ctx, "inspect", "--type", "container", "--format", "{{.Id}}", name)
	if err != nil {
		return "", fmt.Errorf("the test runs in a container docker does not know as %q; set %s: %w", name, PeerContainerEnv, err)
	}
	return strings.TrimSpace(out), nil
}

// reapOrphans removes every harness container whose peer container
// (harnessPeerLabel) docker no longer has, or has exited or dead: the job
// that ran the test in it has ended, and nothing else removes a container
// that still runs. It selects by harnessPeerLabel alone, so it never touches
// a container the harness did not start, and it removes nothing when docker
// cannot say what became of a peer.
func reapOrphans(ctx context.Context) error {
	out, err := docker(ctx, "ps", "-a", "--filter", "label="+harnessPeerLabel,
		"--format", `{{.ID}} {{.Label "`+harnessPeerLabel+`"}}`)
	if err != nil {
		return err
	}
	byPeer := map[string][]string{}
	var peers []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		if _, ok := byPeer[f[1]]; !ok {
			peers = append(peers, f[1])
		}
		byPeer[f[1]] = append(byPeer[f[1]], f[0])
	}
	for _, peer := range peers {
		ended, err := peerEnded(ctx, peer)
		if err != nil {
			return err
		}
		if !ended {
			continue
		}
		if _, err := docker(ctx, append([]string{"rm", "-f", "-v"}, byPeer[peer]...)...); err != nil {
			return err
		}
	}
	return nil
}

// peerEnded reports whether docker has no container peer, or has it exited
// or dead.
func peerEnded(ctx context.Context, peer string) (bool, error) {
	out, err := docker(ctx, "inspect", "--type", "container", "--format", "{{.State.Status}}", peer)
	if err != nil {
		if strings.Contains(out, "No such") {
			return true, nil
		}
		return false, err
	}
	switch strings.TrimSpace(out) {
	case "exited", "dead":
		return true, nil
	}
	return false, nil
}

// freePorts returns n distinct loopback ports that were free a moment ago and
// that no other live harness of this process holds. The containers bind them
// only later, after the probe listener is closed, so without the reservation
// two harnesses started in parallel could be handed the same port.
// portsMu guards reservedPorts, the loopback ports the live harnesses of this
// process were handed (freePorts) and have not released (releasePorts).
var (
	portsMu       sync.Mutex
	reservedPorts = map[int]bool{}
)

// maxPortProbes bounds how many ports one freePorts call probes.
const maxPortProbes = 1000

// lowestPort is the first port probePort draws from, above the well-known
// ports and those most services listen on.
const lowestPort = 10000

// ephemeralRangeFile names the range the kernel draws a port from for a socket
// that does not choose one (connect, or bind to port 0).
const ephemeralRangeFile = "/proc/sys/net/ipv4/ip_local_port_range"

// ephemeralLow returns the first port of the kernel's ephemeral range, or
// 32768, at or below the first port of the common defaults, where the kernel
// does not publish it.
func ephemeralLow() (int, error) {
	b, err := os.ReadFile(ephemeralRangeFile)
	if errors.Is(err, os.ErrNotExist) {
		return 32768, nil
	}
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return 0, fmt.Errorf("%s holds %q, want two ports", ephemeralRangeFile, b)
	}
	return strconv.Atoi(f[0])
}

// probePort returns a loopback port the kernel reports free now, drawn from
// below the ephemeral range: the containers bind it only after the probe
// listener closes, and in that time the kernel hands an ephemeral port to any
// socket that asks for one (a plugin connection, an image pull), never a port
// outside the range. A variable, so a test can hand out a port twice as the
// kernel may.
var probePort = func() (int, error) {
	lo, err := ephemeralLow()
	if err != nil {
		return 0, err
	}
	if lo <= lowestPort {
		return 0, fmt.Errorf("the ephemeral port range starts at %d, at or below %d: no port outside it to probe", lo, lowestPort)
	}
	for range maxPortProbes {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(lo-lowestPort)))
		if err != nil {
			return 0, err
		}
		p := lowestPort + int(n.Int64())
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if err != nil {
			continue
		}
		_ = l.Close()
		return p, nil
	}
	return 0, fmt.Errorf("no free loopback port between %d and %d after %d probes", lowestPort, lo, maxPortProbes)
}

// releasePorts returns ports from freePorts for another harness to use.
func releasePorts(ports []int) {
	portsMu.Lock()
	defer portsMu.Unlock()
	for _, p := range ports {
		delete(reservedPorts, p)
	}
}

func freePorts(n int) ([]int, error) {
	portsMu.Lock()
	defer portsMu.Unlock()
	ports := make([]int, 0, n)
	unreserve := func() {
		for _, p := range ports {
			delete(reservedPorts, p)
		}
	}
	for tries := 0; len(ports) < n; tries++ {
		if tries >= maxPortProbes {
			unreserve()
			return nil, fmt.Errorf("no %d free loopback ports outside the %d reserved after %d probes", n, len(reservedPorts), tries)
		}
		p, err := probePort()
		if err != nil {
			unreserve()
			return nil, err
		}
		if reservedPorts[p] {
			continue
		}
		reservedPorts[p] = true
		ports = append(ports, p)
	}
	return ports, nil
}

// writePKI writes the API server's serving certificate, the client CA bundle
// and the service-account key into dir, and returns the admin client
// certificate and a pool that trusts the serving certificate.
func writePKI(dir, extraClientCA string) (tls.Certificate, *x509.CertPool, error) {
	serverCA, serverCAKey, err := newCA("xkms-harness-server-ca")
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	clientCA, clientCAKey, err := newCA("xkms-harness-client-ca")
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	serverDER, serverKey, err := issue(serverCA, serverCAKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "kube-apiserver"},
		DNSNames:    []string{"localhost", "kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(10, 96, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	adminDER, adminKey, err := issue(clientCA, clientCAKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "xkms-harness-admin", Organization: []string{"system:masters"}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	saKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	bundle := pemCert(clientCA.Raw)
	if extraClientCA != "" {
		extra, err := os.ReadFile(extraClientCA)
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("client CA file: %w", err)
		}
		bundle = append(bundle, extra...)
	}
	serverKeyPEM, err := pemKey(serverKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	saKeyPEM, err := pemKey(saKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	files := map[string][]byte{
		"server.crt":    append(pemCert(serverDER), pemCert(serverCA.Raw)...),
		"server.key":    serverKeyPEM,
		"client-ca.crt": bundle,
		"sa.key":        saKeyPEM,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return tls.Certificate{}, nil, err
		}
	}

	pool := x509.NewCertPool()
	pool.AddCert(serverCA)
	return tls.Certificate{Certificate: [][]byte{adminDER}, PrivateKey: adminKey}, pool, nil
}

func newCA(cn string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, tmpl *x509.Certificate) ([]byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	return der, key, err
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}
