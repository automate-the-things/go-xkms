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

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	qrdbgrpc "github.com/jeremyhahn/go-qrdb/sdk/go/transport/grpc"
	qrdbmcp "github.com/jeremyhahn/go-qrdb/sdk/go/transport/mcp"
	qrdbrest "github.com/jeremyhahn/go-qrdb/sdk/go/transport/rest"
	qrdbunix "github.com/jeremyhahn/go-qrdb/sdk/go/transport/unix"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	samplePassphrase = "sample-first-start-passphrase"
	// sampleStepTimeout bounds each wait on a daemon: for its sealed window,
	// for the unseal and for the certificate it serves afterwards.
	sampleStepTimeout = 2 * time.Minute
	// maxUnixSocketPath is the longest socket path Linux takes.
	maxUnixSocketPath = 107
)

// startedSamples names the samples an operator is told to start as they are,
// with the transport examples/config/README.md unseals each one through. The
// other files of exampleServerConfigs keep their load tests:
//
//   - configs/xkmsd.yaml, xkmsd-dev.yaml and xkmsd-local.yaml keep their data
//     below the working directory or in /tmp, for a daemon built from the tree.
//   - configs/xkmsd-integration.yaml needs the PKCS#11 token and the TPM
//     simulator of the integration containers.
var startedSamples = []struct {
	name   string
	file   string
	unseal string
}{
	{"example", "examples/config.example.yaml", "unix"},
	{"default", "examples/config/config-default.yaml", "unix"},
	{"grpc", "examples/config/config-grpc.yaml", "grpc"},
	{"mcp", "examples/config/config-mcp.yaml", "mcp"},
	{"quic", "examples/config/config-quic.yaml", "rest"},
	{"rest", "examples/config/config-rest.yaml", "rest"},
	{"server", "examples/config/config-server.yaml", "rest"},
	{"xkmsd", "configs/xkmsd.yaml.example", "unix"},
}

// TestExampleConfigs_FirstStart takes each sample through the first start of
// examples/config/README.md with the daemon itself: initialise, start, unseal,
// and be served a certificate of the CA the file configures. Loading a sample
// proves none of that: a sample can load, start, and end on its first unseal.
//
// The test changes two things in a sample and nothing else: the ports, to free
// loopback ports, and the directories /var/lib/xkms and /var/run/xkms, to
// directories below t.TempDir().
//
// The daemon is built once, with the build tags and the race setting of this
// test binary, so the packages come from the same build cache.
func TestExampleConfigs_FirstStart(t *testing.T) {
	xkmsd := buildXkmsd(t)
	for _, sample := range startedSamples {
		t.Run(sample.name, func(t *testing.T) {
			n := newSampleNode(t, xkmsd, sample.file)
			n.init(t)
			n.start(t)
			n.waitSealed(t, sample.unseal)
			if n.cfg.Protocols.REST {
				n.requireHealthProbe(t, "Dockerfile."+sample.name)
				n.requireHealth(t, "cert.pem", http.StatusServiceUnavailable)
			}
			n.unseal(t, sample.unseal)
			n.requireCAIssuedCertificate(t, sample.unseal)
			n.requireStarted(t)

			if n.cfg.Protocols.REST {
				n.requireHealthProbe(t, "Dockerfile."+sample.name)
				n.requireHealth(t, "ca-bundle.pem", http.StatusOK)
			}
			if n.cfg.Metrics.Enabled {
				n.requirePlainMetrics(t)
			}

			n.stop(t)
			if n.cfg.Protocols.REST {
				require.Error(t, n.healthProbe(t, "Dockerfile."+sample.name), "the image health check must fail when nothing listens")
			}
		})
	}
}

// TestProductionImages_PortsAndHealthChecks holds the production compose file
// and the images it runs to the ports the sample of each protocol opens. Until
// #4162 they published a UDP port nothing opens, and the REST health checks
// sent no client certificate to a listener that requires one.
func TestProductionImages_PortsAndHealthChecks(t *testing.T) {
	compose := readProductionCompose(t)

	for _, name := range []string{"server", "rest", "grpc", "quic", "mcp"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Load(repoPath("examples/config/config-" + name + ".yaml"))
			require.NoError(t, err)
			opened := openedPorts(cfg)

			service, ok := compose.Services["xkms-"+name]
			require.True(t, ok, "no service xkms-%s", name)
			var published []string
			for _, p := range service.Ports {
				_, container := composePort(t, p)
				published = append(published, container)
			}
			assert.ElementsMatch(t, opened, published, "compose publishes what the sample opens")

			exposed, probe := dockerfileExposeAndProbe(t, "Dockerfile."+name)
			assert.ElementsMatch(t, opened, exposed, "EXPOSE names what the sample opens")

			// The check may use nothing but a credential-free look at one of
			// those ports: the images hold no client certificate for it.
			for _, check := range []string{probe, strings.Join(service.Healthcheck.Test, " ")} {
				assert.NotContains(t, check, "curl")
				assert.NotContains(t, check, "https://")
				var seen bool
				for _, p := range opened {
					port, _, _ := strings.Cut(p, "/")
					seen = seen || strings.Contains(check, port)
				}
				assert.True(t, seen, "health check %q looks at none of %v", check, opened)
			}
		})
	}
}

// TestExampleConfigsReadme_BlocksSetTheirDirectory asserts that every command
// block of examples/config/README.md that uses $D sets it. A block that relies
// on another section sends the unseal to the wrong directory for a reader who
// follows one section only.
func TestExampleConfigsReadme_BlocksSetTheirDirectory(t *testing.T) {
	raw, err := os.ReadFile(repoPath("examples/config/README.md"))
	require.NoError(t, err)
	var using int
	for i, block := range strings.Split(string(raw), "```") {
		if i%2 == 0 || !strings.Contains(block, "$D") {
			continue
		}
		using++
		assert.Less(t, strings.Index(block, "D="), strings.Index(block, "$D"), "D is used before it is set:%s", block)
		assert.Contains(t, block, "D=")
	}
	assert.NotZero(t, using)
}

// openedPorts lists the container ports a configuration opens beyond loopback,
// without the metrics port, which the images deliberately leave unpublished.
// guideSection names a part of a guide by its heading.
type guideSection struct{ file, section string }

// samplesReady are the readiness commands for a file of examples/config.
var samplesReady = []guideSection{
	{"examples/config/README.md", "### Container health\n"},
	{"docs/deployment/docker.md", "### REST Health Endpoint\n"},
}

// containerGuides are the guides that unseal a node in a container, each with
// the configuration its reader starts.
var containerGuides = []struct {
	name    string
	file    string
	section string
	config  func(t *testing.T) string
	ready   []guideSection // the readiness commands for this configuration
}{
	{"docker", "examples/config/README.md", "## With Docker\n", serverSample, samplesReady},
	{"compose", "examples/config/README.md", "### With Docker Compose\n", func(t *testing.T) string {
		return strings.Replace(serverSample(t), "\n  unix: true", "\n  unix: false", 1)
	}, samplesReady},
	{"quickstart", "docs/deployment/docker-quickstart.md", "### 4. Run and Unseal the Server\n", quickstartSample, []guideSection{
		{"docs/deployment/docker-quickstart.md", "### 5. Test the Server\n"},
		{"docs/deployment/docker-quickstart.md", "### Health Check Fails\n"},
		{"docs/deployment/docker.md", "### Check Health\n"},
	}},
}

// TestContainerGuides_UnsealAndReadiness runs the unseal block of each container
// guide, as written, directly after the start of a node. The block must wait for
// the sealed listener, end with an error when the copy or the unseal fails, and
// leave no copy of the administrator's key behind. The readiness commands must
// fail on the sealed node and then show an answer of the XKMS API.
func TestContainerGuides_UnsealAndReadiness(t *testing.T) {
	xkmsd := buildXkmsd(t)
	for _, guide := range containerGuides {
		t.Run(guide.name, func(t *testing.T) {
			t.Parallel()
			block := guideBlock(t, guide.file, guide.section, "/v1/barrier/unseal")
			n := newSampleNodeFromText(t, xkmsd, guide.config(t))
			n.init(t)
			n.start(t)

			out, err := n.runGuideBlock(t, block, "a wrong passphrase")
			require.Error(t, err, "a refused passphrase must fail the block:\n%s", out)
			assert.Contains(t, out, "unseal answered 4", "the block reached the sealed node")
			for _, at := range guide.ready {
				out, err = n.runGuideBlock(t, readinessCommand(t, at), samplePassphrase)
				require.Error(t, err, "%v: a sealed node is not ready:\n%s", at, out)
			}

			out, err = n.runGuideBlock(t, block, samplePassphrase, "FAIL_COPY=cert.pem")
			require.Error(t, err, "a failed copy must fail the block:\n%s", out)

			out, err = n.runGuideBlock(t, block, samplePassphrase)
			require.NoError(t, err, "the block must unseal the node:\n%s", out)
			for _, at := range guide.ready {
				command := readinessCommand(t, at)
				n.eventually(t, fmt.Sprintf("readiness command of %v", at), func(context.Context) error {
					out, err := n.runGuideBlock(t, command, samplePassphrase)
					if err != nil {
						return fmt.Errorf("%w: %s", err, out)
					}
					if !strings.Contains(out, `"backends"`) {
						return fmt.Errorf("no answer of the XKMS API: %s", out)
					}
					return nil
				})
			}
			n.requireStarted(t)
			n.stop(t)
		})
	}
}

func serverSample(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(repoPath("examples/config/config-server.yaml"))
	require.NoError(t, err)
	return string(raw)
}

// quickstartSample is the configuration docker-quickstart.md has its reader
// write.
func quickstartSample(t *testing.T) string {
	t.Helper()
	block := guideBlock(t, "docs/deployment/docker-quickstart.md", "### 2. Create a Config\n", "<<'EOF'")
	_, rest, _ := strings.Cut(block, "<<'EOF'\n")
	sample, _, found := strings.Cut(rest, "\nEOF\n")
	require.True(t, found, "the sample has no end")
	return sample + "\n"
}

// guideBlock returns the first bash block after the heading section of a guide
// that contains part.
func guideBlock(t *testing.T, file, section, part string) string {
	t.Helper()
	raw, err := os.ReadFile(repoPath(file))
	require.NoError(t, err)
	_, text, found := strings.Cut(string(raw), "\n"+section)
	require.True(t, found, "%s has no section %q", file, section)
	for i, block := range strings.Split(text, "```") {
		if code, ok := strings.CutPrefix(block, "bash\n"); ok && i%2 == 1 && strings.Contains(code, part) {
			return code
		}
	}
	require.FailNow(t, "block not found", "%s: no bash block with %q after %q", file, part, section)
	return ""
}

// readinessCommand returns the curl command a section of a guide runs in the
// container.
func readinessCommand(t *testing.T, at guideSection) string {
	t.Helper()
	const start = "docker exec xkms"
	command := regexp.MustCompile(start + `\S* curl (?:[^\n]*\\\n)*[^\n]*`).FindString(guideBlock(t, at.file, at.section, " curl "))
	require.NotEmpty(t, command, "%v has no readiness command", at)
	return command
}

// dockerStandIn takes the place of docker: the node of the test runs on this
// host, so a copy out of the container is a copy, and a command in it a command.
const dockerStandIn = `#!/bin/sh
case "$1" in
cp)
	if [ "${2##*/}" = "${FAIL_COPY:-}" ]; then exit 1; fi
	exec cp "${2#*:}" "$3" ;;
exec) shift 2; exec "$@" ;;
*) echo "unexpected docker $1" >&2; exit 2 ;;
esac
`

// runGuideBlock runs a block of a guide with the port and the data directory of
// this node in place of those of the container, and requires that it leaves no
// temporary file.
func (n *sampleNode) runGuideBlock(t *testing.T, block, passphrase string, env ...string) (string, error) {
	t.Helper()
	dir, tmp := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docker"), []byte(dockerStandIn), 0o700))
	if len(env) > 0 { // a copy that fails for ever: use up the tries without the pauses
		require.NoError(t, os.WriteFile(filepath.Join(dir, "sleep"), []byte("#!/bin/sh\n"), 0o700))
	}
	block = strings.NewReplacer("8443", strconv.Itoa(n.cfg.Server.RESTPort), "/var/lib/xkms", n.dataDir).Replace(block)
	ctx, cancel := context.WithTimeout(t.Context(), 2*sampleStepTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", block)
	cmd.Env = append(n.env("XKMS_SO_PIN="+passphrase, "TMPDIR="+tmp,
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH")), env...)
	out, err := cmd.CombinedOutput()
	left, readErr := os.ReadDir(tmp)
	require.NoError(t, readErr)
	assert.Empty(t, left, "the block left a copy of the client files")
	return string(out), err
}

func openedPorts(cfg *config.Config) []string {
	var ports []string
	if cfg.Protocols.REST {
		ports = append(ports, strconv.Itoa(cfg.Server.RESTPort))
		if cfg.REST.HTTP3Enabled() {
			ports = append(ports, strconv.Itoa(cfg.Server.RESTPort)+"/udp")
		}
	}
	if cfg.Protocols.GRPC {
		ports = append(ports, strconv.Itoa(cfg.Server.GRPCPort))
	}
	if cfg.Protocols.MCP {
		ports = append(ports, strconv.Itoa(cfg.Server.MCPPort))
	}
	return ports
}

// productionCompose is what the tests read of docker-compose.production.yml.
type productionCompose struct {
	Services map[string]struct {
		Ports       []string `yaml:"ports"`
		Healthcheck struct {
			Test []string `yaml:"test"`
		} `yaml:"healthcheck"`
	} `yaml:"services"`
}

func readProductionCompose(t *testing.T) productionCompose {
	t.Helper()
	raw, err := os.ReadFile(repoPath("docker-compose.production.yml"))
	require.NoError(t, err)
	var compose productionCompose
	require.NoError(t, yaml.Unmarshal(raw, &compose))
	return compose
}

// composePort splits a compose "host:container[/udp]" port into its host side
// and its container side. Both carry the "/udp".
func composePort(t *testing.T, mapping string) (string, string) {
	t.Helper()
	host, container, found := strings.Cut(mapping, ":")
	require.True(t, found, "port %q names no host port", mapping)
	if strings.HasSuffix(container, "/udp") {
		host += "/udp"
	}
	return host, container
}

// TestProductionCompose_HostPortsMatchTheGuides compares the host side of each
// published port with the port table of docs/deployment/docker.md and with the
// addresses the guides send a request to after they start a service.
func TestProductionCompose_HostPortsMatchTheGuides(t *testing.T) {
	published := map[string][]string{}
	hostREST := map[string]string{}
	for name, service := range readProductionCompose(t).Services {
		for _, p := range service.Ports {
			host, container := composePort(t, p)
			published[name] = append(published[name], host+" "+container)
			if container == "8443" {
				hostREST[name] = host
			}
		}
	}

	raw, err := os.ReadFile(repoPath("docs/deployment/docker.md"))
	require.NoError(t, err)
	_, table, found := strings.Cut(string(raw), "| Service | External Port | Internal Port |\n")
	require.True(t, found, "docker.md has no table of the compose ports")
	services := map[string]string{"Unified Server": "xkms-server", "REST-only": "xkms-rest", "gRPC-only": "xkms-grpc", "QUIC-only": "xkms-quic", "MCP-only": "xkms-mcp"}
	documented := map[string][]string{}
	for _, row := range strings.Split(table, "\n")[1:] {
		cells := strings.Split(row, "|")
		if len(cells) != 5 {
			break
		}
		label, _, _ := strings.Cut(strings.TrimSpace(cells[1]), " (")
		name, ok := services[label]
		require.True(t, ok, "docker.md: no service for the row %q", row)
		host, container := strings.Fields(cells[2])[0], strings.Fields(cells[3])[0]
		if !strings.Contains(cells[2], "UDP") || strings.Contains(cells[2], "TCP") {
			documented[name] = append(documented[name], host+" "+container)
		}
		if strings.Contains(cells[2], "UDP") {
			documented[name] = append(documented[name], host+"/udp "+container+"/udp")
		}
	}
	require.Len(t, documented, len(published))
	for name, ports := range published {
		assert.ElementsMatch(t, ports, documented[name], "%s: compose and docker.md", name)
	}

	address := regexp.MustCompile(`https://localhost:(\d+)`)
	for _, use := range []struct {
		service string
		at      guideSection
		part    string
	}{
		{"xkms-server", guideSection{"examples/config/README.md", "### With Docker Compose\n"}, "/v1/barrier/unseal"},
		{"xkms-server", guideSection{"docs/deployment/docker-quickstart.md", "### All Protocols (Unified Server)\n"}, "up -d xkms-server"},
		{"xkms-rest", guideSection{"docs/deployment/docker-quickstart.md", "### REST API Only\n"}, "up -d xkms-rest"},
		{"xkms-rest", guideSection{"docs/deployment/docker.md", "### Running REST-Only Server\n"}, "up -d xkms-rest"},
	} {
		uses := address.FindAllStringSubmatch(guideBlock(t, use.at.file, use.at.section, use.part), -1)
		require.NotEmpty(t, uses, "%v sends no request", use.at)
		for _, m := range uses {
			assert.Equal(t, hostREST[use.service], m[1], "%v: the host port of %s", use.at, use.service)
		}
	}
}

// dockerfileExposeAndProbe returns the ports of the EXPOSE instructions and the
// command of the HEALTHCHECK instruction, as written.
func dockerfileExposeAndProbe(t *testing.T, file string) ([]string, string) {
	t.Helper()
	raw, err := os.ReadFile(repoPath(file))
	require.NoError(t, err)
	var exposed []string
	var probe string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\\\n", " "), "\n") {
		if ports, ok := strings.CutPrefix(line, "EXPOSE "); ok {
			exposed = append(exposed, strings.Fields(ports)...)
		}
		if check, ok := strings.CutPrefix(line, "HEALTHCHECK "); ok {
			_, cmd, found := strings.Cut(check, "CMD ")
			require.True(t, found, "%s: HEALTHCHECK without CMD", file)
			probe = strings.TrimSpace(cmd)
		}
	}
	require.NotEmpty(t, probe, "%s has no HEALTHCHECK", file)
	return exposed, probe
}

// buildXkmsd builds the daemon with the tags and race setting of this binary.
func buildXkmsd(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "xkmsd")
	args := []string{"build", "-o", bin}
	info, ok := debug.ReadBuildInfo()
	require.True(t, ok, "the test binary carries no build information")
	for _, s := range info.Settings {
		switch {
		case s.Key == "-tags" && s.Value != "":
			args = append(args, "-tags="+s.Value)
		case s.Key == "-race" && s.Value == "true":
			args = append(args, "-race")
		}
	}
	cmd := exec.CommandContext(t.Context(), "go", append(args, "./cmd/xkmsd")...)
	cmd.Dir = repoPath("")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go %s:\n%s", strings.Join(args, " "), out)
	return bin
}

// sampleNode is one daemon running a sample from a directory of its own.
type sampleNode struct {
	xkmsd   string
	path    string // the rewritten sample
	dataDir string // stands for /var/lib/xkms
	cfg     *config.Config
	cmd     *exec.Cmd
	exited  chan error
	log     string
}

func newSampleNode(t *testing.T, xkmsd, file string) *sampleNode {
	t.Helper()
	raw, err := os.ReadFile(repoPath(file))
	require.NoError(t, err)
	return newSampleNodeFromText(t, xkmsd, string(raw))
}

// newSampleNodeFromText prepares a daemon for the text of a configuration.
func newSampleNodeFromText(t *testing.T, xkmsd, sample string) *sampleNode {
	t.Helper()
	dir := t.TempDir()
	n := &sampleNode{
		xkmsd:   xkmsd,
		path:    filepath.Join(dir, "config.yaml"),
		dataDir: filepath.Join(dir, "lib"),
		log:     filepath.Join(dir, "xkmsd.log"),
	}
	runDir := filepath.Join(dir, "run")
	require.NoError(t, os.Mkdir(n.dataDir, 0o700))
	require.NoError(t, os.Mkdir(runDir, 0o700))

	text := strings.NewReplacer(
		"rest_port: 8443", fmt.Sprintf("rest_port: %d", freeLoopbackPortTCPAndUDP(t)),
		"grpc_port: 9443", fmt.Sprintf("grpc_port: %d", freeLoopbackPort(t)),
		"mcp_port: 9444", fmt.Sprintf("mcp_port: %d", freeLoopbackPort(t)),
		"port: 9090", fmt.Sprintf("port: %d", freeLoopbackPort(t)),
		"/var/lib/xkms", n.dataDir,
		"/var/run/xkms", runDir,
	).Replace(sample)
	require.NoError(t, os.WriteFile(n.path, []byte(text), 0o600))

	var err error
	n.cfg, err = config.Load(n.path)
	require.NoError(t, err)
	if n.cfg.Protocols.Unix {
		require.LessOrEqual(t, len(n.cfg.Unix.SocketPath), maxUnixSocketPath,
			"TMPDIR is too long for a Unix socket below it")
	}
	return n
}

// freeLoopbackPortTCPAndUDP returns a port that was free on 127.0.0.1 for both.
func freeLoopbackPortTCPAndUDP(t *testing.T) int {
	t.Helper()
	for range 20 {
		port := freeLoopbackPort(t)
		pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		require.NoError(t, pc.Close())
		return port
	}
	require.FailNow(t, "found no port that is free for TCP and UDP")
	return 0
}

// env is the environment of a daemon: this process's, without any XKMS_
// variable, which would win over the sample.
func (n *sampleNode) env(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "XKMS_") {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

func (n *sampleNode) init(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sampleStepTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.xkmsd, "init", "--config", n.path, "--data-dir", n.dataDir)
	cmd.Env = n.env("XKMS_SO_PIN=" + samplePassphrase)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "xkmsd init:\n%s", out)
}

func (n *sampleNode) start(t *testing.T) {
	t.Helper()
	out, err := os.Create(n.log)
	require.NoError(t, err)
	n.cmd = exec.Command(n.xkmsd, "--config", n.path)
	n.cmd.Env = n.env()
	n.cmd.Stdout, n.cmd.Stderr = out, out
	require.NoError(t, n.cmd.Start())
	n.exited = make(chan error, 1)
	go func() {
		n.exited <- n.cmd.Wait()
		_ = out.Close()
	}()
	t.Cleanup(func() {
		_ = n.cmd.Process.Kill()
		if t.Failed() {
			t.Logf("xkmsd log:\n%s", n.logTail())
		}
	})
}

// stop ends the daemon as a service manager does and waits for it.
func (n *sampleNode) stop(t *testing.T) {
	t.Helper()
	require.NoError(t, n.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-n.exited:
		require.NoError(t, err, "xkmsd must end cleanly on SIGTERM")
	case <-time.After(sampleStepTimeout):
		require.FailNow(t, "xkmsd did not end on SIGTERM")
	}
}

func (n *sampleNode) logTail() string {
	const limit = 6000
	raw, err := os.ReadFile(n.log)
	if err != nil {
		return err.Error()
	}
	return string(raw[len(raw)-min(len(raw), limit):])
}

// eventually repeats step until it succeeds, the daemon ends or time is up.
func (n *sampleNode) eventually(t *testing.T, what string, step func(ctx context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sampleStepTimeout)
	defer cancel()
	for {
		err := step(ctx)
		if err == nil {
			return
		}
		select {
		case exit := <-n.exited:
			require.FailNow(t, "xkmsd ended", "%s: %v (exit: %v)", what, err, exit)
		case <-ctx.Done():
			require.FailNow(t, "timed out", "%s: %v", what, err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// tlsFile is a file of the certificate directory the daemon keeps.
func (n *sampleNode) tlsFile(name string) string {
	return filepath.Join(n.cfg.Datastore.Path, "unified-tls", name)
}

// clientTLS is the administrator's client: it presents the certificate init
// wrote, as the README does.
func (n *sampleNode) clientTLS(t *testing.T, roots *x509.CertPool) *tls.Config {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(n.dataDir, "admin-cert.pem"), filepath.Join(n.dataDir, "admin-key.pem"))
	require.NoError(t, err)
	return &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
		ServerName:   n.cfg.TLS.ServerCN,
		MinVersion:   tls.VersionTLS12,
	}
}

// address is where a protocol of the sample listens, as a TLS dial takes it.
func (n *sampleNode) address(protocol string) (string, string) {
	port := map[string]int{
		"rest": n.cfg.Server.RESTPort,
		"grpc": n.cfg.Server.GRPCPort,
		"mcp":  n.cfg.Server.MCPPort,
	}
	if protocol == "unix" {
		return "unix", n.cfg.Unix.SocketPath
	}
	return "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port[protocol]))
}

// waitSealed waits until the sealed window answers over protocol.
func (n *sampleNode) waitSealed(t *testing.T, protocol string) {
	t.Helper()
	n.eventually(t, "sealed window", func(ctx context.Context) error {
		status, err := n.barrierStatus(ctx, t, protocol, "cert.pem")
		if err != nil {
			return err
		}
		if !status.Sealed {
			return errors.New("the barrier of a fresh start is not sealed")
		}
		return nil
	})
}

// unseal sends the passphrase over protocol with go-qrdb's client, which is what
// the qrdb CLI of the README uses, and waits for the barrier to report itself
// open.
func (n *sampleNode) unseal(t *testing.T, protocol string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sampleStepTimeout)
	defer cancel()
	client, err := n.barrierClient(ctx, t, protocol, "cert.pem")
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	require.NoError(t, client.Barrier().BarrierUnseal(ctx, &transport.BarrierUnsealRequest{Secret: []byte(samplePassphrase)}))

	n.eventually(t, "open barrier", func(ctx context.Context) error {
		status, err := n.barrierStatus(ctx, t, protocol, "ca-bundle.pem")
		if err != nil {
			return err
		}
		if status.Sealed {
			return errors.New("the barrier is still sealed")
		}
		return nil
	})
}

func (n *sampleNode) barrierStatus(ctx context.Context, t *testing.T, protocol, caFile string) (*transport.BarrierStatusResponse, error) {
	client, err := n.barrierClient(ctx, t, protocol, caFile)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()
	return client.Barrier().BarrierStatus(ctx)
}

func (n *sampleNode) barrierClient(ctx context.Context, t *testing.T, protocol, caFile string) (*qrdbsdk.Client, error) {
	t.Helper()
	roots, err := certPoolFromFile(n.tlsFile(caFile))
	if err != nil {
		return nil, err
	}
	_, addr := n.address(protocol)
	opts := func(address string) []transport.Option {
		return []transport.Option{transport.WithAddress(address), transport.WithTLSConfig(n.clientTLS(t, roots))}
	}
	var tr transport.Transport
	switch protocol {
	case "unix":
		tr, err = qrdbunix.New(opts(addr)...)
	case "grpc":
		tr, err = qrdbgrpc.New(opts(addr)...)
	case "mcp":
		tr, err = qrdbmcp.New(opts("https://" + addr + "/mcp")...)
	case "rest":
		tr, err = qrdbrest.New(opts("https://" + addr)...)
	default:
		return nil, fmt.Errorf("unknown transport %q", protocol)
	}
	if err != nil {
		return nil, err
	}
	client, err := qrdbsdk.NewClient(tr)
	if err != nil {
		return nil, err
	}
	if err := client.Connect(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

func certPoolFromFile(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return pool, nil
}

// requireCAIssuedCertificate waits until the listener serves a certificate the
// configured CA issued, and returns the pool that trusts that CA alone.
func (n *sampleNode) requireCAIssuedCertificate(t *testing.T, protocol string) *x509.CertPool {
	t.Helper()
	wantIssuer := n.cfg.CA.Identity[n.cfg.CA.SelectedCA].Subject.CommonName
	require.NotEmpty(t, wantIssuer)
	var roots *x509.CertPool
	n.eventually(t, "certificate of the configured CA", func(ctx context.Context) error {
		var err error
		if roots, err = certPoolFromFile(n.tlsFile("ca-bundle.pem")); err != nil {
			return err
		}
		network, addr := n.address(protocol)
		conf := n.clientTLS(t, roots)
		if protocol == "unix" || protocol == "grpc" {
			conf.NextProtos = []string{"h2"}
		}
		conn, err := (&tls.Dialer{Config: conf}).DialContext(ctx, network, addr)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
		if leaf.Issuer.CommonName != wantIssuer {
			return fmt.Errorf("served certificate is issued by %q, want %q", leaf.Issuer.CommonName, wantIssuer)
		}
		return nil
	})
	return roots
}

// requireStarted waits until the daemon reports its start complete. The first
// boot goes on after the barrier is open, and a signal in the middle of it ends
// the daemon with an error.
func (n *sampleNode) requireStarted(t *testing.T) {
	t.Helper()
	n.eventually(t, "end of the first boot", func(context.Context) error {
		raw, err := os.ReadFile(n.log)
		if err != nil {
			return err
		}
		if !strings.Contains(string(raw), "All servers started successfully") {
			return errors.New("the daemon has not reported its start")
		}
		return nil
	})
}

func (n *sampleNode) getHealth(t *testing.T, rt http.RoundTripper) int {
	t.Helper()
	_, addr := n.address("rest")
	client := &http.Client{Transport: rt, Timeout: 30 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + addr + "/health")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	return resp.StatusCode
}

// requirePlainMetrics proves what examples/config/README.md warns of: the
// metrics listener answers without TLS and without any credential.
func (n *sampleNode) requirePlainMetrics(t *testing.T) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(n.cfg.Metrics.Port))
	n.eventually(t, "metrics over plain HTTP", func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+n.cfg.Metrics.Path, http.NoBody)
		if err != nil {
			return err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("metrics answered %s", resp.Status)
		}
		return nil
	})
}

// requireHealth asks /health over TCP and, where the sample serves it, over
// HTTP/3, with the certificate of caFile as the only one trusted.
func (n *sampleNode) requireHealth(t *testing.T, caFile string, want int) {
	t.Helper()
	roots, err := certPoolFromFile(n.tlsFile(caFile))
	require.NoError(t, err)
	require.Equal(t, want, n.getHealth(t, &http.Transport{TLSClientConfig: n.clientTLS(t, roots)}))
	if n.cfg.REST.HTTP3Enabled() {
		tr := &http3.Transport{TLSClientConfig: n.clientTLS(t, roots)}
		defer func() { assert.NoError(t, tr.Close()) }()
		require.Equal(t, want, n.getHealth(t, tr), "HTTP/3 answers on rest_port over UDP")
	}
}

// requireHealthProbe runs the health check of an image against the node, sealed
// or not: it must pass, whatever client certificate the listener requires.
func (n *sampleNode) requireHealthProbe(t *testing.T, dockerfile string) {
	t.Helper()
	require.NoError(t, n.healthProbe(t, dockerfile), "the image health check must pass on a node that listens")
}

// netstatStandIn answers "netstat -lnu", which the QUIC image has from
// net-tools, out of the same kernel tables, in the same columns.
const netstatStandIn = `#!/bin/bash
[ "$*" = -lnu ] || { echo "unexpected netstat $*" >&2; exit 2; }
for table in /proc/net/udp /proc/net/udp6; do
	while read -r _ local _; do
		case "$local" in *:*) echo "udp 0 0 any:$((16#${local##*:})) 0.0.0.0:*" ;; esac
	done <"$table"
done
`

// healthProbe runs the HEALTHCHECK command of an image, with the port of this
// node in place of 8443.
func (n *sampleNode) healthProbe(t *testing.T, dockerfile string) error {
	t.Helper()
	_, probe := dockerfileExposeAndProbe(t, dockerfile)
	probe = strings.ReplaceAll(probe, "8443", strconv.Itoa(n.cfg.Server.RESTPort))
	argv := []string{"sh", "-c", probe}
	if strings.HasPrefix(probe, "[") {
		argv = nil
		require.NoError(t, yaml.Unmarshal([]byte(probe), &argv))
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "netstat"), []byte(netstatStandIn), 0o700))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", probe, err, out)
	}
	return nil
}
