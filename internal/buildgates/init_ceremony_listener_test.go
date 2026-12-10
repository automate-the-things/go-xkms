package buildgates

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// initListenerConfig is the slice of xkmsd.yaml the bootstrap procedure's
// network steps depend on.
type initListenerConfig struct {
	Server struct {
		Host     string `yaml:"host"`
		RestPort int    `yaml:"rest_port"`
	} `yaml:"server"`
	Protocols struct {
		Rest bool `yaml:"rest"`
	} `yaml:"protocols"`
	TLS struct {
		ServerCN string `yaml:"server_cn"`
	} `yaml:"tls"`
	// Barrier mirrors the config.BarrierConfig fields serveSealedWindow
	// (pkg/server/sealed_window.go) reads before the daemon boots.
	Barrier struct {
		Enabled                 bool   `yaml:"enabled"`
		Strategy                string `yaml:"strategy"`
		SealedWindowAllowRemote bool   `yaml:"sealed_window_allow_remote"`
	} `yaml:"barrier"`
}

// sealsAtStart reports whether a barrier strategy leaves the node sealed when
// the daemon starts: passphrase (the empty default) and shamir never
// auto-unseal from configuration, so the daemon opens its sealed window.
func sealsAtStart(enabled bool, strategy string) bool {
	if !enabled {
		return false
	}
	switch strategy {
	case "", "passphrase", "shamir":
		return true
	}
	return false
}

var (
	yamlFence     = regexp.MustCompile("(?s)```yaml\\n(.*?)```")
	loopbackFetch = regexp.MustCompile(`openssl s_client[^\n]*-connect\s+(\S+)`)
	clientURL     = regexp.MustCompile(`--server-url\s+(\S+)`)
)

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

// TestInitCeremonyEnablesReachableRESTListener guards Codex round 6 on #2263:
// the shipped configs/xkmsd.yaml serves only the Unix socket (protocols.rest
// false) on a loopback server.host, so the pin step's openssl fetch and the
// clients' bootstrap auto have nothing to connect to. The bootstrap list must
// set, before the daemon starts, a REST listener bound beyond loopback with
// tls.server_cn the client-facing host name; the local fetch dials loopback
// on server.rest_port and the clients dial that name on the same port.
func TestInitCeremonyEnablesReachableRESTListener(t *testing.T) {
	var cfg initListenerConfig
	if err := yaml.Unmarshal([]byte(docsPathsRead(t, "configs/xkmsd.yaml")), &cfg); err != nil {
		t.Fatalf("parse configs/xkmsd.yaml: %v", err)
	}

	steps := docsPathsSteps(t, docsPathsRead(t, "docs/init-ceremony/user.md"))
	start := -1
	for i, s := range steps {
		if strings.Contains(s, "xkmsd --config") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("user.md has no step that starts the daemon (xkmsd --config)")
	}
	// Overlay every yaml block the steps before the daemon start give onto
	// the shipped config, as the operator's edited xkmsd.yaml.
	for _, s := range steps[:start] {
		for _, m := range yamlFence.FindAllStringSubmatch(s, -1) {
			block := regexp.MustCompile(`(?m)^   `).ReplaceAllString(m[1], "")
			if err := yaml.Unmarshal([]byte(block), &cfg); err != nil {
				t.Fatalf("parse user.md yaml block %q: %v", block, err)
			}
		}
	}

	if !cfg.Protocols.Rest {
		t.Error("user.md leaves protocols.rest false (the configs/xkmsd.yaml default) before the daemon starts; " +
			"the pin fetch and bootstrap auto need the REST listener")
	}
	if isLoopbackHost(cfg.Server.Host) {
		t.Errorf("user.md leaves server.host %q (loopback) before the daemon starts; remote clients cannot reach it",
			cfg.Server.Host)
	}
	// A sealed node refuses a non-loopback server.host (SealedWindowBindError)
	// unless barrier.sealed_window_allow_remote is set, so the daemon start
	// in the guide would fail.
	if sealsAtStart(cfg.Barrier.Enabled, cfg.Barrier.Strategy) && !isLoopbackHost(cfg.Server.Host) &&
		!cfg.Barrier.SealedWindowAllowRemote {
		t.Errorf("user.md starts the daemon sealed (barrier.strategy %q) on non-loopback server.host %q "+
			"without barrier.sealed_window_allow_remote; the server refuses to start (SealedWindowBindError)",
			cfg.Barrier.Strategy, cfg.Server.Host)
	}
	port := strconv.Itoa(cfg.Server.RestPort)

	var fetched, dialled bool
	for _, s := range steps[start+1:] {
		for _, m := range loopbackFetch.FindAllStringSubmatch(s, -1) {
			fetched = true
			h, p, err := net.SplitHostPort(m[1])
			if err != nil || !isLoopbackHost(h) || p != port {
				t.Errorf("user.md fetches the served certificate from %q; want a loopback address on server.rest_port %s",
					m[1], port)
			}
		}
		for _, m := range clientURL.FindAllStringSubmatch(s, -1) {
			dialled = true
			u, err := url.Parse(m[1])
			if err != nil {
				t.Fatalf("user.md client --server-url %q: %v", m[1], err)
			}
			if isLoopbackHost(u.Hostname()) || u.Port() != port || u.Hostname() != cfg.TLS.ServerCN {
				t.Errorf("user.md clients dial %q; want the tls.server_cn host %q on server.rest_port %s",
					m[1], cfg.TLS.ServerCN, port)
			}
		}
	}
	if !fetched || !dialled {
		t.Error("user.md has no loopback certificate fetch and client --server-url after the daemon start")
	}
}
