// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package hostnode_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/hostnode"
)

const (
	hostModulePath = "/host/hello"
	hostModuleBody = "hello from the host"
)

// hostModule is a host's own module: one public route.
type hostModule struct {
	qrdbserver.BaseModule
}

func (hostModule) Name() string { return "host" }

func (hostModule) RegisterHTTP(r *qrdbserver.ModuleHTTPRegistrar) {
	r.HandlePublic(http.MethodGet, hostModulePath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, hostModuleBody)
	})
}

// freeLoopbackPort returns a loopback TCP port that was free just now.
func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

// hostSettings is a standalone deployment in dir that serves REST on loopback.
func hostSettings(t *testing.T, dir string) *hostnode.Settings {
	t.Helper()
	s := &hostnode.Settings{}
	s.Server.Host = "127.0.0.1"
	s.Server.RESTPort = freeLoopbackPort(t)
	s.Protocols.REST = true
	s.Logging.Level = "error"
	s.Logging.Format = "json"
	s.TLS.Enabled = true
	s.TLS.ServerCN = "localhost"
	s.TLS.IncludeLocalhostSANs = true
	s.TLS.ClientAuth = "verify"
	s.Auth.Enabled = true
	s.Auth.Type = "mtls"
	s.Datastore.Engine = "file"
	s.Datastore.Path = filepath.Join(dir, "store")
	s.Barrier.Enabled = true
	s.Barrier.Strategy = "none"
	s.Default = "software"
	s.Backends.Software = &hostnode.SoftwareBackendSettings{
		Enabled: true,
		Path:    filepath.Join(dir, "software"),
	}
	s.CA = &xkms.TrustedCAMultiIdentityConfig{
		DefaultValidityDays: 365,
		Identity: []xkms.TrustedCAIdentity{{
			IsRoot:  true,
			Valid:   1,
			Subject: xkms.TrustedCASubject{CommonName: "Host Node Root", Organization: "Host", Country: "US"},
			Keys: []*xkms.KeyConfig{{
				KeyAlgorithm: xkms.AlgorithmECDSA,
				ECCConfig:    &xkms.KeyECCConfig{Curve: xkms.CurveP256},
			}},
		}},
	}
	return s
}

// getHostRoute calls the host module's route on the node's own listener, whose
// certificate must verify against roots.
func getHostRoute(t *testing.T, port int, roots *x509.CertPool) (int, string) {
	t.Helper()
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + hostModulePath)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// TestStart_StandaloneNodeWithHostModule starts a standalone node through the
// SDK alone and calls the host's own module on the node's listener.
func TestStart_StandaloneNodeWithHostModule(t *testing.T) {
	settings := hostSettings(t, t.TempDir())
	hn, err := hostnode.Start(hostnode.Config{
		Config:  settings,
		Modules: []qrdbserver.ServiceModule{hostModule{}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, hn.Server.Shutdown()) })

	require.NotNil(t, hn.Node)
	assert.False(t, hn.Node.IsSealed())
	assert.NotNil(t, hn.Client)
	assert.NotNil(t, hn.Datastore)
	assert.NotNil(t, hn.CA)
	assert.NotNil(t, hn.Module)

	roots, err := hn.CA.CABundleCertPool()
	require.NoError(t, err)
	code, body := getHostRoute(t, settings.Server.RESTPort, roots)
	assert.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, hostModuleBody, body)
}

// namedModule is a host module with a name of the test's choice.
type namedModule struct {
	qrdbserver.BaseModule
	name string
}

func (m namedModule) Name() string { return m.name }

// TestStart_RefusesBadInput checks that Start's refusals can be matched
// through this package alone: no configuration, and every module list the
// host-embedding guide says is refused.
func TestStart_RefusesBadInput(t *testing.T) {
	hn, err := hostnode.Start(hostnode.Config{})
	require.ErrorIs(t, err, hostnode.ErrConfigMissing)
	assert.Nil(t, hn)

	for name, tt := range map[string]struct {
		modules []qrdbserver.ServiceModule
		index   int
	}{
		"nil":                    {[]qrdbserver.ServiceModule{nil}, 0},
		"unnamed":                {[]qrdbserver.ServiceModule{namedModule{}}, 0},
		"duplicate":              {[]qrdbserver.ServiceModule{hostModule{}, hostModule{}}, 1},
		"the xkms module's name": {[]qrdbserver.ServiceModule{hostModule{}, namedModule{name: "xkms"}}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			hn, err := hostnode.Start(hostnode.Config{
				Config:  hostSettings(t, t.TempDir()),
				Modules: tt.modules,
			})
			var modErr *hostnode.ModuleError
			require.ErrorAs(t, err, &modErr)
			assert.Equal(t, tt.index, modErr.Index)
			assert.Nil(t, hn)

			_, completion := hostnode.BootCompletionFailure(err)
			assert.False(t, completion, "a refused module opened no node")
		})
	}
}
