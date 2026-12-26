package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
)

// holdLoopbackPort binds a socket to a kernel-assigned loopback port and
// returns the port, read back after the bind. The socket stays bound, but
// never listens, until the test ends. With SO_REUSEADDR on both sockets Linux
// lets the code under test listen on the same address meanwhile, while the
// kernel hands the port to nobody else who asks for a free one, so there is
// no window in which another process can be assigned it. Other systems refuse
// the second bind, hence the _linux file name.
func holdLoopbackPort(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = syscall.Close(fd) })
	require.NoError(t, syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1))
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
	bound, err := syscall.Getsockname(fd)
	require.NoError(t, err)
	addr, ok := bound.(*syscall.SockaddrInet4)
	require.True(t, ok, "an AF_INET socket must have an IPv4 address")
	return strconv.Itoa(addr.Port)
}

// TestCertificateManager_Request_ServesHTTP01OnConfiguredPort pins that
// `cert request` with http-01 answers the server's validation fetch on
// challenge.http01.host:port: before, Request set no solver, so a server
// that fetches the token (as xkmsd does) always failed the challenge.
func TestCertificateManager_Request_ServesHTTP01OnConfiguredPort(t *testing.T) {
	fakeCert, _ := selfSignedCert(t, "example.com", 24*time.Hour)
	server := testutil.NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{fakeCert.Raw})
	cfg := certTestAccountAndSpec(server.DirectoryURL())
	cfg.Challenge.HTTP01.Host = "127.0.0.1"
	cfg.Challenge.HTTP01.Port = holdLoopbackPort(t)

	fetched := false
	server.SetHTTP01Validator(func(_, token, keyAuth string) error {
		url := "http://" + net.JoinHostPort("127.0.0.1", cfg.Challenge.HTTP01.Port) +
			"/.well-known/acme-challenge/" + token
		resp, err := http.Get(url) //nolint:gosec,noctx // loopback test responder
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if err := checkKeyAuth(keyAuth, body); err != nil {
			return err
		}
		fetched = true
		return nil
	})

	result, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.NoError(t, err, "the server's http-01 fetch must find the key authorization")
	require.NotNil(t, result.Certificate)
	require.True(t, fetched)

	_, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", cfg.Challenge.HTTP01.Port), time.Second)
	require.Error(t, err, "the http-01 responder must stop once the order is done")
}
