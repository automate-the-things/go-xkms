package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
)

// checkKeyAuth fails unless body is the key authorization for token:
// "<token>.<base64url SHA-256 JWK thumbprint>" (RFC 8555 §8.1).
// checkKeyAuth fails unless body is exactly want, the key authorization
// "<token>.<base64url SHA-256 JWK thumbprint>" (RFC 8555 §8.1) of the account
// the client registered: a value for another account key is refused, as
// xkmsd refuses it.
func checkKeyAuth(want string, body []byte) error {
	if got := strings.TrimSpace(string(body)); got != want {
		return fmt.Errorf("served %q, want the key authorization %q", got, want)
	}
	return nil
}

// freeLocalPort returns a loopback TCP port nothing listens on.
func freeLocalPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	require.NoError(t, l.Close())
	return port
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
	cfg.Challenge.HTTP01.Port = freeLocalPort(t)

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

// TestCertificateManager_Request_WritesHTTP01TokenToWebRoot pins the webRoot
// solver: the key authorization sits under
// <webRoot>/.well-known/acme-challenge/<token> while the server validates,
// and is removed afterwards.
func TestCertificateManager_Request_WritesHTTP01TokenToWebRoot(t *testing.T) {
	fakeCert, _ := selfSignedCert(t, "example.com", 24*time.Hour)
	server := testutil.NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{fakeCert.Raw})
	cfg := certTestAccountAndSpec(server.DirectoryURL())
	cfg.Challenge.HTTP01.WebRoot = t.TempDir()

	var tokenPath string
	server.SetHTTP01Validator(func(_, token, keyAuth string) error {
		tokenPath = filepath.Join(cfg.Challenge.HTTP01.WebRoot, ".well-known", "acme-challenge", token)
		body, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
		if err != nil {
			return err
		}
		return checkKeyAuth(keyAuth, body)
	})

	_, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.NoError(t, err, "the server's http-01 fetch must find the token file")
	require.NotEmpty(t, tokenPath)
	_, err = os.Stat(tokenPath)
	require.True(t, os.IsNotExist(err), "the token file must be removed after validation")
}

// TestCertificateManager_Request_WebRootKeepsExistingTokenFile pins that the
// webRoot solver never overwrites or removes a file it did not create: the
// token is chosen by the server, so a file already at its name fails the
// request and is left exactly as it was.
func TestCertificateManager_Request_WebRootKeepsExistingTokenFile(t *testing.T) {
	fakeCert, _ := selfSignedCert(t, "example.com", 24*time.Hour)
	server := testutil.NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{fakeCert.Raw})
	cfg := certTestAccountAndSpec(server.DirectoryURL())
	cfg.Challenge.HTTP01.WebRoot = t.TempDir()
	dir := filepath.Join(cfg.Challenge.HTTP01.WebRoot, ".well-known", "acme-challenge")
	require.NoError(t, os.MkdirAll(dir, 0o750))
	existing := filepath.Join(dir, "fake-token-1")
	require.NoError(t, os.WriteFile(existing, []byte("keep"), 0o600))

	_, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.Error(t, err, "a token colliding with an existing file must fail the request")
	got, err := os.ReadFile(existing) //nolint:gosec // test temp dir
	require.NoError(t, err, "cleanup must not remove a file the request did not create")
	require.Equal(t, "keep", string(got))
}

// TestWriteHTTP01TokenFile_RefusesExistingFileAndSymlink pins the exclusive
// create: an existing file keeps its content, and a symlink at the token's
// name is not followed out of the challenge directory.
func TestWriteHTTP01TokenFile_RefusesExistingFileAndSymlink(t *testing.T) {
	webroot := t.TempDir()
	dir := filepath.Join(webroot, ".well-known", "acme-challenge")
	require.NoError(t, os.MkdirAll(dir, 0o750))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "taken"), []byte("keep"), 0o600))
	require.Error(t, WriteHTTP01TokenFile(webroot, "taken", "ka", testLogger()))
	got, err := os.ReadFile(filepath.Join(dir, "taken")) //nolint:gosec // test temp dir
	require.NoError(t, err)
	require.Equal(t, "keep", string(got))

	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "link")))
	require.Error(t, WriteHTTP01TokenFile(webroot, "link", "ka", testLogger()))
	_, err = os.Lstat(outside)
	require.True(t, os.IsNotExist(err), "the write must not follow the symlink out of the challenge directory")

	require.NoError(t, WriteHTTP01TokenFile(webroot, "fresh", "ka", testLogger()))
	got, err = os.ReadFile(filepath.Join(dir, "fresh")) //nolint:gosec // test temp dir
	require.NoError(t, err)
	require.Equal(t, "ka", string(got))
}
