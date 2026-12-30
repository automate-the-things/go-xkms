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

//go:build integration

// Package statekeyprovider is the end-to-end suite of the OpenTofu state key
// provider (SPEC row state-key-provider). TestMain starts a real xkmsd
// through the shared xkmsdtest harness, serving every network transport, and
// the tests run the real `xkmsctl key state-provider` the way OpenTofu's
// external key-provider hook runs it: stdin carries null or the stored
// metadata, stdout carries the protocol header and the keys. Run it with
// make integration-test-state-key-provider.
package statekeyprovider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// env is the running xkmsd and the xkmsctl binary driven against it.
var env struct {
	xkmsctl   string
	caFile    string
	urls      map[string]string
	adminCert string
	adminKey  string
	token     string
}

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "state key provider integration:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// run sets the suite up, runs it, and tears the server down.
func run(m *testing.M) (code int, err error) {
	work, err := os.MkdirTemp("", "state-key-provider-it-")
	if err != nil {
		return 0, err
	}
	defer func() {
		if rmErr := os.RemoveAll(work); rmErr != nil {
			fmt.Fprintln(os.Stderr, "cleanup:", rmErr)
		}
	}()

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		return 0, err
	}
	bin := filepath.Join(work, "bin")
	xkmsd := filepath.Join(bin, "xkmsd")
	env.xkmsctl = filepath.Join(bin, "xkmsctl")
	const tags = "codec_cbor codec_json codec_msgpack"
	for _, b := range []struct{ out, pkg string }{
		{xkmsd, "./cmd/xkmsd"},
		{env.xkmsctl, "./cmd/xkmsctl"},
	} {
		if err := xkmsdtest.Build(root, tags, b.out, b.pkg); err != nil {
			return 0, err
		}
	}

	server, err := xkmsdtest.Start(xkmsd, filepath.Join(work, "xkmsd"), xkmsdtest.WithAllTransports())
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := server.Close(); closeErr != nil {
			fmt.Fprintln(os.Stderr, "stop xkmsd:", closeErr)
		}
	}()
	env.caFile, env.urls = server.CAFile, server.URLs
	env.adminCert, env.adminKey = server.AdminCert, server.AdminKey
	if err := authBootstrap(server); err != nil {
		return 0, &xkmsdtest.StepError{Step: "authenticate as the first-boot admin", Err: err, Log: server.LogTail(40)}
	}

	code = m.Run()
	if code != 0 {
		fmt.Fprintln(os.Stderr, "xkmsd log tail:\n"+server.LogTail(60))
	}
	return code, nil
}

// authBootstrap SPKI-binds the admin credential to the admin user and logs
// in with it over the PIV/mTLS login plane for a session token, the way a
// deployment does.
func authBootstrap(server *xkmsdtest.Server) error {
	client, err := server.HTTPClient(server.AdminCert, server.AdminKey)
	if err != nil {
		return err
	}
	admin, err := tls.LoadX509KeyPair(server.AdminCert, server.AdminKey)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(admin.Certificate[0])
	if err != nil {
		return err
	}
	if err := bindAdminCert(client, server.URL, leaf); err != nil {
		return err
	}
	roots, err := server.RootCAs()
	if err != nil {
		return err
	}
	login, err := xkms.NewLoginClient(xkms.LoginClientConfig{
		BaseURL:           server.URL,
		ClientCertificate: &admin,
		RootCAs:           roots,
		Timeout:           30 * time.Second,
	})
	if err != nil {
		return err
	}
	pair, err := login.PIVLogin(context.Background())
	if err != nil {
		return err
	}
	env.token = pair.AccessToken
	return nil
}

// bindAdminCert binds cert's SPKI thumbprint to the admin user.
func bindAdminCert(client *http.Client, restURL string, cert *x509.Certificate) error {
	body, err := json.Marshal(map[string]string{"thumbprint": qrdbsdk.ComputeSPKIThumbprint(cert)})
	if err != nil {
		return err
	}
	resp, err := client.Post(restURL+"/api/v1/users/admin/cert-bindings", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	respBody, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &xkmsdtest.StatusError{URL: resp.Request.URL.String(), Code: resp.StatusCode, Body: string(respBody)}
	}
	return nil
}

// xkmsctl runs xkmsctl against transport's URL as the first-boot admin with
// stdin as its standard input, and returns stdout and stderr apart: the
// key-provider protocol owns stdout.
func xkmsctl(transport string, stdin []byte, args ...string) (stdout, stderr string, err error) {
	full := append([]string{"--server", env.urls[transport], "--tls-ca", env.caFile,
		"--tls-cert", env.adminCert, "--tls-key", env.adminKey, "--token", env.token}, args...)
	cmd := exec.Command(env.xkmsctl, full...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}
