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

//go:build integration && pkcs11 && ca_continuity

// Package cacontinuity proves that a deployment's CA survives the loss of
// its data directory (go-xkms#3061). Each case starts a real xkmsd, issues a
// leaf, keeps the client's trust file, stops xkmsd, deletes the data
// directory and starts xkmsd again from the same configuration. The client
// with the old trust file must accept the new server, over REST and over
// gRPC, and the old leaf must verify against the CA the new server
// publishes. The root key lives where a wipe does not reach it: in a SoftHSM
// token, at a persistent handle of a software TPM, in the AWS KMS emulator,
// or offline with the operator. A root key kept in the data directory is the
// negative case: under a pin xkmsd refuses to start.
//
// Run through `make integration-test-ca-continuity`, which starts the swtpm,
// the AWS emulator and the SoftHSM image with docker compose.
package cacontinuity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

const (
	// xkmsdTags builds xkmsd with the PKCS#11 and AWS KMS backends compiled
	// in; the TPM backend needs no tag.
	xkmsdTags = "codec_cbor codec_json codec_msgpack pkcs11 awskms"

	// acceptTimeout bounds the wait for a new server to answer a client.
	acceptTimeout = time.Minute

	// commandTimeout bounds one run of xkmsctl.
	commandTimeout = 30 * time.Second

	// logTail is the number of lines of xkmsd's log a failed case prints.
	logTail = 200

	// leafName is the DNS name of the leaf issued before the wipe.
	leafName = "before-the-wipe.example.com"
)

// xkmsdBin and xkmsctlBin are the binaries TestMain builds.
var xkmsdBin, xkmsctlBin string

func TestMain(m *testing.M) {
	code, err := buildAndRun(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cacontinuity:", err)
		code = 1
	}
	os.Exit(code)
}

// buildAndRun builds both binaries, side by side, and runs the tests.
func buildAndRun(m *testing.M) (code int, err error) {
	dir, err := os.MkdirTemp("", "cacontinuity-")
	if err != nil {
		return 1, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		return 1, err
	}
	xkmsdBin, xkmsctlBin = filepath.Join(dir, "xkmsd"), filepath.Join(dir, "xkmsctl")
	server := make(chan error, 1)
	go func() { server <- xkmsdtest.Build(root, xkmsdTags, xkmsdBin, "./cmd/xkmsd") }()
	client := xkmsdtest.Build(root, "codec_cbor codec_json codec_msgpack", xkmsctlBin, "./cmd/xkmsctl")
	if err := errors.Join(<-server, client); err != nil {
		return 1, err
	}
	return m.Run(), nil
}

// caSection is the configuration's ca section with the given identities, of
// which the one at index selected issues. An empty pin leaves
// expected-root-spki out.
func caSection(identities string, selected int, pin string) string {
	section := fmt.Sprintf(`ca:
  enabled: true
  identity:
%s  selected-ca: %d
  default-validity-days: 365
`, identities, selected)
	if pin != "" {
		section += fmt.Sprintf("  expected-root-spki: %q\n", pin)
	}
	return section
}

// rootCA returns rootCANamed for the common name the cases share.
func rootCA(key string) func(pin string) string {
	return rootCANamed("continuity-root-ca", key)
}

// rootCANamed returns the ca section, for a given pin, of a root cn that issues
// itself and whose key is the entry key of its keys. There is no
// intermediate: without a pin xkmsd builds the CA from the issuing identity
// alone, so a root above a selected intermediate would not exist before the
// first pin is known. AWS KMS keeps the key under an alias made of the root's
// common name, and an alias has no spaces.
func rootCANamed(cn, key string) func(pin string) string {
	identity := fmt.Sprintf(`    - subject:
        cn: %q
        organization: "XKMS Tests"
      valid: 10
      is-root: true
      max-path-length: 1
      keys:
%s`, cn, key)
	return func(pin string) string { return caSection(identity, 0, pin) }
}

// proveContinuity starts a deployment with the ca section that section gives
// for no pin, wipes it, creates it again under the first root's pin and
// requires the CA to be the same one to its clients. rootBackend is the entry
// of the backends section that holds the root key, beside the software
// backend; it is empty when xkmsd holds no root key.
func proveContinuity(t *testing.T, section func(pin string) string, rootBackend string, opts ...xkmsdtest.Option) {
	t.Helper()
	dir := t.TempDir()
	opts = append([]xkmsdtest.Option{
		xkmsdtest.WithAllTransports(),
		xkmsdtest.WithCA(section("")),
		xkmsdtest.WithBackends(fmt.Sprintf(`backends:
  software:
    enabled: true
    path: %s/data/software
%s`, dir, rootBackend)),
	}, opts...)
	first, err := xkmsdtest.Start(xkmsdBin, dir, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })

	oldTrust := keepTrustFile(t, first)
	oldRoot, oldIssuers := splitBundle(t, oldTrust)
	leaf, leafChain := issueLeaf(t, first)
	requireAccepted(t, first, oldTrust)

	second, err := first.Recreate(xkmsdtest.WithCA(section(pinOf(t, oldRoot))))
	require.NoError(t, err, "xkmsd must start again under the pin of its first root")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("log of the xkmsd started after the wipe:\n%s", second.LogTail(logTail))
		}
		require.NoError(t, second.Close())
	})

	newRoot, newIssuers := splitBundle(t, second.CAFile)
	require.Equal(t, oldRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo,
		"the root key must be the one from before the wipe")
	require.Len(t, newIssuers, len(oldIssuers))
	for _, issuer := range newIssuers {
		for _, old := range oldIssuers {
			require.NotEqual(t, old.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo,
				"the wipe must have deleted the key of %q", issuer.Subject.CommonName)
		}
	}

	requireAccepted(t, second, oldTrust)

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(newRoot)
	for _, c := range append(leafChain, oldIssuers...) {
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		DNSName:       leafName,
		Roots:         roots,
		Intermediates: intermediates,
	})
	require.NoError(t, err, "the leaf issued before the wipe must verify against the new server's root")
}

// sealedCredential returns the configuration by which xkmsd keeps the secret
// of a backend as the credential called name, under its barrier in the data
// directory, and the option that submits value to each new deployment before
// it configures that backend. It follows the backends section.
func sealedCredential(name, value string) (section string, seed xkmsdtest.Option) {
	section = `backend_pin:
  strategy: sealed
credentials:
  seal_strategy: barrier
`
	return section, xkmsdtest.WithSeed(`backends:
  software:
    enabled: true
    path: data/software
`+section, func(srv *xkmsdtest.Server) error {
		out, err := xkmsctl(srv, srv.URL, srv.CAFile,
			"credential", "submit", "--name", name, "--value", value)
		if err != nil {
			return fmt.Errorf("xkmsctl credential submit: %w\n%s", err, out)
		}
		return nil
	})
}

// keepTrustFile copies the CA bundle a client of srv trusts to a place no
// wipe reaches.
func keepTrustFile(t *testing.T, srv *xkmsdtest.Server) string {
	t.Helper()
	bundle, err := os.ReadFile(srv.CAFile)
	require.NoError(t, err)
	kept := filepath.Join(t.TempDir(), "old-trust.pem")
	require.NoError(t, os.WriteFile(kept, bundle, 0o600))
	return kept
}

// readCertificates returns every certificate in the PEM file at path.
func readCertificates(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	rest, err := os.ReadFile(path)
	require.NoError(t, err)
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certs = append(certs, cert)
	}
}

// splitBundle returns the one self-signed certificate of the CA bundle at
// path, the root, and the others.
func splitBundle(t *testing.T, path string) (root *x509.Certificate, issuers []*x509.Certificate) {
	t.Helper()
	for _, cert := range readCertificates(t, path) {
		if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			issuers = append(issuers, cert)
			continue
		}
		require.Nil(t, root, "the CA bundle must publish one root")
		root = cert
	}
	require.NotNil(t, root, "the CA bundle must publish its root")
	return root, issuers
}

// pinOf returns the expected-root-spki value of root.
func pinOf(t *testing.T, root *x509.Certificate) string {
	t.Helper()
	pin, err := ca.RootSPKIPin(root.PublicKey)
	require.NoError(t, err)
	return pin
}

// issueLeaf issues a server certificate from srv's CA and returns it with
// the chain xkmsctl wrote beside it.
func issueLeaf(t *testing.T, srv *xkmsdtest.Server) (leaf *x509.Certificate, chain []*x509.Certificate) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "leaf.pem")
	out, err := xkmsctl(srv, srv.URL, srv.CAFile,
		"ca", "issue", "--cn", leafName, "--profile", "server", "--sans", "DNS:"+leafName,
		"--algorithm", "ecdsa-p256", "--output", file)
	require.NoError(t, err, "xkmsctl ca issue:\n%s", out)
	certs := readCertificates(t, file)
	require.NotEmpty(t, certs)
	return certs[0], certs[1:]
}

// requireAccepted requires a client that trusts only the CA bundle at trust
// to reach srv over REST and over gRPC. A new server presents its bootstrap
// certificate until its CA has issued one, so the client tries again.
func requireAccepted(t *testing.T, srv *xkmsdtest.Server, trust string) {
	t.Helper()
	for _, transport := range []string{"rest", "grpc"} {
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			out, err := xkmsctl(srv, srv.URLs[transport], trust, "ca", "bundle")
			assert.NoError(c, err, "%s", out)
		}, acceptTimeout, 250*time.Millisecond, "a client with the trust file %s must accept the %s listener", trust, transport)
	}
}

// xkmsctl runs xkmsctl against the listener of srv at url, trusting only the
// CA bundle at trust, as the first-boot administrator.
func xkmsctl(srv *xkmsdtest.Server, url, trust string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, xkmsctlBin, append([]string{
		"--server", url, "--tls-ca", trust, "--tls-cert", srv.AdminCert, "--tls-key", srv.AdminKey,
	}, args...)...)
	cmd.Dir = srv.Dir
	return cmd.CombinedOutput()
}

// TestPinnedSoftwareRootRefusesToStart is the negative case: the root key is
// a file in the data directory, so the wipe deletes it. Under the pin of the
// first root xkmsd must refuse to start and never make another root. Without
// the pin it starts with a new root, and the old client refuses that server:
// the acceptance the other cases require is not vacuous.
func TestPinnedSoftwareRootRefusesToStart(t *testing.T) {
	section := rootCA(`        - algorithm: "ECDSA"
          key-type: "CA"
          store: "software"
          ecc:
            curve: "P-256"
`)
	first, err := xkmsdtest.Start(xkmsdBin, t.TempDir(),
		xkmsdtest.WithAllTransports(), xkmsdtest.WithCA(section("")))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	oldTrust := keepTrustFile(t, first)
	oldRoot, _ := splitBundle(t, oldTrust)
	requireAccepted(t, first, oldTrust)

	pin := pinOf(t, oldRoot)
	_, err = first.Recreate(xkmsdtest.WithCA(section(pin)))
	require.ErrorIs(t, err, xkmsdtest.ErrExited, "xkmsd must exit when its pinned root key is gone")
	require.Contains(t, first.LogTail(200), "is pinned to "+pin+" but no root key exists",
		"the log must name the root mismatch")

	unpinned, err := first.Recreate()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unpinned.Close()) })
	newRoot, _ := splitBundle(t, unpinned.CAFile)
	require.NotEqual(t, oldRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo)
	requireAccepted(t, unpinned, unpinned.CAFile)
	for _, transport := range []string{"rest", "grpc"} {
		out, err := xkmsctl(unpinned, unpinned.URLs[transport], oldTrust, "ca", "bundle")
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, "the old client must refuse the %s listener of another root", transport)
		require.Contains(t, string(out), "certificate signed by unknown authority")
	}
}
