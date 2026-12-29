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

package cacontinuity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

const (
	// offlineRootCN is the subject of the root the operator keeps offline.
	offlineRootCN = "Continuity Offline Root CA"

	// offlineIssuerCN is the subject of the CA that waits for its signature.
	offlineIssuerCN = "Continuity Issuing CA"
)

// errNoRequest reports a waiting CA that lists no signing request.
var errNoRequest = errors.New("xkmsctl ca requests lists no signing request")

// offlineRoot is the operator's root: its key is in this process and never
// in a file; xkmsd is given the certificate alone.
type offlineRoot struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	file string
}

// newOfflineRoot makes a self-signed root and writes its certificate outside
// the deployment's directory.
func newOfflineRoot(t *testing.T) *offlineRoot {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: offlineRootCN},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "offline-root.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return &offlineRoot{key: key, cert: cert, file: file}
}

// sign signs one request as a CA certificate with path length 0.
func (r *offlineRoot) sign(request *pem.Block) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(request.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, r.cert, csr.PublicKey, r.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ceremony is the operator's step on a server whose CA waits: list the
// signing requests, sign each with the offline key and import the result.
// Until the import the server presents its bootstrap certificate, so that
// is what the operator's client trusts.
func (r *offlineRoot) ceremony(srv *xkmsdtest.Server) error {
	trust := filepath.Join(srv.Data, "unified-tls", "cert.pem")
	out, err := signingRequests(srv, trust)
	if err != nil {
		return err
	}
	signed := 0
	for request, rest := pem.Decode(out); request != nil; request, rest = pem.Decode(rest) {
		issued, err := r.sign(request)
		if err != nil {
			return err
		}
		file := filepath.Join(srv.Dir, fmt.Sprintf("issued-%d.pem", signed))
		if err := os.WriteFile(file, issued, 0o600); err != nil {
			return err
		}
		if out, err := xkmsctl(srv, srv.URL, trust, "ca", "import", "--cert", file); err != nil {
			return fmt.Errorf("xkmsctl ca import: %w\n%s", err, out)
		}
		signed++
	}
	if signed == 0 {
		return fmt.Errorf("%w:\n%s", errNoRequest, out)
	}
	return nil
}

// signingRequests runs `xkmsctl ca requests` until srv answers it. The port
// answers first as the listener that takes the barrier passphrase and closes
// before the unsealed server opens it again, so an early call may find no
// listener.
func signingRequests(srv *xkmsdtest.Server, trust string) ([]byte, error) {
	deadline := time.After(acceptTimeout)
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for {
		out, err := xkmsctl(srv, srv.URL, trust, "ca", "requests")
		if err == nil {
			return out, nil
		}
		select {
		case <-deadline:
			return nil, fmt.Errorf("xkmsctl ca requests: %w\n%s", err, out)
		case <-retry.C:
		}
	}
}

// TestOfflineRootSurvivesWipe gives xkmsd the certificate of a root whose
// key it never sees. The wipe deletes the issuing CA with its key; the new
// xkmsd makes a new one, and the operator signs its request with the same
// offline root, which is what clients trust.
func TestOfflineRootSurvivesWipe(t *testing.T) {
	root := newOfflineRoot(t)
	identities := fmt.Sprintf(`    - subject:
        cn: %q
      valid: 10
      is-root: true
      certificate-file: %q
    - subject:
        cn: %q
        organization: "XKMS Tests"
      valid: 5
      keys:
        - algorithm: "ECDSA"
          key-type: "CA"
          store: "software"
          ecc:
            curve: "P-256"
`, offlineRootCN, root.file, offlineIssuerCN)

	proveContinuity(t, func(pin string) string { return caSection(identities, 1, pin) }, "",
		xkmsdtest.WithOnServing(root.ceremony))
}
