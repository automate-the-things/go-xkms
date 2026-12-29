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
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
)

// The xkmsd under test keeps endorsement approvals, so endorse-01 finalize
// issues an EK certificate only for a request an admin approved
// (go-xkms#2616). The tests approve through the admin route, as the
// qrdb first-boot administrator, on xkmsd's unified mTLS listener.
var (
	adminClientOnce sync.Once
	adminHTTPClient *http.Client
	adminClientErr  error
)

// endorsementTestMAC is the hardware address the test devices show.
var endorsementTestMAC = net.HardwareAddr{0x02, 0x00, 0x5e, 0x26, 0x16, 0x01}

// getAdminURL is xkmsd's unified mTLS listener, which serves the admin
// routes.
func getAdminURL() string {
	if u := os.Getenv("XKMS_ADMIN_URL"); u != "" {
		return u
	}
	return "https://acme-server:9000"
}

// approvedEndorsementRequest builds the endorsement request a device with
// EK ek shows, has the administrator approve it for the system tenant (the
// tenant of an account with no EAB binding) and returns it encoded.
func approvedEndorsementRequest(t *testing.T, ek crypto.PublicKey) string {
	t.Helper()
	req, err := endorsement.NewRequest(ek, endorsementTestMAC, rand.Reader)
	require.NoError(t, err, "build endorsement request")
	encoded, err := req.Encode()
	require.NoError(t, err, "encode endorsement request")

	client := endorsementAdminClient(t)
	body, err := json.Marshal(map[string]string{"request": encoded})
	require.NoError(t, err)
	route := getAdminURL() + "/api/v1/tenants/" + url.PathEscape(qrdbsdk.SystemTenantID) + "/endorsements"

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, route, bytes.NewReader(body))
	require.NoError(t, err)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	require.NoError(t, err, "POST %s", route)
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "approve endorsement: %s", answer)
	return encoded
}

// endorsementAdminClient is an mTLS client presenting the qrdb first-boot
// administrator's credential, trusting the CA bundle the listener serves
// (fetched trust-on-first-use, as test/integration/acmeadmin does).
func endorsementAdminClient(t *testing.T) *http.Client {
	t.Helper()
	adminClientOnce.Do(func() {
		adminHTTPClient, adminClientErr = newEndorsementAdminClient(getAdminURL())
	})
	require.NoError(t, adminClientErr, "admin client for endorsement approvals")
	return adminHTTPClient
}

func newEndorsementAdminClient(serverURL string) (*http.Client, error) {
	dir := os.Getenv("XKMS_ADMIN_CRED_DIR")
	if dir == "" {
		dir = "/data/storage"
	}
	certPath := filepath.Join(dir, "admin-cert.pem")
	keyPath := filepath.Join(dir, "admin-key.pem")

	deadline := time.Now().Add(90 * time.Second)
	var (
		bundle *bootstrap.CABundle
		pair   tls.Certificate
		err    error
	)
	for {
		pair, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			bundle, err = bootstrap.Fetch(ctx, bootstrap.Config{
				Mode:      bootstrap.ModeTOFU,
				ServerURL: serverURL,
				Logger:    slog.Default(),
				TOFU: &bootstrap.TOFUConfig{
					PinStore:    truststrap.NewMemoryPinStore(),
					ConfirmFunc: func(context.Context, *truststrap.Pin) error { return nil },
				},
			})
			cancel()
		}
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(2 * time.Second)
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(bundle.PEM)
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
		}},
	}, nil
}
