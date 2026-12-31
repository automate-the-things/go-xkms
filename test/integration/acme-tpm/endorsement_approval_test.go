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
	"encoding/base64"
	"encoding/json"
	"fmt"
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

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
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

// waivedTenant is a tenant whose administrator waived the endorse-01 hardware
// evidence, and one external account binding that puts an account in it.
type waivedTenant struct {
	id     string
	kid    string
	macKey []byte
}

// newWaivedTenant creates a tenant with the evidence waived and a binding for
// one account. endorse-01 otherwise needs hardware evidence (go-xkms#2819),
// which a software TPM has not: the tests that use this are about the EK
// credential activation and the certificate, not about the evidence.
func newWaivedTenant(t *testing.T) *waivedTenant {
	t.Helper()
	id := fmt.Sprintf("endorse-waived-%d", time.Now().UnixNano())
	waive := true
	adminPost(t, "", admin.CreateTenantRequest{
		ID:                  id,
		Name:                id,
		Settings:            &admin.TenantSettingsInfo{WaiveEndorseEvidence: &waive},
		AdminUsername:       testutil.FirstBootTenantAdmin,
		AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
	})

	var binding admin.CreateEABResponse
	answer := adminPost(t, "/"+url.PathEscape(id)+"/eab", admin.CreateEABRequest{Purpose: entities.EABPurposeEndorse01})
	require.NoError(t, json.Unmarshal(answer, &binding), "decode the external account binding")
	macKey, err := base64.RawURLEncoding.DecodeString(binding.MACKey)
	require.NoError(t, err, "decode the binding's MAC key")
	return &waivedTenant{id: id, kid: binding.ID, macKey: macKey}
}

// adminPost sends body to path under the tenant admin routes as the
// administrator, requires 201 and returns the answer.
func adminPost(t *testing.T, path string, body any) []byte {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	route := getAdminURL() + "/api/v1/tenants" + path

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, route, bytes.NewReader(encoded))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := endorsementAdminClient(t).Do(req)
	require.NoError(t, err, "POST %s", route)
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	require.NoError(t, err, "read the answer of POST %s", route)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "POST %s: %s", route, answer)
	return answer
}

// approvedEndorsementRequest builds the endorsement request a device with
// EK ek shows, has the administrator approve it for tenantID (the tenant of
// the account that finalizes) and returns it encoded.
func approvedEndorsementRequest(t *testing.T, tenantID string, ek crypto.PublicKey) string {
	t.Helper()
	req, err := endorsement.NewRequest(ek, endorsementTestMAC, rand.Reader)
	require.NoError(t, err, "build endorsement request")
	encoded, err := req.Encode()
	require.NoError(t, err, "encode endorsement request")

	adminPost(t, "/"+url.PathEscape(tenantID)+"/endorsements", map[string]string{"request": encoded})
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
