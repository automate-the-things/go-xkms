//go:build codec_json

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

package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	acmecommon "github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// storeARITestCertificate issues a leaf from a throwaway CA (so the leaf
// carries an Authority Key Identifier) and stores it through the server's
// certificate DAO the way finalize persists an issued certificate.
func storeARITestCertificate(t *testing.T, factory storage.Factory, externalURL string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARI test CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0x5eed),
		Subject:      pkix.Name{CommonName: "ari.example.com"},
		DNSNames:     []string{"ari.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	certificateDAO, err := factory.CertificateDAO()
	require.NoError(t, err)
	serial := leaf.SerialNumber.Text(16)
	require.NoError(t, certificateDAO.Save(context.Background(), &entities.ACMECertificate{
		Serial:    serial,
		CertURL:   externalURL + "/acme/cert/" + serial,
		PEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		IssuedAt:  notBefore,
		Status:    acmecommon.StatusValid,
		ExpiresAt: notAfter,
	}))
	return leaf, leafKey
}

// newAgainstServerClient returns a client of the running server at
// externalURL that trusts its TLS certificate, and the client's account key.
func newAgainstServerClient(t *testing.T, tca *TrustedCA, externalURL string) (*Client, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	c, err := NewClient(&Params{
		AccountEmail:  "test@example.com",
		AccountSigner: key,
		Config: &Config{
			DirectoryURL: externalURL + "/acme/directory",
			Timeout:      30 * time.Second,
		},
		Storage: &mockARIAccountDAO{},
	})
	require.NoError(t, err)

	// Trust the server's TLS certificate, as TestTrustedCA_Serve_HealthEndpoints does.
	caConfig, err := tca.CA().TLSConfig(context.Background(), nil)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	for _, cert := range caConfig.Certificates {
		for _, der := range cert.Certificate {
			if parsed, parseErr := x509.ParseCertificate(der); parseErr == nil {
				pool.AddCert(parsed)
			}
		}
	}
	c.httpClient = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}
	c.client.HTTPClient = c.httpClient
	return c, key
}

// TestClient_GetRenewalInfo_AgainstServer drives the ACME client's RFC 9773
// support against the in-process go-xkms server: the directory advertises
// renewalInfo, so SupportsARI is true, and GetRenewalInfo returns the
// window the server computes for a stored certificate.
func TestClient_GetRenewalInfo_AgainstServer(t *testing.T) {
	tca, factory, externalURL := startLoopbackIdentifierTrustedCA(t, false)
	// The helper waits for the REST service only; this test dials the HTTPS
	// listener, so wait for it to accept connections too.
	waitForListener(t, strings.TrimPrefix(externalURL, "https://"))

	notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	notAfter := notBefore.Add(90 * 24 * time.Hour)
	leaf, _ := storeARITestCertificate(t, factory, externalURL, notBefore, notAfter)

	c, _ := newAgainstServerClient(t, tca, externalURL)

	ctx := context.Background()
	supported, err := c.SupportsARI(ctx)
	require.NoError(t, err)
	assert.True(t, supported, "the go-xkms directory must advertise renewalInfo")

	info, err := c.GetRenewalInfo(ctx, GetCertificateID(leaf))
	require.NoError(t, err)
	validity := notAfter.Sub(notBefore)
	assert.True(t, info.SuggestedWindow.Start.Equal(notBefore.Add(validity*2/3)),
		"start %s", info.SuggestedWindow.Start)
	assert.True(t, info.SuggestedWindow.End.Equal(notBefore.Add(validity*5/6)),
		"end %s", info.SuggestedWindow.End)
	assert.False(t, info.ShouldRenewNow(), "a fresh certificate's window is not open yet")
}

// TestClient_RenewWithReplaces_AgainstServer renews a certificate of the
// in-process go-xkms server: the server takes the client's signed newOrder,
// stores which certificate it replaces, lists the order to the account's
// signed request, and refuses another once that order is valid.
func TestClient_RenewWithReplaces_AgainstServer(t *testing.T) {
	tca, factory, externalURL := startLoopbackIdentifierTrustedCA(t, false)
	waitForListener(t, strings.TrimPrefix(externalURL, "https://"))
	ctx := context.Background()

	notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	leaf, leafKey := storeARITestCertificate(t, factory, externalURL, notBefore, notBefore.Add(90*24*time.Hour))
	c, accountKey := newAgainstServerClient(t, tca, externalURL)

	// The certificate is the account's: its valid order holds the URL.
	accountID, err := handlers.AccountIDFromPublicKey(accountKey.Public())
	require.NoError(t, err)
	orderDAO, err := factory.OrderDAO(accountID)
	require.NoError(t, err)
	predecessor := &entities.ACMEOrder{
		ID:          1,
		Status:      acmecommon.StatusValid,
		Identifiers: []entities.ACMEIdentifier{{Type: acmecommon.AuthzTypePermanentIdentifier, Value: "ari.example.com"}},
		Certificate: externalURL + "/acme/cert/" + leaf.SerialNumber.Text(16),
		AccountID:   accountID,
		URL:         externalURL + "/acme/order/1",
	}
	require.NoError(t, orderDAO.Save(ctx, predecessor))

	// The renewal stops at its challenge: the order is what is tested. The
	// server's one registered verifier is enroll-01, for a permanent identifier.
	request := &CertificateRequest{
		AuthzType:      acmecommon.AuthzTypePermanentIdentifier,
		AuthzValue:     "ari.example.com",
		ChallengeType:  "enroll-01",
		CSR:            renewTestCSR(t, leafKey, "ari.example.com"),
		ChallengeSetup: func(_, _, _ string) error { return errors.New("stop at the challenge") },
	}
	_, err = c.RenewCertificate(ctx, leaf, request)
	require.ErrorContains(t, err, "stop at the challenge")

	var renewal *entities.ACMEOrder
	require.NoError(t, orderDAO.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 100}, func(page qrdbsdk.PageResult[*entities.ACMEOrder]) error {
		for _, order := range page.Entities {
			if order.ID != predecessor.ID {
				renewal = order
			}
		}
		return nil
	}))
	require.NotNil(t, renewal, "the server stored no order for the renewal")
	assert.Equal(t, GetCertificateID(leaf), renewal.Replaces)

	orders, err := c.ListOrders(ctx)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{predecessor.URL, renewal.URL}, orders)

	renewal.Status = acmecommon.StatusValid
	require.NoError(t, orderDAO.Save(ctx, renewal))
	_, err = c.RenewCertificate(ctx, leaf, request)
	require.ErrorIs(t, err, ErrAlreadyReplaced)
}
