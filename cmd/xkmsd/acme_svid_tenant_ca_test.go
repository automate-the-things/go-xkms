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

package main

// Row kubernetes-pki (#3070), slice 1: a tenant CA made in one xkmsd
// lifetime issues an x509-svid in the next. The tenant, its root and its
// intermediate are made through the ACME admin service xkmsd builds; xkmsd
// then stops and starts again over the same data directories, and an
// independent RFC 8555 client (golang.org/x/crypto/acme) bound to the tenant
// by EAB orders and finalizes an X.509-SVID, which the tenant's intermediate
// signs with its key loaded from the backend.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	nativeca "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	svidE2ETenant = "tenant-svid"
	svidE2EID     = "spiffe://tenant-svid/svc/web"
)

// svidLifetime is one xkmsd process lifetime: the server and its ACME server.
type svidLifetime struct {
	srv *server.Server
	as  *acmeServer
}

func (l *svidLifetime) stop(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if l.as != nil {
		_ = l.as.Shutdown(ctx)
		l.as = nil
	}
	if l.srv != nil {
		if err := l.srv.Shutdown(); err != nil {
			t.Errorf("server.Shutdown: %v", err)
		}
		l.srv = nil
	}
}

func startSVIDLifetime(t *testing.T, cfg *config.Config, logger *slog.Logger) *svidLifetime {
	t.Helper()
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	l := &svidLifetime{srv: srv}
	t.Cleanup(func() { l.stop(t) })
	as, err := startACMEServer(srv, cfg, logger)
	if err != nil {
		t.Fatalf("startACMEServer: %v", err)
	}
	l.as = as
	return l
}

func svidE2EConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := embeddedQRDBConfig(t)
	// The node barrier engages the node's tenant service, which the admin
	// service creates the tenant through.
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	cfg.CA = &nativeca.MultiIdentityCAConfig{
		SelectedCA:          0,
		DefaultValidityDays: 365,
		Identity: []nativeca.Identity{{
			IsRoot:  true,
			Valid:   1,
			Subject: nativeca.Subject{CommonName: "xkmsd test root CA", Organization: "go-xkms", Country: "US"},
			Keys: []*types.KeyConfig{{
				KeyAlgorithm: types.AlgorithmECDSA,
				ECCConfig:    &types.ECCConfig{Curve: types.CurveP256},
			}},
		}},
	}
	acmeCfg := acmeSuccessConfig(t)
	port := strconv.Itoa(freeLoopbackPort(t))
	acmeCfg.HTTPSAddr = "127.0.0.1:" + port
	acmeCfg.ExternalURL = "https://acme.example.com:" + port
	cfg.ACME = acmeCfg
	return cfg
}

func svidSystemAdminCtx() context.Context {
	return qrdbsdk.WithIdentity(context.Background(), &qrdbsdk.Identity{
		Subject:  "svid-e2e-operator",
		TenantID: qrdbsdk.SystemTenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	})
}

// makeTenantCA makes the tenant, its root, its default intermediate and an
// EAB key through the ACME admin service as xkmsd's admin module builds it.
// svidAdmin is the ACME admin service as xkmsd's admin module builds it.
func svidAdmin(t *testing.T, l *svidLifetime, logger *slog.Logger) *admin.TenantAwareAdminService {
	t.Helper()
	adminSvc, err := admin.NewTenantAwareAdminService(l.as.CA(), l.as.StorageFactory(), l.srv.QRDBClient(), logger, Version, nil)
	if err != nil {
		t.Fatalf("NewTenantAwareAdminService: %v", err)
	}
	adminSvc.SetTenantService(l.srv.TenantService())
	adminSvc.SetTenantCAKeys(l.srv.TenantCAKeys())
	// go-qrdb v0.59 creates a tenant only together with its first admin,
	// whom the xkms service binds, as xkmsd's admin module wires it.
	if l.srv.XKMSService() == nil {
		t.Fatal("the server publishes no xkms service")
	}
	adminSvc.SetIssuerSignaturePolicy(l.srv.XKMSService().PermitIssuerSignature)
	adminSvc.SetFirstAdminBinder(l.srv.XKMSService().FirstAdminBinder)
	return adminSvc
}

func makeTenantCA(t *testing.T, l *svidLifetime, logger *slog.Logger) (*admin.TenantIntCAInfo, *admin.CreateEABResponse) {
	t.Helper()
	adminSvc := svidAdmin(t, l, logger)

	ctx := svidSystemAdminCtx()
	if _, err := adminSvc.CreateTenant(ctx, admin.CreateTenantRequest{AdminUsername: "tenant-admin", AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(), ID: svidE2ETenant, Name: "SVID tenant"}); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, err := adminSvc.CreateTenantRootCA(ctx, svidE2ETenant, admin.CreateTenantRootCARequest{
		CommonName: "SVID Tenant Root", KeyAlgorithm: "ECDSA", ValidityYears: 1,
	}); err != nil {
		t.Fatalf("CreateTenantRootCA: %v", err)
	}
	intCA, err := adminSvc.CreateTenantIntermediateCA(ctx, svidE2ETenant, admin.CreateTenantIntermediateCARequest{
		CommonName: "SVID Tenant Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", ValidityYears: 1, SetAsDefault: true,
	})
	if err != nil {
		t.Fatalf("CreateTenantIntermediateCA: %v", err)
	}
	eab, err := adminSvc.CreateTenantEAB(ctx, svidE2ETenant, admin.CreateEABRequest{Purpose: "account-binding"})
	if err != nil {
		t.Fatalf("CreateTenantEAB: %v", err)
	}
	return intCA, eab
}

func acmeClientFor(t *testing.T, cfg *config.Config, as *acmeServer) *acme.Client {
	t.Helper()
	certPEM, err := os.ReadFile(cfg.ACME.TLS.CertFile)
	if err != nil {
		t.Fatalf("read ACME cert: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("ACME cert PEM did not parse")
	}
	listen := as.listener.Addr().String()
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("account key: %v", err)
	}
	return &acme.Client{
		Key: accountKey,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, listen)
				},
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			},
		},
		DirectoryURL: cfg.ACME.ExternalURL + "/acme/directory",
	}
}

func TestACME_SVIDOrderUnderTenantCA(t *testing.T) {
	cfg := svidE2EConfig(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Lifetime 1: make the tenant CA, then stop xkmsd.
	first := startSVIDLifetime(t, cfg, logger)
	intCA, eab := makeTenantCA(t, first, logger)
	first.stop(t)

	// Lifetime 2: xkmsd starts over the same data; nothing is made again.
	second := startSVIDLifetime(t, cfg, logger)
	issuer, err := second.srv.TenantCAKeys().CACertificate(context.Background(), svidE2ETenant, intCA.ID)
	if err != nil {
		t.Fatalf("tenant intermediate certificate after restart: %v", err)
	}

	client := acmeClientFor(t, cfg, second.as)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	macKey, err := base64.RawURLEncoding.DecodeString(eab.MACKey)
	if err != nil {
		t.Fatalf("EAB MAC key: %v", err)
	}
	if _, err := client.Register(ctx, &acme.Account{
		ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab.ID, Key: macKey},
	}, acme.AcceptTOS); err != nil {
		t.Fatalf("new-account: %v", err)
	}
	order, err := client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "spiffe", Value: svidE2EID}},
		acme.WithOrderIssuanceProfile(acme.ProfileName(nativeca.ProfileNameX509SVID)))
	if err != nil {
		t.Fatalf("new-order %s: %v", svidE2EID, err)
	}
	if order.Status != acme.StatusReady {
		t.Fatalf("order status = %q, want ready (a tenant-bound SVID order needs no challenge)", order.Status)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	id, err := url.Parse(svidE2EID)
	if err != nil {
		t.Fatalf("parse SPIFFE ID: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "web"},
		URIs:    []*url.URL{id},
	}, leafKey)
	if err != nil {
		t.Fatalf("CSR: %v", err)
	}
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		var ae *acme.Error
		if errors.As(err, &ae) {
			t.Fatalf("finalize: %s %s", ae.ProblemType, ae.Detail)
		}
		t.Fatalf("finalize: %v", err)
	}
	if len(der) == 0 {
		t.Fatal("finalize returned no certificate")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != svidE2EID {
		t.Fatalf("leaf URIs = %v, want [%s]", leaf.URIs, svidE2EID)
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		t.Fatalf("the SVID is not signed by the tenant intermediate made before the restart: %v", err)
	}
	// A client that trusts only the tenant root builds the path from the
	// chain the response carries: the tenant intermediate must be in it.
	tenantRoot, err := second.srv.TenantCAKeys().CACertificate(context.Background(), svidE2ETenant, "root")
	if err != nil {
		t.Fatalf("tenant root certificate after restart: %v", err)
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(tenantRoot)
	for _, c := range der[1:] {
		ic, err := x509.ParseCertificate(c)
		if err != nil {
			t.Fatalf("parse chain certificate: %v", err)
		}
		intermediates.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("the SVID does not chain to the tenant root through the chain it was served with: %v", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&leafKey.PublicKey) {
		t.Fatal("leaf does not carry the CSR's public key")
	}

	// Suspending the tenant in go-qrdb, the status UpdateTenantStatus moves,
	// stops the account's next order: the ACME tenant record alone still
	// reads active.
	if err := svidAdmin(t, second, logger).UpdateTenantStatus(svidSystemAdminCtx(), svidE2ETenant,
		string(qrdbsdk.TenantStatusSuspended)); err != nil {
		t.Fatalf("suspend tenant: %v", err)
	}
	if _, err := client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "spiffe", Value: svidE2EID}},
		acme.WithOrderIssuanceProfile(acme.ProfileName(nativeca.ProfileNameX509SVID))); err == nil {
		t.Fatal("new-order succeeded for an account of a suspended tenant")
	} else {
		var ae *acme.Error
		if !errors.As(err, &ae) || ae.StatusCode != http.StatusUnauthorized {
			t.Fatalf("new-order of a suspended tenant: %v, want 401 unauthorized", err)
		}
	}
}
