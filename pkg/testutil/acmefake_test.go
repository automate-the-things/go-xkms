package testutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// The FakeACMEDirectory downstream code built on keeps working from this
// package: NewFakeACMEDirectory, DirectoryURL, the embedded server and
// SetCertsFromCSR drive a full order the way they did before the fake moved
// to internal/acmetestutil.
func TestFakeACMEDirectory_CompatibilityWrapper(t *testing.T) {
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "device-under-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	d := NewFakeACMEDirectory(t, []string{"enroll-01"}, nil)
	var gotCSR []byte
	d.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		gotCSR = csr
		return [][]byte{leaf}, nil
	})
	resp, err := http.Get(d.URL + "/directory") //nolint:noctx // loopback test server
	if err != nil {
		t.Fatalf("the embedded server must serve the directory: %v", err)
	}
	_ = resp.Body.Close()

	c := &acme.Client{Key: key, DirectoryURL: d.DirectoryURL()}
	if _, err := c.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	order, err := c.AuthorizeOrder(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	authz, err := c.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatal(err)
	}
	csr := []byte("packed TCG-CSR-IDEVID")
	der, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCSR) != string(csr) || len(der) != 1 || string(der[0]) != string(leaf) {
		t.Fatalf("finalize got CSR %q and served %d certificates", gotCSR, len(der))
	}
}
