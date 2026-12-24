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

package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// tlogTestCA is a TrustedCA whose signer and certificate are a test key's;
// every other method is the nil embedded interface and is not called.
type tlogTestCA struct {
	ca.TrustedCA
	signer crypto.Signer
	cert   *x509.Certificate
}

func (c *tlogTestCA) Signer(context.Context) (crypto.Signer, error) { return c.signer, nil }

func (c *tlogTestCA) CACertificate() (*x509.Certificate, error) { return c.cert, nil }

// TestTLogHeadSigner_NodeSignsWithTheCA checks that the head signer the node
// is given signs with the server's CA once it is bound, that the head
// verifies with the CA public key and a changed head does not, and that a
// server without a CA passes the node no head signer.
func TestTLogHeadSigner_NodeSignsWithTheCA(t *testing.T) {
	if opts := (&Server{config: &config.Config{}}).tlogHeadSignerOptions(); len(opts) != 0 {
		t.Fatalf("a server without a CA passes %d head signer options, want 0", len(opts))
	}

	s := &Server{config: &config.Config{CA: ca.DefaultMultiIdentityCAConfigWithIntermediate()}}
	if opts := s.tlogHeadSignerOptions(); len(opts) != 1 {
		t.Fatalf("a server with a CA passes %d head signer options, want 1", len(opts))
	}
	provider := s.tlogHeadSignerProvider()
	ctx := context.Background()
	req := qrdbsdk.HeadSignerCreateKeyRequest{TenantID: "root", Database: "ca", Log: "issuing",
		Type: qrdbsdk.HeadSignatureECDSAP256SHA256, Version: firstKeyVersion}

	var unbound *tlog.CAUnboundError
	if _, err := provider.CreateKey(ctx, req); !errors.As(err, &unbound) {
		t.Fatalf("CreateKey before the CA is bound: err = %v, want *tlog.CAUnboundError", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.ca = &tlogTestCA{signer: key, cert: cert}
	s.mu.Unlock()

	created, err := provider.CreateKey(ctx, req)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	hs, err := provider.HeadSigner(ctx, qrdbsdk.HeadSignerRequest{TenantID: req.TenantID,
		Database: req.Database, Log: req.Log, KeyRef: created.Ref, KeyVersion: req.Version})
	if err != nil {
		t.Fatalf("HeadSigner: %v", err)
	}
	head := []byte("root/ca/issuing\n1\nbjQLnP+zepicpUTmu3gKLHiQHT+zNzh2hRGjBhevoB0=\n")
	sig, err := hs.Sign(ctx, head)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	caPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("CA public key is %T", cert.PublicKey)
	}
	digest := sha256.Sum256(head)
	if !ecdsa.VerifyASN1(caPub, digest[:], sig) {
		t.Fatal("the head does not verify with the CA public key")
	}
	changed := sha256.Sum256([]byte("root/ca/issuing\n2\nbjQLnP+zepicpUTmu3gKLHiQHT+zNzh2hRGjBhevoB0=\n"))
	if ecdsa.VerifyASN1(caPub, changed[:], sig) {
		t.Fatal("a changed head verifies with the CA public key")
	}
}

// firstKeyVersion is the version of the key a log is created with
// (go-qrdb pkg/vlog.FirstKeyVersion, which sdk/go does not alias).
const firstKeyVersion uint32 = 1
