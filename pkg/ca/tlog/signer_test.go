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

package tlog

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// testCA is a CA whose certificate certifies signer's key.
type testCA struct {
	signer crypto.Signer
	cert   *x509.Certificate
}

func (c *testCA) Signer(context.Context) (crypto.Signer, error) { return c.signer, nil }

func (c *testCA) CACertificate() (*x509.Certificate, error) { return c.cert, nil }

func newTestCA(t *testing.T, cn string, signer crypto.Signer) *testCA {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &testCA{signer: signer, cert: cert}
}

func fixedCA(c CA) CAResolver {
	return func(context.Context) (CA, error) { return c, nil }
}

func createReq(typ qrdbsdk.HeadSignatureType, version uint32) qrdbsdk.HeadSignerCreateKeyRequest {
	return qrdbsdk.HeadSignerCreateKeyRequest{TenantID: "acme", Database: "ca", Log: "issuing", Type: typ, Version: version}
}

// verifyHead checks sig over body with pub, the way a checkpoint verifier
// does for the signature type.
func verifyHead(pub crypto.PublicKey, body, sig []byte) bool {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, body, sig)
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(body)
		return ecdsa.VerifyASN1(k, digest[:], sig)
	}
	return false
}

func TestHeadSigner_SignsWithTheCAKey(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		signer crypto.Signer
		typ    qrdbsdk.HeadSignatureType
	}{
		{"ed25519", edKey, qrdbsdk.HeadSignatureEd25519},
		{"ecdsa-p256", p256Key, qrdbsdk.HeadSignatureECDSAP256SHA256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			ca := newTestCA(t, "Acme Issuing CA", tc.signer)
			p := NewHeadSignerProvider(fixedCA(ca))

			req := createReq(tc.typ, firstKeyVersion)
			created, err := p.CreateKey(ctx, req)
			if err != nil {
				t.Fatalf("CreateKey: %v", err)
			}
			if created.Record != nil {
				t.Fatal("CreateKey returned a key record: the CA key must never leave the CA")
			}
			if !publicKeysEqual(created.Public, ca.cert.PublicKey) {
				t.Fatal("the created key is not the CA's public key")
			}
			if _, err := created.HeadKey(req); err != nil {
				t.Fatalf("go-qrdb refuses the created key: %v", err)
			}

			hs, err := p.HeadSigner(ctx, qrdbsdk.HeadSignerRequest{
				TenantID: req.TenantID, Database: req.Database, Log: req.Log,
				KeyRef: created.Ref, KeyVersion: req.Version,
			})
			if err != nil {
				t.Fatalf("HeadSigner: %v", err)
			}
			if hs.SignatureType() != tc.typ {
				t.Fatalf("SignatureType = %q, want %q", hs.SignatureType(), tc.typ)
			}
			if hs.KeyVersion() != req.Version {
				t.Fatalf("KeyVersion = %d, want %d", hs.KeyVersion(), req.Version)
			}
			wantHash, err := qrdbsdk.HeadKeyHash(hs.Name(), ca.cert.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if hs.KeyHash() != wantHash {
				t.Fatalf("KeyHash = %08x, want %08x", hs.KeyHash(), wantHash)
			}

			head := []byte("acme/ca/issuing\n7\nq6Pm0kiNAOOK0nyeF3zM6nrq2Bpl8f4yNmRvrHUzXVU=\n")
			sig, err := hs.Sign(ctx, head)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !verifyHead(ca.cert.PublicKey, head, sig) {
				t.Fatal("the signed head does not verify with the CA public key")
			}
			changed := []byte("acme/ca/issuing\n8\nq6Pm0kiNAOOK0nyeF3zM6nrq2Bpl8f4yNmRvrHUzXVU=\n")
			if verifyHead(ca.cert.PublicKey, changed, sig) {
				t.Fatal("a changed head verifies with the old signature")
			}
		})
	}

	t.Run("rotated CA key refuses the old ref", func(t *testing.T) {
		ctx := context.Background()
		first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		current := CA(newTestCA(t, "Acme Issuing CA", first))
		p := NewHeadSignerProvider(func(context.Context) (CA, error) { return current, nil })
		req := createReq(qrdbsdk.HeadSignatureECDSAP256SHA256, firstKeyVersion)
		created, err := p.CreateKey(ctx, req)
		if err != nil {
			t.Fatalf("CreateKey: %v", err)
		}
		current = newTestCA(t, "Acme Issuing CA", second)
		_, err = p.HeadSigner(ctx, qrdbsdk.HeadSignerRequest{
			TenantID: req.TenantID, Database: req.Database, Log: req.Log,
			KeyRef: created.Ref, KeyVersion: req.Version,
		})
		var mismatch *KeyRefMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("HeadSigner after rotation: err = %v, want *KeyRefMismatchError", err)
		}
	})

	t.Run("no CA yet", func(t *testing.T) {
		p := NewHeadSignerProvider(func(context.Context) (CA, error) { return nil, nil })
		_, err := p.CreateKey(context.Background(), createReq(qrdbsdk.HeadSignatureEd25519, firstKeyVersion))
		var unbound *CAUnboundError
		if !errors.As(err, &unbound) {
			t.Fatalf("CreateKey without a CA: err = %v, want *CAUnboundError", err)
		}
	})
}

func TestHeadSigner_RefusesUnsupportedKeyByName(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		signer   crypto.Signer
		typ      qrdbsdk.HeadSignatureType
		wantName string
	}{
		{"rsa", rsaKey, qrdbsdk.HeadSignatureEd25519, "RSA"},
		{"ecdsa-p384", p384Key, qrdbsdk.HeadSignatureECDSAP256SHA256, "ECDSA P-384"},
		{"ed25519 asked as p256", edKey, qrdbsdk.HeadSignatureECDSAP256SHA256, "Ed25519"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t, "Acme Issuing CA", tc.signer)
			p := NewHeadSignerProvider(fixedCA(ca))
			_, err := p.CreateKey(context.Background(), createReq(tc.typ, firstKeyVersion))
			var unsupported *UnsupportedKeyError
			if !errors.As(err, &unsupported) {
				t.Fatalf("CreateKey: err = %v, want *UnsupportedKeyError", err)
			}
			msg := err.Error()
			for _, want := range []string{tc.wantName, "Acme Issuing CA"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("error %q does not name %q", msg, want)
				}
			}
		})
	}
}

// firstKeyVersion is the version of the key a log is created with
// (go-qrdb pkg/vlog.FirstKeyVersion, which sdk/go does not alias).
const firstKeyVersion uint32 = 1
