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
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"strconv"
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

// countingSigner counts the signatures its key makes.
type countingSigner struct {
	crypto.Signer
	n int
}

func (c *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.n++
	return c.Signer.Sign(r, digest, opts)
}

// headSignerFor returns the head signer of the log tenant/database/log over
// ca's key.
func headSignerFor(t *testing.T, ca CA, typ qrdbsdk.HeadSignatureType, tenant, database, log string) qrdbsdk.HeadSigner {
	t.Helper()
	ctx := context.Background()
	p := NewHeadSignerProvider(fixedCA(ca))
	req := qrdbsdk.HeadSignerCreateKeyRequest{TenantID: tenant, Database: database, Log: log, Type: typ, Version: firstKeyVersion}
	created, err := p.CreateKey(ctx, req)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	hs, err := p.HeadSigner(ctx, qrdbsdk.HeadSignerRequest{
		TenantID: tenant, Database: database, Log: log, KeyRef: created.Ref, KeyVersion: firstKeyVersion,
	})
	if err != nil {
		t.Fatalf("HeadSigner: %v", err)
	}
	return hs
}

// checkpointBody is the checkpoint body go-qrdb hands a head signer
// (vlog.CheckpointBody): origin, decimal size and base64 root, one per line.
func checkpointBody(origin string, size uint64, root []byte) []byte {
	return []byte(origin + "\n" + strconv.FormatUint(size, 10) + "\n" + base64.StdEncoding.EncodeToString(root) + "\n")
}

func TestHeadSigner_SignsOnlyCheckpointBodies(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := sha256.Sum256([]byte("tree"))
	b64Root := base64.StdEncoding.EncodeToString(root[:])
	for _, tc := range []struct {
		name   string
		signer crypto.Signer
		typ    qrdbsdk.HeadSignatureType
	}{
		{"ed25519", edKey, qrdbsdk.HeadSignatureEd25519},
		{"ecdsa-p256", p256Key, qrdbsdk.HeadSignatureECDSAP256SHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			counting := &countingSigner{Signer: tc.signer}
			ca := newTestCA(t, "Acme Issuing CA", tc.signer)
			ca.signer = counting
			hs := headSignerFor(t, ca, tc.typ, "acme", "ca", "issuing")

			for _, size := range []uint64{0, 7, 1<<64 - 1} {
				body := checkpointBody("acme/ca/issuing", size, root[:])
				sig, err := hs.Sign(ctx, body)
				if err != nil {
					t.Fatalf("Sign of a checkpoint body of size %d: %v", size, err)
				}
				if !verifyHead(ca.cert.PublicKey, body, sig) {
					t.Fatalf("the head of size %d does not verify with the CA public key", size)
				}
			}
			signed := counting.n

			refused := map[string][]byte{
				"TBSCertificate":           ca.cert.RawTBSCertificate,
				"certificate":              ca.cert.Raw,
				"short DER SEQUENCE":       {0x30, 0x03, 0x02, 0x01, 0x01},
				"DER after a valid origin": append([]byte("0\n1\n"+b64Root+"\n"), 0x30, 0x00),
				"empty":                    {},
				"no final newline":         []byte("acme/ca/issuing\n7\n" + b64Root),
				"two lines":                []byte("acme/ca/issuing\n7\n"),
				"four lines":               []byte("acme/ca/issuing\n7\n" + b64Root + "\nextra\n"),
				"empty origin":             []byte("\n7\n" + b64Root + "\n"),
				"origin not UTF-8":         []byte("acme\xff\n7\n" + b64Root + "\n"),
				"origin control byte":      []byte("acme\x7f\n7\n" + b64Root + "\n"),
				"carriage return":          []byte("acme/ca/issuing\r\n7\n" + b64Root + "\n"),
				"tab":                      []byte("acme\tca\n7\n" + b64Root + "\n"),
				"size leading zero":        []byte("acme/ca/issuing\n07\n" + b64Root + "\n"),
				"size signed":              []byte("acme/ca/issuing\n+7\n" + b64Root + "\n"),
				"size not decimal":         []byte("acme/ca/issuing\n0x7\n" + b64Root + "\n"),
				"size overflows":           []byte("acme/ca/issuing\n18446744073709551616\n" + b64Root + "\n"),
				"root not base64":          []byte("acme/ca/issuing\n7\nnot base64!\n"),
				"root not a SHA-256":       []byte("acme/ca/issuing\n7\n" + base64.StdEncoding.EncodeToString(root[:16]) + "\n"),
				"root unpadded":            []byte("acme/ca/issuing\n7\n" + base64.RawStdEncoding.EncodeToString(root[:]) + "\n"),
			}
			for name, msg := range refused {
				sig, err := hs.Sign(ctx, msg)
				var malformed *malformedCheckpointError
				if !errors.As(err, &malformed) {
					t.Errorf("Sign(%s): sig %x, err = %v, want *malformedCheckpointError", name, sig, err)
				}
			}
			if counting.n != signed {
				t.Fatalf("the CA key made %d signatures over refused messages", counting.n-signed)
			}
		})
	}
}

func TestHeadSigner_HeadDoesNotVerifyForAnotherLog(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := sha256.Sum256([]byte("tree"))
	for _, tc := range []struct {
		name   string
		signer crypto.Signer
		typ    qrdbsdk.HeadSignatureType
	}{
		{"ed25519", edKey, qrdbsdk.HeadSignatureEd25519},
		{"ecdsa-p256", p256Key, qrdbsdk.HeadSignatureECDSAP256SHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			ca := newTestCA(t, "Acme Issuing CA", tc.signer)
			signed := headSignerFor(t, ca, tc.typ, "acme", "ca", "issuing")
			body := checkpointBody("acme/ca/issuing", 7, root[:])
			sig, err := signed.Sign(ctx, body)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !verifyHead(ca.cert.PublicKey, body, sig) {
				t.Fatal("the head does not verify for its own log")
			}

			for _, other := range []struct{ tenant, database, log string }{
				{"acme", "ca", "audit"},
				{"globex", "ca", "issuing"},
				{"", "ca", "issuing"},
			} {
				name := other.database + "/" + other.log
				if other.tenant != "" {
					name = other.tenant + "/" + name
				}
				hs := headSignerFor(t, ca, tc.typ, other.tenant, other.database, other.log)
				if hs.Name() == signed.Name() {
					t.Errorf("log %s shares key name %q with log %s", name, hs.Name(), signed.Name())
				}
				// An Ed25519 signed-note key ID covers the key name; an ECDSA
				// one is the hash of the public key alone (c2sp.org/signed-note),
				// so for ECDSA only the name and the origin tell logs apart.
				if tc.typ == qrdbsdk.HeadSignatureEd25519 && hs.KeyHash() == signed.KeyHash() {
					t.Errorf("log %s shares key hash %08x with log %s", name, hs.KeyHash(), signed.Name())
				}
				if verifyHead(ca.cert.PublicKey, checkpointBody(name, 7, root[:]), sig) {
					t.Errorf("a head signed for log %s verifies for log %s", signed.Name(), name)
				}
			}
		})
	}
}

func TestKeyName_RefusesNamesThatCollide(t *testing.T) {
	name, err := keyName(qrdbsdk.HeadSignerRequest{Database: "a", Log: "b"})
	if err != nil || name != "a/b" {
		t.Fatalf("keyName of the default tenant's log = %q, %v, want \"a/b\"", name, err)
	}
	for _, req := range []qrdbsdk.HeadSignerRequest{
		{TenantID: "a", Database: "b", Log: ""},
		{TenantID: "a", Database: "", Log: "b"},
		{TenantID: "a/b", Database: "c", Log: "d"},
		{TenantID: "a", Database: "b/c", Log: "d"},
		{TenantID: "a", Database: "b", Log: "c/d"},
	} {
		var invalid *invalidKeyNameError
		if name, err := keyName(req); !errors.As(err, &invalid) {
			t.Errorf("keyName(%+v) = %q, %v, want *invalidKeyNameError", req, name, err)
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := NewHeadSignerProvider(fixedCA(newTestCA(t, "Acme Issuing CA", key)))
	ref, err := keyRef(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.HeadSigner(context.Background(), qrdbsdk.HeadSignerRequest{
		TenantID: "a", Database: "b", Log: "", KeyRef: ref, KeyVersion: firstKeyVersion,
	})
	var invalid *invalidKeyNameError
	if !errors.As(err, &invalid) {
		t.Fatalf("HeadSigner of a log with no name: err = %v, want *invalidKeyNameError", err)
	}
}

func TestHeadSigner_RefusesSignerNotHoldingTheCertifiedKey(t *testing.T) {
	ctx := context.Background()
	certified, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, "Acme Issuing CA", certified)
	p := NewHeadSignerProvider(fixedCA(&testCA{signer: other, cert: ca.cert}))
	req := createReq(qrdbsdk.HeadSignatureECDSAP256SHA256, firstKeyVersion)
	if _, err := p.CreateKey(ctx, req); err == nil || !strings.Contains(err.Error(), "does not hold the key") {
		t.Fatalf("CreateKey with a signer the certificate does not certify: err = %v", err)
	}
	for _, pub := range []crypto.PublicKey{certified.Public(), other.Public()} {
		ref, err := keyRef(pub)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.HeadSigner(ctx, qrdbsdk.HeadSignerRequest{
			TenantID: req.TenantID, Database: req.Database, Log: req.Log, KeyRef: ref, KeyVersion: req.Version,
		})
		if err == nil || !strings.Contains(err.Error(), "does not hold the key") {
			t.Fatalf("HeadSigner with a signer the certificate does not certify: err = %v", err)
		}
	}
}

func TestHeadSigner_RefusesOnResolverError(t *testing.T) {
	ctx := context.Background()
	errResolve := errors.New("CA store unavailable")
	p := NewHeadSignerProvider(func(context.Context) (CA, error) { return nil, errResolve })
	req := createReq(qrdbsdk.HeadSignatureEd25519, firstKeyVersion)
	if created, err := p.CreateKey(ctx, req); !errors.Is(err, errResolve) {
		t.Fatalf("CreateKey when the CA cannot be resolved = %+v, %v, want %v", created, err, errResolve)
	}
	hs, err := p.HeadSigner(ctx, qrdbsdk.HeadSignerRequest{
		TenantID: req.TenantID, Database: req.Database, Log: req.Log, KeyRef: keyRefPrefix + "00", KeyVersion: req.Version,
	})
	if hs != nil || !errors.Is(err, errResolve) {
		t.Fatalf("HeadSigner when the CA cannot be resolved = %v, %v, want %v", hs, err, errResolve)
	}
}

// firstKeyVersion is the version of the key a log is created with
// (go-qrdb pkg/vlog.FirstKeyVersion, which sdk/go does not alias).
const firstKeyVersion uint32 = 1
