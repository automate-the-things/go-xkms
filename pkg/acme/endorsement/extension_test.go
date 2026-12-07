package endorsement

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

// testCertWith self-signs a certificate carrying the given extensions.
func testCertWith(t *testing.T, exts ...pkix.Extension) *x509.Certificate {
	t.Helper()
	key := testECKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "endorsement test"},
		NotBefore:       time.Now().Add(-time.Minute),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public().(*ecdsa.PublicKey), key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestApprovalExtension_RoundTrip(t *testing.T) {
	admin := Endorser{Tenant: "tenant-a", Principal: "admin-1"}
	a, err := Approve(testRequest(t), admin, time.Now())
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	ext, err := a.Extension()
	if err != nil {
		t.Fatalf("Extension: %v", err)
	}
	if !ext.Id.Equal(OIDEndorser) {
		t.Fatalf("extension OID = %v, want %v", ext.Id, OIDEndorser)
	}
	if ext.Critical {
		t.Fatal("endorser extension must be non-critical")
	}

	got, found, err := ParseEndorser(testCertWith(t, ext))
	if err != nil {
		t.Fatalf("ParseEndorser: %v", err)
	}
	if !found {
		t.Fatal("ParseEndorser: found = false, want true")
	}
	if got != admin {
		t.Fatalf("ParseEndorser = %+v, want %+v", got, admin)
	}
}

func TestParseEndorser_Absent(t *testing.T) {
	got, found, err := ParseEndorser(testCertWith(t))
	if err != nil {
		t.Fatalf("ParseEndorser: %v", err)
	}
	if found {
		t.Fatal("found = true for a certificate without the extension")
	}
	if got != (Endorser{}) {
		t.Fatalf("ParseEndorser = %+v, want zero", got)
	}
}

func TestParseEndorser_Malformed(t *testing.T) {
	type wire struct {
		Tenant    string `asn1:"utf8"`
		Principal string `asn1:"utf8"`
	}
	mustMarshal := func(v wire) []byte {
		t.Helper()
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatalf("asn1.Marshal: %v", err)
		}
		return b
	}
	valid := mustMarshal(wire{Tenant: "tenant-a", Principal: "admin-1"})

	tests := []struct {
		name  string
		value []byte
	}{
		{"not ASN.1", []byte{0xff, 0x01, 0x02}},
		{"empty value", nil},
		{"trailing data", append(append([]byte(nil), valid...), 0x00)},
		{"empty principal", mustMarshal(wire{Tenant: "tenant-a"})},
		{"empty tenant", mustMarshal(wire{Principal: "admin-1"})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := testCertWith(t, pkix.Extension{Id: OIDEndorser, Value: tt.value})
			_, found, err := ParseEndorser(cert)
			if !errors.Is(err, ErrMalformedEndorserExtension) {
				t.Fatalf("ParseEndorser err = %v, want ErrMalformedEndorserExtension", err)
			}
			if found {
				t.Fatal("found = true for a malformed extension")
			}
		})
	}
}

func TestApprovalExtension_Refused(t *testing.T) {
	for _, a := range []Approval{
		{Tenant: "tenant-a"},
		{Principal: "admin-1"},
	} {
		if _, err := a.Extension(); !errors.Is(err, ErrMalformedEndorserExtension) {
			t.Fatalf("Extension(%+v) err = %v, want ErrMalformedEndorserExtension", a, err)
		}
	}
}
