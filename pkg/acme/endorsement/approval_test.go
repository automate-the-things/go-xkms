package endorsement

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"
)

func testAdmin() Endorser {
	return Endorser{Tenant: "tenant-a", Principal: "admin-1"}
}

func TestApprove(t *testing.T) {
	req := testRequest(t)
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	a, err := Approve(req, testAdmin(), now)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if a.EKSHA256 != sha256.Sum256(req.EKPublic) {
		t.Fatal("EKSHA256 is not the SHA-256 of the EK")
	}
	if !bytes.Equal(a.MAC, req.MAC) || !bytes.Equal(a.Nonce, req.Nonce) {
		t.Fatal("approval does not record the request's MAC and nonce")
	}
	if a.Principal != "admin-1" || a.Tenant != "tenant-a" {
		t.Fatalf("admin = %q/%q, want admin-1/tenant-a", a.Principal, a.Tenant)
	}
	if !a.ApprovedAt.Equal(now) {
		t.Fatalf("ApprovedAt = %v, want %v", a.ApprovedAt, now)
	}

	// The record must not alias the request's buffers.
	req.Nonce[0] ^= 0xff
	req.MAC[0] ^= 0xff
	if bytes.Equal(a.Nonce, req.Nonce) || bytes.Equal(a.MAC, req.MAC) {
		t.Fatal("approval aliases the request")
	}
}

func TestApprove_Refused(t *testing.T) {
	req := testRequest(t)
	now := time.Now()
	cases := map[string]struct {
		req   Request
		admin Endorser
		want  error
	}{
		"empty principal": {req, Endorser{Tenant: "tenant-a"}, ErrEmptyPrincipal},
		"empty tenant":    {req, Endorser{Principal: "admin-1"}, ErrEmptyTenant},
		"short nonce":     {Request{EKPublic: req.EKPublic, MAC: req.MAC, Nonce: req.Nonce[:MinNonceSize-1]}, testAdmin(), ErrNonceTooShort},
		"malformed MAC":   {Request{EKPublic: req.EKPublic, MAC: req.MAC[:4], Nonce: req.Nonce}, testAdmin(), ErrMalformedMAC},
		"EK not PKIX":     {Request{EKPublic: []byte("x"), MAC: req.MAC, Nonce: req.Nonce}, testAdmin(), ErrInvalidEK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Approve(tc.req, tc.admin, now); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestApproval_Matches(t *testing.T) {
	req := testRequest(t)
	a, err := Approve(req, testAdmin(), time.Now())
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if !a.Matches(req.EKPublic, req.MAC, req.Nonce) {
		t.Fatal("approval does not match its own request")
	}

	otherEK, err := x509.MarshalPKIXPublicKey(&testECKey(t).PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	otherMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x02}
	otherNonce := make([]byte, NonceSize)
	if _, err := rand.Read(otherNonce); err != nil {
		t.Fatalf("rand: %v", err)
	}
	cases := map[string]struct {
		ek, mac, nonce []byte
	}{
		"different EK":    {otherEK, req.MAC, req.Nonce},
		"different MAC":   {req.EKPublic, otherMAC, req.Nonce},
		"different nonce": {req.EKPublic, req.MAC, otherNonce},
		"nonce prefix":    {req.EKPublic, req.MAC, req.Nonce[:MinNonceSize]},
		"empty":           {nil, nil, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if a.Matches(tc.ek, net.HardwareAddr(tc.mac), tc.nonce) {
				t.Fatal("approval matches a different request")
			}
		})
	}

	if (Approval{}).Matches(nil, nil, nil) {
		t.Fatal("zero approval matches an empty request")
	}
}
