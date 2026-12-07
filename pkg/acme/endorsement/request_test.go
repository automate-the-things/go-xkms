package endorsement

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func testMAC(t *testing.T) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC("02:00:5e:10:00:01")
	if err != nil {
		t.Fatalf("ParseMAC: %v", err)
	}
	return mac
}

func testECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return key
}

func testRequest(t *testing.T) Request {
	t.Helper()
	req, err := NewRequest(&testECKey(t).PublicKey, testMAC(t), rand.Reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req
}

// rawPayload encodes w as a payload with the current version prefix,
// bypassing Request validation.
func rawPayload(t *testing.T, w any, trailing []byte) string {
	t.Helper()
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatalf("EncMode: %v", err)
	}
	b, err := em.Marshal(w)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	b = append(b, trailing...)
	return RequestPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func TestNewRequest(t *testing.T) {
	key := testECKey(t)
	mac := testMAC(t)
	req, err := NewRequest(&key.PublicKey, mac, rand.Reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if len(req.Nonce) != NonceSize || NonceSize != 32 {
		t.Fatalf("nonce length = %d, want 32", len(req.Nonce))
	}
	want, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	if !bytes.Equal(req.EKPublic, want) {
		t.Fatal("EKPublic is not the PKIX DER of the key")
	}
	if !bytes.Equal(req.MAC, mac) {
		t.Fatalf("MAC = %v, want %v", req.MAC, mac)
	}
	other, err := NewRequest(&key.PublicKey, mac, rand.Reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if bytes.Equal(req.Nonce, other.Nonce) {
		t.Fatal("two requests share a nonce")
	}
}

func TestNewRequest_Errors(t *testing.T) {
	key := testECKey(t)
	if _, err := NewRequest(&key.PublicKey, net.HardwareAddr{1, 2, 3}, rand.Reader); !errors.Is(err, ErrMalformedMAC) {
		t.Fatalf("short MAC: err = %v, want ErrMalformedMAC", err)
	}
	if _, err := NewRequest(struct{}{}, testMAC(t), rand.Reader); !errors.Is(err, ErrInvalidEK) {
		t.Fatalf("bad key: err = %v, want ErrInvalidEK", err)
	}
	if _, err := NewRequest(&key.PublicKey, testMAC(t), bytes.NewReader(make([]byte, 8))); err == nil {
		t.Fatal("short rand: want error")
	}
}

func TestRequest_RoundTrip(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	eui64, err := net.ParseMAC("02:00:5e:10:00:00:00:01")
	if err != nil {
		t.Fatalf("ParseMAC: %v", err)
	}
	cases := map[string]struct {
		key any
		mac net.HardwareAddr
	}{
		"ecdsa p256": {&testECKey(t).PublicKey, testMAC(t)},
		"rsa 2048":   {&rsaKey.PublicKey, testMAC(t)},
		"eui-64":     {&testECKey(t).PublicKey, eui64},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req, err := NewRequest(tc.key, tc.mac, rand.Reader)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			s, err := req.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !strings.HasPrefix(s, RequestPrefix) {
				t.Fatalf("payload %q lacks prefix %q", s, RequestPrefix)
			}
			if strings.ContainsAny(s[len(RequestPrefix):], "=+/") {
				t.Fatal("payload is not unpadded base64url")
			}
			if len(s) > MaxPayloadSize {
				t.Fatalf("payload %d bytes > %d", len(s), MaxPayloadSize)
			}
			again, err := req.Encode()
			if err != nil || again != s {
				t.Fatal("encoding is not deterministic")
			}
			got, err := ParseRequest(s)
			if err != nil {
				t.Fatalf("ParseRequest: %v", err)
			}
			if !bytes.Equal(got.EKPublic, req.EKPublic) || !bytes.Equal(got.MAC, req.MAC) || !bytes.Equal(got.Nonce, req.Nonce) {
				t.Fatalf("round trip = %+v, want %+v", got, req)
			}
		})
	}
}

func TestParseRequest_Refused(t *testing.T) {
	req := testRequest(t)
	good, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	body := good[len(RequestPrefix):]
	type wire struct {
		EK    []byte `cbor:"1,keyasint"`
		MAC   []byte `cbor:"2,keyasint"`
		Nonce []byte `cbor:"3,keyasint"`
	}
	valid := wire{EK: req.EKPublic, MAC: req.MAC, Nonce: req.Nonce}

	cases := map[string]struct {
		payload string
		want    error
	}{
		"unknown version": {"XKE9:" + body, ErrUnknownVersion},
		"no prefix":       {body, ErrUnknownVersion},
		"empty":           {"", ErrUnknownVersion},
		"bad base64":      {RequestPrefix + body + "!", ErrMalformedPayload},
		"padded base64":   {RequestPrefix + base64.URLEncoding.EncodeToString([]byte{1}), ErrMalformedPayload},
		"not cbor":        {RequestPrefix + base64.RawURLEncoding.EncodeToString([]byte{0xff}), ErrMalformedPayload},
		"trailing data":   {rawPayload(t, valid, []byte{0x00}), ErrTrailingData},
		"short nonce": {rawPayload(t, wire{EK: req.EKPublic, MAC: req.MAC, Nonce: make([]byte, MinNonceSize-1)}, nil),
			ErrNonceTooShort},
		"no nonce":      {rawPayload(t, wire{EK: req.EKPublic, MAC: req.MAC}, nil), ErrNonceTooShort},
		"malformed MAC": {rawPayload(t, wire{EK: req.EKPublic, MAC: []byte{1, 2, 3, 4, 5}, Nonce: req.Nonce}, nil), ErrMalformedMAC},
		"no MAC":        {rawPayload(t, wire{EK: req.EKPublic, Nonce: req.Nonce}, nil), ErrMalformedMAC},
		"EK not PKIX":   {rawPayload(t, wire{EK: []byte("not a key"), MAC: req.MAC, Nonce: req.Nonce}, nil), ErrInvalidEK},
		"no EK":         {rawPayload(t, wire{MAC: req.MAC, Nonce: req.Nonce}, nil), ErrInvalidEK},
		"unknown field": {rawPayload(t, map[int][]byte{1: req.EKPublic, 2: req.MAC, 3: req.Nonce, 4: {1}}, nil), ErrMalformedPayload},
		"too large":     {RequestPrefix + strings.Repeat("A", MaxPayloadSize), ErrPayloadTooLarge},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRequest(tc.payload); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRequest_Encode_Refused(t *testing.T) {
	req := testRequest(t)
	cases := map[string]struct {
		mutate func(*Request)
		want   error
	}{
		"short nonce":   {func(r *Request) { r.Nonce = r.Nonce[:MinNonceSize-1] }, ErrNonceTooShort},
		"malformed MAC": {func(r *Request) { r.MAC = r.MAC[:5] }, ErrMalformedMAC},
		"EK not PKIX":   {func(r *Request) { r.EKPublic = []byte{0x30, 0x00} }, ErrInvalidEK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := Request{EKPublic: req.EKPublic, MAC: req.MAC, Nonce: append([]byte(nil), req.Nonce...)}
			tc.mutate(&r)
			if _, err := r.Encode(); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestRequest_SizeBound grows the nonce until the payload is exactly
// MaxPayloadSize, then by one more byte past it.
func TestRequest_SizeBound(t *testing.T) {
	base := testRequest(t)
	var atBound, overBound *Request
	for n := MinNonceSize; n < MaxPayloadSize && overBound == nil; n++ {
		r := Request{EKPublic: base.EKPublic, MAC: base.MAC, Nonce: bytes.Repeat([]byte{0xa5}, n)}
		size := len(RequestPrefix) + base64.RawURLEncoding.EncodedLen(encodedLen(t, r))
		switch {
		case size == MaxPayloadSize:
			atBound = &r
		case size == MaxPayloadSize+1:
			overBound = &r
		}
	}
	if atBound == nil || overBound == nil {
		t.Fatal("no nonce length reaches the bound and bound+1")
	}

	s, err := atBound.Encode()
	if err != nil {
		t.Fatalf("Encode at bound: %v", err)
	}
	if len(s) != MaxPayloadSize {
		t.Fatalf("len = %d, want %d", len(s), MaxPayloadSize)
	}
	if _, err := ParseRequest(s); err != nil {
		t.Fatalf("ParseRequest at bound: %v", err)
	}

	if _, err := overBound.Encode(); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("Encode at bound+1: err = %v, want ErrPayloadTooLarge", err)
	}
	over := rawPayload(t, struct {
		EK    []byte `cbor:"1,keyasint"`
		MAC   []byte `cbor:"2,keyasint"`
		Nonce []byte `cbor:"3,keyasint"`
	}{overBound.EKPublic, overBound.MAC, overBound.Nonce}, nil)
	if len(over) != MaxPayloadSize+1 {
		t.Fatalf("len = %d, want %d", len(over), MaxPayloadSize+1)
	}
	if _, err := ParseRequest(over); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("ParseRequest at bound+1: err = %v, want ErrPayloadTooLarge", err)
	}
}

func encodedLen(t *testing.T, r Request) int {
	t.Helper()
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatalf("EncMode: %v", err)
	}
	b, err := em.Marshal(struct {
		EK    []byte `cbor:"1,keyasint"`
		MAC   []byte `cbor:"2,keyasint"`
		Nonce []byte `cbor:"3,keyasint"`
	}{r.EKPublic, r.MAC, r.Nonce})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return len(b)
}
