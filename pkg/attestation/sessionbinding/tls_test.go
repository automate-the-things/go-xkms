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

package sessionbinding

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

// session is one established TLS connection seen from both ends.
type session struct {
	client, server tls.ConnectionState
	// cert is the certificate the server presented.
	cert *x509.Certificate
}

// newSession runs a real handshake in which the client verifies the server.
// configure, when not nil, changes the client's configuration.
func newSession(t *testing.T, version uint16, configure func(*tls.Config)) session {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "loopback"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"loopback"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	clientConfig := &tls.Config{RootCAs: roots, ServerName: "loopback", MinVersion: version, MaxVersion: version}
	if configure != nil {
		configure(clientConfig)
	}

	cConn, sConn := net.Pipe()
	client := tls.Client(cConn, clientConfig)
	server := tls.Server(sConn, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   version,
		MaxVersion:   version,
	})
	// The pipe ends are closed, not the TLS connections: a close_notify has no
	// reader left.
	t.Cleanup(func() {
		_ = cConn.Close()
		_ = sConn.Close()
	})
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	return session{client: client.ConnectionState(), server: server.ConnectionState(), cert: cert}
}

func mustExport(t *testing.T, state *tls.ConnectionState) []byte {
	t.Helper()
	v, err := ExporterValue(state)
	if err != nil {
		t.Fatalf("ExporterValue: %v", err)
	}
	return v
}

func TestChallengeFromTLS_RefusesAnExporterOfAnotherSession(t *testing.T) {
	nonce := sequence(0, 32)
	for name, version := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			one, two := newSession(t, version, nil), newSession(t, version, nil)
			own, foreign := mustExport(t, &one.client), mustExport(t, &two.client)

			c, err := ChallengeFromTLS(&one.server, one.cert, nonce, own)
			if err != nil {
				t.Fatalf("the session's own exporter value: %v", err)
			}
			if !bytes.Equal(c.Nonce, nonce) || !bytes.Equal(c.Exporter, own) {
				t.Errorf("challenge = %+v, want the caller's nonce and exporter value", c)
			}

			// The caller reaches the same leaf from its own end.
			spki, err := ServingSPKI(&one.client)
			if err != nil {
				t.Fatalf("ServingSPKI: %v", err)
			}
			p := Params{BindingHash: "SHA-512", TreeHash: DefaultTreeHash}
			if got, want := mustLeaf(t, p, c.Nonce, c.ServingSPKI, c.Exporter), mustLeaf(t, p, nonce, spki, own); !bytes.Equal(got, want) {
				t.Errorf("answering side's leaf = %x, caller's = %x", got, want)
			}

			for what, supplied := range map[string][]byte{
				"another session's": foreign,
				"empty":             {},
				"shortened":         own[:len(own)-1],
				"lengthened":        append(bytes.Clone(own), 0),
			} {
				c, err := ChallengeFromTLS(&one.server, one.cert, nonce, supplied)
				if !errors.Is(err, ErrChannelBindingMismatch) {
					t.Errorf("%s value: err = %v, want ErrChannelBindingMismatch", what, err)
				}
				if c.Nonce != nil || c.ServingSPKI != nil || c.Exporter != nil {
					t.Errorf("%s value: refused with a challenge %+v", what, c)
				}
			}
		})
	}
}

func TestChallengeFromTLS_WithoutAnExporterHasNoChannelBinding(t *testing.T) {
	s := newSession(t, tls.VersionTLS13, nil)
	c, err := ChallengeFromTLS(&s.server, s.cert, sequence(0, 32), nil)
	if err != nil {
		t.Fatalf("ChallengeFromTLS: %v", err)
	}
	if c.Exporter != nil {
		t.Errorf("Exporter = %x, want nil", c.Exporter)
	}
	if !bytes.Equal(c.ServingSPKI, s.cert.RawSubjectPublicKeyInfo) {
		t.Errorf("ServingSPKI = %x, want the serving certificate's", c.ServingSPKI)
	}
}

func TestChallengeFromTLS_RefusesAnIncompleteInput(t *testing.T) {
	s := newSession(t, tls.VersionTLS13, nil)
	nonce := sequence(0, 32)
	for name, tc := range map[string]struct {
		state *tls.ConnectionState
		cert  *x509.Certificate
		nonce []byte
		want  error
	}{
		"no session":             {nil, s.cert, nonce, ErrSessionNotBound},
		"handshake not complete": {&tls.ConnectionState{}, s.cert, nonce, ErrSessionNotBound},
		"no certificate":         {&s.server, nil, nonce, ErrSessionNotBound},
		"unparsed certificate":   {&s.server, &x509.Certificate{}, nonce, ErrSessionNotBound},
		"no nonce":               {&s.server, s.cert, nil, errInvalidInput},
	} {
		if c, err := ChallengeFromTLS(tc.state, tc.cert, tc.nonce, nil); !errors.Is(err, tc.want) || c.ServingSPKI != nil {
			t.Errorf("%s: challenge %+v, err = %v, want %v", name, c, err, tc.want)
		}
	}
}

// crypto/tls exports nothing from a connection that may renegotiate.
func TestExporterValue_RefusesASessionThatExportsNothing(t *testing.T) {
	s := newSession(t, tls.VersionTLS12, func(c *tls.Config) { c.Renegotiation = tls.RenegotiateOnceAsClient })
	if v, err := ExporterValue(&s.client); !errors.Is(err, ErrSessionNotBound) || v != nil {
		t.Errorf("ExporterValue = %x, %v, want ErrSessionNotBound", v, err)
	}
	if c, err := ChallengeFromTLS(&s.client, s.cert, sequence(0, 32), sequence(0, ExporterLength)); !errors.Is(err, ErrSessionNotBound) || c.ServingSPKI != nil {
		t.Errorf("ChallengeFromTLS = %+v, %v, want ErrSessionNotBound", c, err)
	}
}

func TestExporterValue_RefusesASessionNotEstablished(t *testing.T) {
	for name, state := range map[string]*tls.ConnectionState{"nil": nil, "handshake not complete": {}} {
		if v, err := ExporterValue(state); !errors.Is(err, ErrSessionNotBound) || v != nil {
			t.Errorf("%s: ExporterValue = %x, %v, want ErrSessionNotBound", name, v, err)
		}
	}
}

func TestServingSPKI_RefusesASessionWithoutAServingCertificate(t *testing.T) {
	s := newSession(t, tls.VersionTLS13, nil)
	for name, state := range map[string]*tls.ConnectionState{
		"nil":                    nil,
		"handshake not complete": {PeerCertificates: []*x509.Certificate{s.cert}},
		// The server's end: the client presented no certificate.
		"no peer certificate": &s.server,
	} {
		if spki, err := ServingSPKI(state); !errors.Is(err, ErrSessionNotBound) || spki != nil {
			t.Errorf("%s: ServingSPKI = %x, %v, want ErrSessionNotBound", name, spki, err)
		}
	}
}
