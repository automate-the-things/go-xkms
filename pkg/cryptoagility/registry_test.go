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

package cryptoagility

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestRegistryMap_RoundTrip(t *testing.T) {
	entries := RegistryEntries()
	if len(entries) == 0 {
		t.Fatal("empty registry mapping table")
	}
	type fwd struct {
		r Registry
		k Kind
		n Name
	}
	type rev struct {
		r Registry
		k Kind
		v string
	}
	seenName := map[fwd]bool{}
	seenValue := map[rev]bool{}
	registries := map[Registry]bool{}
	for _, e := range entries {
		registries[e.Registry] = true
		if _, err := Lookup(e.Kind, e.Name); err != nil {
			t.Errorf("%s %s entry names %q outside the identifier table: %v", e.Registry, e.Kind, e.Name, err)
		}
		if e.Value == "" {
			t.Errorf("%s %s %q has an empty value", e.Registry, e.Kind, e.Name)
		}
		if seenName[fwd{e.Registry, e.Kind, e.Name}] {
			t.Errorf("%s %s %q mapped twice", e.Registry, e.Kind, e.Name)
		}
		// The AKP key type is the one value several names share.
		akp := e.Kind == KindKeyAlgorithm &&
			(e.Registry == RegistryJOSE && e.Value == "AKP" || e.Registry == RegistryCOSE && e.Value == "7")
		if seenValue[rev{e.Registry, e.Kind, e.Value}] && !akp {
			t.Errorf("%s %s value %q mapped twice", e.Registry, e.Kind, e.Value)
		}
		seenName[fwd{e.Registry, e.Kind, e.Name}] = true
		seenValue[rev{e.Registry, e.Kind, e.Value}] = true

		v, err := ToRegistry(e.Registry, e.Kind, e.Name)
		if err != nil || v != e.Value {
			t.Errorf("ToRegistry(%s, %s, %q) = %q, %v; want %q", e.Registry, e.Kind, e.Name, v, err, e.Value)
		}
		if akp {
			continue // TestRegistry_AKPKeyType
		}
		n, err := FromRegistry(e.Registry, e.Kind, e.Value)
		if err != nil || n != e.Name {
			t.Errorf("FromRegistry(%s, %s, %q) = %q, %v; want %q", e.Registry, e.Kind, e.Value, n, err, e.Name)
		}
	}
	for _, r := range []Registry{RegistryJOSE, RegistryCOSE, RegistryX509, RegistryTLS, RegistryTPM, RegistryLUKS2} {
		if !registries[r] {
			t.Errorf("registry %s has no entry", r)
		}
	}
}

func TestRegistryMap_KnownValues(t *testing.T) {
	for _, tc := range []struct {
		r     Registry
		k     Kind
		n     Name
		value string
	}{
		{RegistryJOSE, KindSignature, Name(types.SigECDSAWithSHA384), "ES384"},
		{RegistryJOSE, KindSignature, Name(types.SigSHA256WithRSAPSS), "PS256"},
		{RegistryJOSE, KindAEAD, Name(types.AEADAES256GCM), "A256GCM"},
		{RegistryCOSE, KindSignature, Name(types.SigECDSAWithSHA256), "-7"},
		{RegistryCOSE, KindSignature, Name(types.SigEd25519), "-8"},
		{RegistryCOSE, KindSignature, Name(types.QuantumAlgorithmMLDSA65), "-49"},
		{RegistryCOSE, KindAEAD, Name(types.AEADChaCha20Poly1305), "24"},
		{RegistryX509, KindSignature, Name(types.QuantumAlgorithmMLDSA65), "2.16.840.1.101.3.4.3.18"},
		{RegistryX509, KindSignature, Name(types.SigECDSAWithSHA384), "1.2.840.10045.4.3.3"},
		{RegistryX509, KindCurve, Name(types.CurveP384), "1.3.132.0.34"},
		{RegistryTLS, KindSignature, Name(types.SigECDSAWithSHA256), "0x0403"},
		{RegistryTLS, KindCurve, Name(types.CurveX25519), "0x001D"},
		{RegistryTPM, KindHash, Name(types.HashSHA256), "0x000B"},
		{RegistryTPM, KindCurve, Name(types.CurveP256), "0x0003"},
		{RegistryLUKS2, KindHash, Name(types.HashSHA512), "sha512"},
	} {
		v, err := ToRegistry(tc.r, tc.k, tc.n)
		if err != nil || v != tc.value {
			t.Errorf("ToRegistry(%s, %s, %q) = %q, %v; want %q", tc.r, tc.k, tc.n, v, err, tc.value)
		}
	}
}

func TestRegistryMap_UnknownRefused(t *testing.T) {
	for _, tc := range []struct {
		r Registry
		k Kind
		n Name
	}{
		{RegistryJOSE, KindSignature, "ECDSA-SHA1"},
		{RegistryJOSE, KindSignature, "ecdsa-sha384"},
		{RegistryJOSE, KindHash, Name(types.HashSHA256)},
		{RegistryLUKS2, KindSignature, Name(types.SigEd25519)},
		{Registry("PGP"), KindHash, Name(types.HashSHA256)},
	} {
		if _, err := ToRegistry(tc.r, tc.k, tc.n); !errors.Is(err, ErrNoRegistryMapping) {
			t.Errorf("ToRegistry(%s, %s, %q) err = %v, want ErrNoRegistryMapping", tc.r, tc.k, tc.n, err)
		}
	}
	for _, tc := range []struct {
		r Registry
		k Kind
		v string
	}{
		{RegistryJOSE, KindSignature, "es384"},
		{RegistryJOSE, KindSignature, "none"},
		{RegistryCOSE, KindSignature, "-7 "},
		{RegistryTPM, KindHash, "0x000b"},
		{RegistryLUKS2, KindHash, "SHA512"},
		{RegistryCOSE, KindAEAD, "-7"},
	} {
		if _, err := FromRegistry(tc.r, tc.k, tc.v); !errors.Is(err, ErrNoRegistryMapping) {
			t.Errorf("FromRegistry(%s, %s, %q) err = %v, want ErrNoRegistryMapping", tc.r, tc.k, tc.v, err)
		}
	}
}

// tlsGroups are the key-exchange groups with the standard library's own
// constants.
var tlsGroups = map[Name]tls.CurveID{
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"MLKEM1024":          tls.MLKEM1024,
	"X25519":             tls.X25519,
	"P-256":              tls.CurveP256,
	"P-384":              tls.CurveP384,
	"P-521":              tls.CurveP521,
}

// TestRegistry_TLSGroups: each key-exchange group maps to the code point
// crypto/tls gives it and back.
func TestRegistry_TLSGroups(t *testing.T) {
	for name, id := range tlsGroups {
		want := fmt.Sprintf("0x%04X", uint16(id))
		v, err := ToRegistry(RegistryTLS, KindKeyExchangeGroup, name)
		if err != nil || v != want {
			t.Errorf("ToRegistry(TLS, %q) = %q, %v; want crypto/tls's %q", name, v, err, want)
		}
		n, err := FromRegistry(RegistryTLS, KindKeyExchangeGroup, want)
		if err != nil || n != name {
			t.Errorf("FromRegistry(TLS, %q) = %q, %v; want %q", want, n, err, name)
		}
	}
	for _, id := range Identifiers() {
		if _, ok := tlsGroups[id.Name]; id.Kind == KindKeyExchangeGroup && !ok {
			t.Errorf("group %q has no crypto/tls constant in this test", id.Name)
		}
	}
	// The code point of MLKEM1024 is also the ML-KEM-1024 key algorithm's:
	// the kind keeps the two names apart.
	if n, err := FromRegistry(RegistryTLS, KindKeyAlgorithm, "0x0202"); err != nil || n != Name(types.QuantumAlgorithmMLKEM1024) {
		t.Errorf("FromRegistry(TLS, key-algorithm, 0x0202) = %q, %v; want ML-KEM-1024", n, err)
	}
}

// TestRegistry_TLSGroupsOffered holds OutsideFIPSModule of each group to
// what crypto/tls does in the mode the process runs in: a handshake limited
// to the group completes with it, unless the mode is FIPS 140 and the group
// is marked.
func TestRegistry_TLSGroupsOffered(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}

	for name, group := range tlsGroups {
		t.Run(string(name), func(t *testing.T) {
			id, err := Lookup(KindKeyExchangeGroup, name)
			if err != nil {
				t.Fatal(err)
			}
			serverEnd, clientEnd := net.Pipe()
			server := tls.Server(serverEnd, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS13, CurvePreferences: []tls.CurveID{group},
			})
			client := tls.Client(clientEnd, &tls.Config{
				RootCAs: roots, ServerName: "localhost",
				MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group},
			})
			deadline := time.Now().Add(30 * time.Second)
			_ = serverEnd.SetDeadline(deadline)
			_ = clientEnd.SetDeadline(deadline)
			done := make(chan error, 1)
			go func() {
				err := server.Handshake()
				_ = serverEnd.Close()
				done <- err
			}()
			err = client.Handshake()
			used := client.ConnectionState().CurveID
			_ = clientEnd.Close()
			serverErr := <-done
			offered := err == nil && used == group
			if want := !id.OutsideFIPSModule || !fips140.Enabled(); offered != want {
				t.Errorf("crypto/tls offers %s = %v, want %v (client: %v, server: %v)", name, offered, want, err, serverErr)
			}
		})
	}
}

// TestRegistry_AKPKeyType: the three ML-DSA names map to the one AKP key
// type of JOSE and COSE. The key type alone names no algorithm, so the
// reverse lookup refuses it and the key's "alg" gives the name back.
func TestRegistry_AKPKeyType(t *testing.T) {
	for _, tc := range []struct {
		r   Registry
		kty string
	}{
		{RegistryJOSE, "AKP"},
		{RegistryCOSE, "7"},
	} {
		for _, name := range []Name{
			Name(types.QuantumAlgorithmMLDSA44),
			Name(types.QuantumAlgorithmMLDSA65),
			Name(types.QuantumAlgorithmMLDSA87),
		} {
			kty, err := ToRegistry(tc.r, KindKeyAlgorithm, name)
			if err != nil || kty != tc.kty {
				t.Errorf("ToRegistry(%s, %s, %q) = %q, %v; want %q", tc.r, KindKeyAlgorithm, name, kty, err, tc.kty)
			}
			alg, err := ToRegistry(tc.r, KindSignature, name)
			if err != nil {
				t.Errorf("ToRegistry(%s, %s, %q): %v", tc.r, KindSignature, name, err)
				continue
			}
			back, err := FromRegistry(tc.r, KindSignature, alg)
			if err != nil || back != name {
				t.Errorf("FromRegistry(%s, %s, %q) = %q, %v; want %q", tc.r, KindSignature, alg, back, err, name)
			}
		}
		if n, err := FromRegistry(tc.r, KindKeyAlgorithm, tc.kty); !errors.Is(err, ErrNoRegistryMapping) {
			t.Errorf("FromRegistry(%s, %s, %q) = %q, %v; want ErrNoRegistryMapping", tc.r, KindKeyAlgorithm, tc.kty, n, err)
		}
	}
}
