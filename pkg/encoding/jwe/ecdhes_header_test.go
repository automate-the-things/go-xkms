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

package jwe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

// runFIPS140Only runs body in a process under GODEBUG=fips140=only: in this
// process when it already runs so, else in a re-executed test binary that
// runs only the calling top-level test.
func runFIPS140Only(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	if fips140.Enforced() {
		body(t)
		return
	}
	if os.Getenv(fipsOnlyChildEnv) == "1" {
		t.Fatal("child process is not running under GODEBUG=fips140=only")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsOnlyChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s under GODEBUG=fips140=only failed:\n%s", t.Name(), out)
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// partyInfoRoundTrip encrypts with apu and apv in the protected header and
// decrypts with this package, for every ECDH-ES algorithm and GCM enc.
func partyInfoRoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("party info payload")
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err, name)
			compact, err := e.EncryptWithHeader(plaintext, map[string]interface{}{
				"kid": "k-1", "apu": b64url("Alice"), "apv": b64url("Bob"),
			})
			require.NoError(t, err, name)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}
}

// TestECDHESPartyInfoFIPS140Only: the apu and apv written to the protected
// header are the ones the Concat KDF uses on encryption.
func TestECDHESPartyInfoFIPS140Only(t *testing.T) {
	runFIPS140Only(t, partyInfoRoundTrip)
}

func TestECDHESPartyInfo(t *testing.T) {
	partyInfoRoundTrip(t)
}

// TestECDHESPartyInfoInteropWithGoJose: go-jose derives the key from the
// advertised apu and apv, so it opens what this package seals with them.
func TestECDHESPartyInfoInteropWithGoJose(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("go-jose content encryption uses cipher.NewGCM, refused under GODEBUG=fips140=only")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("interop party info")
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err, name)
			compact, err := e.EncryptWithHeader(plaintext, map[string]interface{}{
				"apu": b64url("Alice"), "apv": b64url("Bob"),
			})
			require.NoError(t, err, name)
			parsed, err := jose.ParseEncryptedCompact(compact,
				[]jose.KeyAlgorithm{jose.KeyAlgorithm(alg)},
				[]jose.ContentEncryption{jose.ContentEncryption(enc)})
			require.NoError(t, err, name)
			got, err := parsed.Decrypt(priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}
}

// TestECDHESPartyInfoRefusesMalformed: an apu or apv that is not a
// base64url string is refused before any token is issued.
func TestECDHESPartyInfoRefusesMalformed(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	e, err := NewEncrypter("ECDH-ES", "A256GCM", &priv.PublicKey)
	require.NoError(t, err)
	for _, header := range []map[string]interface{}{
		{"apu": "not base64url!"},
		{"apv": "a+b/"},
		{"apu": 42},
		{"apv": []byte("Bob")},
	} {
		compact, err := e.EncryptWithHeader([]byte("x"), header)
		require.Error(t, err, "%v", header)
		require.Empty(t, compact, "%v", header)
	}
}
