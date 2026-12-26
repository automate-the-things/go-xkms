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
	"os"
	"os/exec"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

// fipsOnlyChildEnv marks the re-executed test binary that runs the round
// trip under GODEBUG=fips140=only.
const fipsOnlyChildEnv = "GO_XKMS_JWE_FIPS140_ONLY_CHILD"

var ecdhesAlgs = []string{"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"}

var gcmEncs = []string{"A128GCM", "A192GCM", "A256GCM"}

var ecdhesCurves = []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()}

// ecdhesRoundTrip encrypts and decrypts with every ECDH-ES key-management
// algorithm, GCM content encryption and NIST curve, with and without a kid
// header, and fails the test on any error.
func ecdhesRoundTrip(t *testing.T) {
	t.Helper()
	plaintext := []byte("wrapped key material")
	for _, curve := range ecdhesCurves {
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		for _, alg := range ecdhesAlgs {
			for _, enc := range gcmEncs {
				name := curve.Params().Name + "/" + alg + "/" + enc
				enc1, err := NewEncrypter(alg, enc, &priv.PublicKey)
				require.NoError(t, err, name)

				compact, err := enc1.Encrypt(plaintext)
				require.NoError(t, err, name)
				got, err := NewDecrypter().Decrypt(compact, priv)
				require.NoError(t, err, name)
				require.Equal(t, plaintext, got, name)

				compact, err = enc1.EncryptWithHeader(plaintext, map[string]interface{}{"kid": "k-1", "cty": "key"})
				require.NoError(t, err, name)
				kid, err := ExtractKID(compact)
				require.NoError(t, err, name)
				require.Equal(t, "k-1", kid, name)
				got, err = NewDecrypter().Decrypt(compact, priv)
				require.NoError(t, err, name)
				require.Equal(t, plaintext, got, name)
			}
		}
	}
}

// TestECDHESRoundTripFIPS140Only is go-xkms #2939 (go-quicbaas #3059): the
// ECDH-ES JWE round trip must succeed in a process running under
// GODEBUG=fips140=only, where cipher.NewGCM (arbitrary IVs) is refused.
// GODEBUG fips140 is fixed at process start, so the test re-executes its own
// binary with the setting unless it already runs under it.
func TestECDHESRoundTripFIPS140Only(t *testing.T) {
	if fips140.Enforced() {
		ecdhesRoundTrip(t)
		return
	}
	if os.Getenv(fipsOnlyChildEnv) == "1" {
		t.Fatal("child process is not running under GODEBUG=fips140=only")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestECDHESRoundTripFIPS140Only$", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsOnlyChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "round trip under GODEBUG=fips140=only failed:\n%s", out)
}

// TestECDHESInteropWithGoJose checks the JWE wire format both ways against
// go-jose: what this package encrypts go-jose decrypts, and what go-jose
// encrypts this package decrypts.
func TestECDHESInteropWithGoJose(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("go-jose content encryption uses cipher.NewGCM, refused under GODEBUG=fips140=only")
	}
	plaintext := []byte("interop payload")
	for _, curve := range ecdhesCurves {
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		for _, alg := range ecdhesAlgs {
			for _, enc := range gcmEncs {
				name := curve.Params().Name + "/" + alg + "/" + enc

				ours, err := NewEncrypter(alg, enc, &priv.PublicKey)
				require.NoError(t, err, name)
				compact, err := ours.EncryptWithHeader(plaintext, map[string]interface{}{"kid": "k-2"})
				require.NoError(t, err, name)
				parsed, err := jose.ParseEncryptedCompact(compact,
					[]jose.KeyAlgorithm{jose.KeyAlgorithm(alg)},
					[]jose.ContentEncryption{jose.ContentEncryption(enc)})
				require.NoError(t, err, name)
				require.Equal(t, "k-2", parsed.Header.KeyID, name)
				got, err := parsed.Decrypt(priv)
				require.NoError(t, err, name)
				require.Equal(t, plaintext, got, name)

				theirs, err := jose.NewEncrypter(jose.ContentEncryption(enc),
					jose.Recipient{Algorithm: jose.KeyAlgorithm(alg), Key: &priv.PublicKey}, nil)
				require.NoError(t, err, name)
				obj, err := theirs.Encrypt(plaintext)
				require.NoError(t, err, name)
				compact, err = obj.CompactSerialize()
				require.NoError(t, err, name)
				got, err = NewDecrypter().Decrypt(compact, priv)
				require.NoError(t, err, name)
				require.Equal(t, plaintext, got, name)
			}
		}
	}
}
