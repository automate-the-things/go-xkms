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
	"crypto/rand"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// errRecordedFailNow stops checkJWE at a FailNow on recordTB.
var errRecordedFailNow = errors.New("FailNow")

// recordTB records whether checkJWE failed the test instead of failing the
// calling test.
type recordTB struct {
	failed bool
	msgs   []string
}

func (r *recordTB) Helper() {}

func (r *recordTB) Errorf(format string, args ...interface{}) {
	r.failed = true
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

func (r *recordTB) FailNow() {
	r.failed = true
	panic(errRecordedFailNow)
}

// runCheckJWE runs checkJWE on a recordTB and reports whether it failed the
// test and whether it told the caller to continue.
func runCheckJWE(enforced bool, alg, enc, jweString string, err error) (failed, ok bool, msgs []string) {
	rec := &recordTB{}
	func() {
		defer func() {
			if p := recover(); p != nil && p != errRecordedFailNow {
				panic(p)
			}
		}()
		_, ok = checkJWE(rec, enforced, alg, enc, jweString, err)
	}()
	return rec.failed, ok, rec.msgs
}

// TestCheckJWE_ErrorFailsUnlessFIPSRefusesTheCombination checks that an
// encrypt error is accepted only under FIPS 140-only, only for a
// combination FIPS 140-only refuses and only when it is that refusal
// (isFIPSRefusal): every ECDH-ES A*GCM combination this
// package supports there fails the test when its encryption fails.
// TestIsFIPSRefusal checks that only the module's own FIPS 140-only refusal,
// bare or wrapped, counts as the refusal; nil and unrelated errors do not.
func TestIsFIPSRefusal(t *testing.T) {
	refusal := errors.New("crypto/ecdh: use of X25519 is " + fipsModuleRefusal)
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("encryption failed"), false},
		{"refusal", refusal, true},
		{"wrapped refusal", fmt.Errorf("jwe: %w", refusal), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isFIPSRefusal(tt.err))
		})
	}
}

func TestCheckJWE_ErrorFailsUnlessFIPSRefusesTheCombination(t *testing.T) {
	encErr := errors.New("encryption failed")
	for _, alg := range ecdhesAlgs {
		for _, enc := range []string{"A128GCM", "A192GCM", "A256GCM"} {
			failed, ok, _ := runCheckJWE(true, alg, enc, "", encErr)
			require.True(t, failed, "%s/%s: an encryption error under FIPS 140-only must fail the test", alg, enc)
			require.False(t, ok, "%s/%s", alg, enc)
		}
	}

	failed, _, _ := runCheckJWE(true, "RSA-OAEP-256", "A256CBC-HS512", "", encErr)
	require.True(t, failed, "RSA-OAEP-256/A256CBC-HS512: an encryption error under FIPS 140-only must fail the test")

	refusal := fmt.Errorf("failed to encrypt: %w",
		errors.New("crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode"))
	for _, combo := range [][2]string{{"RSA-OAEP", "A256GCM"}, {"RSA-OAEP-256", "A128GCM"}, {"A128GCMKW", "A128CBC-HS256"}} {
		failed, ok, msgs := runCheckJWE(true, combo[0], combo[1], "", refusal)
		require.False(t, failed, "%s/%s: refusal under FIPS 140-only is expected: %v", combo[0], combo[1], msgs)
		require.False(t, ok, "%s/%s", combo[0], combo[1])

		// An unrelated error for a combination FIPS 140-only refuses is
		// not the refusal and fails the test.
		failed, ok, _ = runCheckJWE(true, combo[0], combo[1], "", encErr)
		require.True(t, failed, "%s/%s: an error other than the FIPS 140-only refusal must fail the test", combo[0], combo[1])
		require.False(t, ok, "%s/%s", combo[0], combo[1])
	}

	failed, ok, _ := runCheckJWE(false, "RSA-OAEP", "A256GCM", "", refusal)
	require.True(t, failed, "a refusal outside FIPS 140-only must fail the test")
	require.False(t, ok)

	failed, ok, _ = runCheckJWE(false, "RSA-OAEP", "A256GCM", "", encErr)
	require.True(t, failed, "an encryption error outside FIPS 140-only must fail the test")
	require.False(t, ok)
}

// TestCheckJWE_IssuedTokenMatchesDeclaredCombination checks that an issued
// token is accepted only for the combination the caller declared.
func TestCheckJWE_IssuedTokenMatchesDeclaredCombination(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	encrypter, err := NewEncrypter("ECDH-ES+A256KW", "A256GCM", &key.PublicKey)
	require.NoError(t, err)
	token, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	for _, enforced := range []bool{false, true} {
		failed, ok, msgs := runCheckJWE(enforced, "ECDH-ES+A256KW", "A256GCM", token, nil)
		require.False(t, failed, "enforced=%v: %v", enforced, msgs)
		require.True(t, ok, "enforced=%v", enforced)

		failed, _, _ = runCheckJWE(enforced, "RSA-OAEP-256", "A256CBC-HS512", token, nil)
		require.True(t, failed, "enforced=%v: a token for another combination than declared must fail the test", enforced)
	}
}
