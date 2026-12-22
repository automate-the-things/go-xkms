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
	"crypto/fips140"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// requireJWE runs a JWE encrypt operation for a test that needs the result
// to exercise further behavior (decryption, header extraction, and so on),
// and reports whether the caller can continue using it.
//
// Every content-encryption algorithm this package exposes (A128/192/256GCM,
// the *GCMKW key-management family), except A*GCM under ECDH-ES key
// management (ecdhes.go, #2939), goes through
// github.com/go-jose/go-jose/v4, which builds its GCM cipher.AEAD with
// cipher.NewGCM -- the arbitrary-IV constructor -- rather than
// cipher.NewGCMWithRandomNonce (symmetric.go); "RSA-OAEP" (as opposed to
// "RSA-OAEP-256") also resolves to a SHA-1 OAEP digest per RFC 7518 §4.4.
// Both are refused under GODEBUG=fips140=only. go-jose is a third-party
// dependency outside the Go Cryptographic Module boundary this repository
// does not own and cannot patch without an approved architecture change --
// see docs/fips/README.md "AEAD construction" and "Panics the stdlib raises
// instead of an error" -- so this asserts the refusal instead of skipping
// the test. A token issued under GODEBUG=fips140=only for one of those
// combinations (fipsRefused) fails the test: the refusal is enforced, not
// assumed. An encrypt error fails the test unless GODEBUG=fips140=only
// refuses the declared alg/enc combination and the error is that refusal
// (isFIPSRefusal), so an unrelated failure never passes for it, so a combination FIPS 140-only
// allows (ECDH-ES with A*GCM) never passes by failing; an issued token must
// carry the declared combination.
// fipsModuleRefusal is the text the Go Cryptographic Module puts in the
// error it returns for a non-approved algorithm under GODEBUG=fips140=only.
const fipsModuleRefusal = "not allowed in FIPS 140-only mode"

// isFIPSRefusal reports whether err is the module's refusal of a
// non-approved algorithm under GODEBUG=fips140=only, so an unrelated failure
// never passes for FIPS 140-only enforcement.
func isFIPSRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), fipsModuleRefusal)
}

func requireJWE(t *testing.T, alg, enc string, encrypt func() (string, error)) (string, bool) {
	t.Helper()
	jweString, err := encrypt()
	return checkJWE(t, fips140.Enforced(), alg, enc, jweString, err)
}

// jweTB is the part of *testing.T that checkJWE uses, so its decisions can
// be tested in either FIPS state from a single process.
type jweTB interface {
	require.TestingT
	Helper()
}

// checkJWE is requireJWE's decision on the result of one encrypt operation
// for the declared alg/enc combination, with the FIPS 140-only state passed
// in.
func checkJWE(t jweTB, enforced bool, alg, enc, jweString string, err error) (string, bool) {
	t.Helper()
	if err != nil {
		if enforced && fipsRefused(alg, enc) {
			require.True(t, isFIPSRefusal(err),
				"%s/%s JWE encryption under GODEBUG=fips140=only failed with %v, not the FIPS 140-only refusal", alg, enc, err)
			return "", false
		}
		require.NoError(t, err, "%s/%s JWE encryption (GODEBUG=fips140=only: %v)", alg, enc, enforced)
		return "", false
	}
	gotAlg, gotEnc, ok := issuedCombination(jweString)
	require.True(t, ok, "issued JWE has no readable header")
	require.Equal(t, alg+"/"+enc, gotAlg+"/"+gotEnc, "issued JWE is not for the declared combination")
	if enforced {
		require.False(t, fipsRefused(alg, enc),
			"%s/%s JWE encryption must be refused under GODEBUG=fips140=only", alg, enc)
	}
	return jweString, true
}

// issuedCombination returns the alg and enc of an issued JWE in the compact
// or the JSON serialization (RFC 7516 §7.1, §7.2). In the JSON
// serialization alg may sit in the shared or the per-recipient unprotected
// header instead of the protected one.
func issuedCombination(jweString string) (alg, enc string, ok bool) {
	if _, members, ok := protectedMembers(jweString); ok {
		alg, _ = stringMember(members, "alg")
		enc, _ = stringMember(members, "enc")
		return alg, enc, true
	}
	var obj struct {
		Protected   string                     `json:"protected"`
		Unprotected map[string]json.RawMessage `json:"unprotected"`
		Header      map[string]json.RawMessage `json:"header"`
		Recipients  []struct {
			Header map[string]json.RawMessage `json:"header"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal([]byte(jweString), &obj); err != nil {
		return "", "", false
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(obj.Protected)
	if err != nil {
		return "", "", false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &members); err != nil || members == nil {
		return "", "", false
	}
	headers := []map[string]json.RawMessage{members, obj.Unprotected, obj.Header}
	for _, r := range obj.Recipients {
		headers = append(headers, r.Header)
	}
	for _, h := range headers {
		if alg == "" {
			alg, _ = stringMember(h, "alg")
		}
		if enc == "" {
			enc, _ = stringMember(h, "enc")
		}
	}
	return alg, enc, true
}
