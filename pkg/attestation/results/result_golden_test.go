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

package results

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// updateResultGolden regenerates the attestation-result golden fixture. The
// signed attestation result (an ar+jwt compact JWS per layer) is a wire
// format (SPEC row public-surface-stability). Before the version 1
// release-candidate freeze it may change: regenerate with -update.
var updateResultGolden = flag.Bool("update", false,
	"regenerate the attestation-result golden fixture under testdata/wire-format")

const resultGoldenPath = "testdata/wire-format/attestation-result-v1.json"

// resultGolden is the fixture: the JSON payload of each layer's result and
// the compact JWS that carries it, hardware first, signed by the fixed
// Ed25519 key goldenResultKey (Ed25519 signatures are deterministic, so the
// token bytes are fixed too). Each token is stored as its three parts, so
// no line of the fixture holds a whole compact JWS; compact joins them.
type resultGolden struct {
	Payloads []json.RawMessage `json:"payloads"`
	Tokens   []goldenToken     `json:"tokens"`
}

// goldenToken is one compact JWS split at its two dots.
type goldenToken struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// splitGoldenToken splits a compact JWS into its three parts.
func splitGoldenToken(t *testing.T, token string) goldenToken {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want a compact JWS", len(parts))
	}
	return goldenToken{Protected: parts[0], Payload: parts[1], Signature: parts[2]}
}

// compact joins the token's parts with "." into the compact JWS.
func (g goldenToken) compact() string {
	return g.Protected + "." + g.Payload + "." + g.Signature
}

// goldenResultKey is the fixed issuer key of the fixture.
func goldenResultKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// goldenResults issues the fixture's results: the TPM appraisal of
// tpmAppraisal by a fixed issuer and clock, each result ID fixed.
func goldenResults(t *testing.T) resultGolden {
	t.Helper()
	key := goldenResultKey()
	iss, err := NewIssuer("xkms-verifier", key, eddsa, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := iss.Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	var g resultGolden
	for n := range rs {
		rs[n].ID = fmt.Sprintf("%032x", n+1)
		payload, err := json.Marshal(rs[n])
		if err != nil {
			t.Fatal(err)
		}
		token, err := signToken(key, iss.alg, payload)
		if err != nil {
			t.Fatal(err)
		}
		g.Payloads = append(g.Payloads, payload)
		g.Tokens = append(g.Tokens, splitGoldenToken(t, token))
	}
	return g
}

func readResultGolden(t *testing.T) resultGolden {
	t.Helper()
	b, err := os.ReadFile(resultGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", resultGoldenPath, err)
	}
	var g resultGolden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatalf("decode golden %s: %v", resultGoldenPath, err)
	}
	return g
}

func compactJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatalf("compact: %v", err)
	}
	return buf.Bytes()
}

// TestResultGolden_IssuerWritesTheGoldenResults pins the result payload and
// the signed token of each layer.
func TestResultGolden_IssuerWritesTheGoldenResults(t *testing.T) {
	got := goldenResults(t)
	if *updateResultGolden {
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(resultGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(resultGoldenPath, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := readResultGolden(t)
	if len(got.Payloads) != len(want.Payloads) || len(got.Tokens) != len(want.Tokens) {
		t.Fatalf("issued %d results, the golden holds %d; "+
			"before the release-candidate freeze regenerate with -update", len(got.Payloads), len(want.Payloads))
	}
	for n := range want.Payloads {
		if g, w := compactJSON(t, got.Payloads[n]), compactJSON(t, want.Payloads[n]); !bytes.Equal(g, w) {
			t.Errorf("result %d payload changed:\n got  %s\n want %s\n"+
				"before the release-candidate freeze regenerate with -update", n, g, w)
		}
		if g, w := got.Tokens[n].compact(), want.Tokens[n].compact(); g != w {
			t.Errorf("result %d token changed:\n got  %s\n want %s\n"+
				"before the release-candidate freeze regenerate with -update", n, g, w)
		}
	}
}

// TestResultGolden_VerifiesTheGoldenTokens verifies the committed tokens
// with the current code, by the key's kid, and checks each field.
func TestResultGolden_VerifiesTheGoldenTokens(t *testing.T) {
	g := readResultGolden(t)
	if len(g.Tokens) != 2 {
		t.Fatalf("golden holds %d tokens, want hardware and boot", len(g.Tokens))
	}
	pub := goldenResultKey().Public()
	wantLayers := []Layer{LayerHardware, LayerBoot}
	wantVectors := []TrustVector{
		{Hardware: ValueAffirming, InstanceIdentity: ValueAffirming},
		{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Configuration: ValueAffirming},
	}
	for n, parts := range g.Tokens {
		r, err := VerifyWithKeys(parts.compact(), []crypto.PublicKey{pub}, eddsa, fixedAt)
		if err != nil {
			t.Fatalf("verify golden token %d: %v", n, err)
		}
		if r.ID != fmt.Sprintf("%032x", n+1) || r.Issuer != "xkms-verifier" || r.Tenant != "acme" ||
			r.IssuedAt != fixedAt.Unix() || r.ExpiresAt != fixedAt.Add(DefaultLifetime).Unix() ||
			!r.AppraisedAt.Equal(fixedAt) {
			t.Errorf("token %d envelope = %+v", n, r)
		}
		if r.Layer != wantLayers[n] || r.Class != ClassTPM2 || r.Status != TierAffirming || r.TrustVector != wantVectors[n] {
			t.Errorf("token %d = layer %s class %s status %s vector %+v", n, r.Layer, r.Class, r.Status, r.TrustVector)
		}
	}
	boot, err := VerifyWithKeys(g.Tokens[1].compact(), []crypto.PublicKey{pub}, eddsa, fixedAt)
	if err != nil {
		t.Fatal(err)
	}
	b := boot.Basis
	if b.ReferenceValues != "golden" || b.ManifestID != "manifest-1" || b.Signer != "rv-ca" ||
		b.BaselineSource != appraisal.BaselineSourceSigned || len(b.Checks) != 2 {
		t.Errorf("boot basis = %+v", b)
	}
}

// TestResultGolden_RefusesAnAlteredGoldenToken shows the fixture check is
// live: a golden token with one payload byte changed does not verify.
func TestResultGolden_RefusesAnAlteredGoldenToken(t *testing.T) {
	g := readResultGolden(t)
	if len(g.Tokens) == 0 {
		t.Fatal("golden holds no token")
	}
	tok := []byte(g.Tokens[0].compact())
	dot := bytes.IndexByte(tok, '.')
	if dot < 0 || dot+2 >= len(tok) {
		t.Fatalf("golden token is not a compact JWS: %s", tok)
	}
	if tok[dot+2] == 'A' {
		tok[dot+2] = 'B'
	} else {
		tok[dot+2] = 'A'
	}
	_, err := VerifyWithKeys(string(tok), []crypto.PublicKey{goldenResultKey().Public()}, eddsa, fixedAt)
	if !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("altered token: err = %v, want ErrInvalidResult", err)
	}
}
