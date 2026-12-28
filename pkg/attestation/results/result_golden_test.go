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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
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
// the compact JWS that carries it, as IssueResults returns them for the
// TPM appraisal (hardware, then boot), then the Android appraisal
// (hardware, with its boot state and a failed check's reason) and then the
// TPM appraisal with a provider document (hardware, boot, node), signed by
// the fixed Ed25519 key goldenResultKey (Ed25519 signatures are deterministic, so the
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

// goldenIDStream is the fixed stream the fixture's issuer draws result IDs
// from: byte n is n+1, so result k's ID is bytes 16k+1 .. 16k+16.
func goldenIDStream() []byte {
	b := make([]byte, 16*8)
	for n := range b {
		b[n] = byte(n + 1)
	}
	return b
}

// goldenResultID is the ID the production encoding gives result k of the
// fixture.
func goldenResultID(k int) string {
	return hex.EncodeToString(goldenIDStream()[16*k : 16*(k+1)])
}

// androidReason is the failed check's reason the Android fixture carries.
const androidReason = "attestation chain does not end at a trusted root"

// androidAppraisal is an Android key attestation whose chain is forged,
// with the device's verified boot state.
func androidAppraisal() *appraisal.AttestationResult {
	return &appraisal.AttestationResult{
		Checks: []appraisal.AppraisalCheck{{
			Name: appraisal.AppraisalCheckAndroidKey, Outcome: appraisal.AppraisalForged, Reason: androidReason,
		}},
		TrustAnchor: "google-root",
		BootState:   "Verified",
		AppraisedAt: fixedAt,
	}
}

// goldenIssuer is the fixture's issuer: the fixed key and clock, its
// result IDs drawn from goldenIDStream.
func goldenIssuer(t *testing.T) *Issuer {
	t.Helper()
	iss, err := NewIssuer("xkms-verifier", goldenResultKey(), eddsa, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	iss.random = bytes.NewReader(goldenIDStream())
	return iss
}

// tokenPayload decodes the JWS payload of a compact token.
func tokenPayload(t *testing.T, token string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(splitGoldenToken(t, token).Payload)
	if err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	return b
}

// goldenResults issues the fixture's results through IssueResults, the
// path appraisal takes: the TPM appraisal's tokens, then the Android
// appraisal's, then those of the TPM appraisal with a provider document,
// each with the JSON payload it carries.
func goldenResults(t *testing.T) resultGolden {
	t.Helper()
	iss := goldenIssuer(t)
	var g resultGolden
	for _, ar := range []*appraisal.AttestationResult{tpmAppraisal(), androidAppraisal(), placedAppraisal(verifiedPlacement())} {
		tokens, err := iss.IssueResults("acme", ar)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range tokens {
			g.Payloads = append(g.Payloads, tokenPayload(t, token))
			g.Tokens = append(g.Tokens, splitGoldenToken(t, token))
		}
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

// TestResultGolden_IssuerWritesTheGoldenResults pins the tokens IssueResults
// returns, and the payload each carries, byte for byte.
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
			"before the release-candidate freeze regenerate with -update", len(got.Tokens), len(want.Tokens))
	}
	for n := range want.Tokens {
		if g, w := compactJSON(t, got.Payloads[n]), compactJSON(t, want.Payloads[n]); !bytes.Equal(g, w) {
			t.Errorf("result %d payload changed:\n got  %s\n want %s\n"+
				"before the release-candidate freeze regenerate with -update", n, g, w)
		}
		if g, w := got.Tokens[n].compact(), want.Tokens[n].compact(); g != w {
			t.Errorf("result %d token changed:\n got  %s\n want %s\n"+
				"before the release-candidate freeze regenerate with -update", n, g, w)
		}
		// The stored payload is the one the stored token carries.
		if g, w := compactJSON(t, tokenPayload(t, want.Tokens[n].compact())), compactJSON(t, want.Payloads[n]); !bytes.Equal(g, w) {
			t.Errorf("golden result %d: payload is not the one its token carries", n)
		}
	}
}

// TestResultGolden_IDsComeFromTheIssuersSource shows the fixture's IDs are
// the issuer's own encoding of its random source, so a change to that
// encoding changes the golden tokens.
func TestResultGolden_IDsComeFromTheIssuersSource(t *testing.T) {
	rs, err := goldenIssuer(t).Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	// One appraisal draws one identifier; each layer's result is
	// <appraisal identifier>.<layer>.
	want := []string{goldenResultID(0) + ".hardware", goldenResultID(0) + ".boot"}
	if len(rs) != len(want) {
		t.Fatalf("issued %d results, want %d", len(rs), len(want))
	}
	for n, r := range rs {
		if r.ID != want[n] {
			t.Errorf("result %d ID = %q, want %q", n, r.ID, want[n])
		}
	}
}

// TestResultGolden_VerifiesTheGoldenTokens verifies the committed tokens
// with the current code, by the key's kid, and checks each field.
func TestResultGolden_VerifiesTheGoldenTokens(t *testing.T) {
	g := readResultGolden(t)
	if len(g.Tokens) != 6 {
		t.Fatalf("golden holds %d tokens, want TPM hardware and boot, Android hardware, "+
			"placed TPM hardware, boot and node", len(g.Tokens))
	}
	pub := goldenResultKey().Public()
	wantLayers := []Layer{LayerHardware, LayerBoot, LayerHardware, LayerHardware, LayerBoot, LayerNode}
	// The TPM appraisal draws the first identifier, the Android one the
	// second and the placed TPM one the third; each result is <appraisal identifier>.<layer>.
	wantIDs := []string{goldenResultID(0) + ".hardware", goldenResultID(0) + ".boot", goldenResultID(1) + ".hardware",
		goldenResultID(2) + ".hardware", goldenResultID(2) + ".boot", goldenResultID(2) + ".node"}
	wantClasses := []string{ClassTPM2, ClassTPM2, ClassAndroidKeyAttestation, ClassTPM2, ClassTPM2, ClassProviderDocument}
	wantStatus := []Tier{TierAffirming, TierAffirming, TierContraindicated, TierAffirming, TierAffirming, TierNone}
	wantVectors := []TrustVector{
		{Hardware: ValueAffirming, InstanceIdentity: ValueAffirming},
		{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Configuration: ValueAffirming},
		{Hardware: ValueContraindicated, InstanceIdentity: ValueContraindicated},
		{Hardware: ValueAffirming, InstanceIdentity: ValueAffirming},
		{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Configuration: ValueAffirming},
		{},
	}
	rs := make([]*Result, len(g.Tokens))
	for n, parts := range g.Tokens {
		r, err := VerifyWithKeys(parts.compact(), []crypto.PublicKey{pub}, eddsa, fixedAt)
		if err != nil {
			t.Fatalf("verify golden token %d: %v", n, err)
		}
		rs[n] = r
		if r.ID != wantIDs[n] || r.Issuer != "xkms-verifier" || r.Tenant != "acme" ||
			r.IssuedAt != fixedAt.Unix() || r.ExpiresAt != fixedAt.Add(DefaultLifetime).Unix() ||
			!r.AppraisedAt.Equal(fixedAt) {
			t.Errorf("token %d envelope = %+v", n, r)
		}
		if r.Layer != wantLayers[n] || r.Class != wantClasses[n] || r.Status != wantStatus[n] || r.TrustVector != wantVectors[n] {
			t.Errorf("token %d = layer %s class %s status %s vector %+v", n, r.Layer, r.Class, r.Status, r.TrustVector)
		}
	}
	// The expected TPM bases come from the appraisal the tokens were issued
	// from: the hardware result rests on the AK certificate, the boot result
	// on the quote and the baseline (the skipped event log is no basis).
	tpm := tpmAppraisal()
	h := rs[0].Basis
	if h.TrustAnchor != tpm.TrustAnchor {
		t.Errorf("hardware trust anchor = %q, want %q", h.TrustAnchor, tpm.TrustAnchor)
	}
	requireBasisChecks(t, "hardware", h.Checks, tpm, appraisal.AppraisalCheckAKCertificate)
	b := rs[1].Basis
	requireBasisChecks(t, "boot", b.Checks, tpm, appraisal.AppraisalCheckQuote, appraisal.AppraisalCheckBaseline)
	if b.ReferenceValues != "golden" || b.ManifestID != "manifest-1" || b.Signer != "rv-ca" ||
		b.BaselineSource != appraisal.BaselineSourceSigned {
		t.Errorf("boot basis = %+v", b)
	}
	// The Android result carries the device's boot state and the failed
	// check's reason: renaming either JSON field fails here.
	a := rs[2].Basis
	if a.BootState != "Verified" || a.TrustAnchor != "google-root" || len(a.Checks) != 1 {
		t.Fatalf("android basis = %+v", a)
	}
	if c := a.Checks[0]; c.Name != appraisal.AppraisalCheckAndroidKey ||
		c.Outcome != appraisal.AppraisalForged || c.Reason != androidReason {
		t.Errorf("android check = %+v", c)
	}
	// Only the node result carries the placement and its endorser.
	for n, r := range rs[:5] {
		if r.Placement != nil || r.Endorser != "" {
			t.Errorf("token %d (%s) carries placement %+v endorsed by %q", n, r.Layer, r.Placement, r.Endorser)
		}
	}
	if p := rs[5].Placement; p == nil || *p != *verifiedPlacement() || rs[5].Endorser != "gcp" {
		t.Errorf("node placement = %+v endorsed by %q", p, rs[5].Endorser)
	}
}

// requireBasisChecks fails unless got holds exactly the named checks of the
// appraisal in, in order, each with the outcome the appraisal gave it.
func requireBasisChecks(t *testing.T, layer string, got []appraisal.AppraisalCheck, in *appraisal.AttestationResult, names ...string) {
	t.Helper()
	if len(got) != len(names) {
		t.Errorf("%s basis has checks %+v, want %q", layer, got, names)
		return
	}
	for n, name := range names {
		i := slices.IndexFunc(in.Checks, func(c appraisal.AppraisalCheck) bool { return c.Name == name })
		if i < 0 {
			t.Fatalf("the fixture's appraisal has no check %q", name)
		}
		if got[n].Name != name || got[n].Outcome != in.Checks[i].Outcome {
			t.Errorf("%s check %d = %+v, want %s %s", layer, n, got[n], name, in.Checks[i].Outcome)
		}
	}
}

// alterTenant returns token with its payload's tenant claim changed to
// tenant and re-encoded, keeping the original protected header and
// signature.
func alterTenant(t *testing.T, token, tenant string) string {
	t.Helper()
	var claims map[string]any
	if err := json.Unmarshal(tokenPayload(t, token), &claims); err != nil {
		t.Fatal(err)
	}
	claims["tenant"] = tenant
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	parts := splitGoldenToken(t, token)
	parts.Payload = base64.RawURLEncoding.EncodeToString(payload)
	return parts.compact()
}

// TestResultGolden_RefusesAnAlteredGoldenToken shows the fixture check is
// live: a golden token whose tenant claim is changed to another valid
// value, under its original signature, does not verify. The same payload
// signed afresh does verify, so the refusal is the signature's and not a
// claim check's.
func TestResultGolden_RefusesAnAlteredGoldenToken(t *testing.T) {
	g := readResultGolden(t)
	if len(g.Tokens) == 0 {
		t.Fatal("golden holds no token")
	}
	key := goldenResultKey()
	keys := []crypto.PublicKey{key.Public()}
	altered := alterTenant(t, g.Tokens[0].compact(), "globex")

	resigned, err := signToken(key, "EdDSA", tokenPayload(t, altered))
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyWithKeys(resigned, keys, eddsa, fixedAt)
	if err != nil {
		t.Fatalf("altered payload signed afresh: %v, want it to pass every claim check", err)
	}
	if r.Tenant != "globex" {
		t.Fatalf("altered payload tenant = %q", r.Tenant)
	}

	if _, err := VerifyWithKeys(altered, keys, eddsa, fixedAt); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("altered token under the original signature: err = %v, want ErrInvalidResult", err)
	}
}
