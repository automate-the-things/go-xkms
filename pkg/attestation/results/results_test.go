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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	es256   = cryptoagility.Name(types.SigECDSAWithSHA256)
	eddsa   = cryptoagility.Name(types.SigEd25519)
	fixedAt = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
)

func check(name string, outcome appraisal.AppraisalOutcome) appraisal.AppraisalCheck {
	return appraisal.AppraisalCheck{Name: name, Outcome: outcome}
}

// tpmAppraisal is a verified TPM quote appraisal against signed reference
// values, without an event log.
func tpmAppraisal() *appraisal.AttestationResult {
	return &appraisal.AttestationResult{
		Verified: true,
		Checks: []appraisal.AppraisalCheck{
			check(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalPass),
			check(appraisal.AppraisalCheckQuote, appraisal.AppraisalPass),
			check(appraisal.AppraisalCheckEventLog, appraisal.AppraisalSkipped),
			check(appraisal.AppraisalCheckBaseline, appraisal.AppraisalPass),
		},
		ReferenceValues: "golden",
		ManifestID:      "manifest-1",
		Signer:          "rv-ca",
		BaselineSource:  appraisal.BaselineSourceSigned,
		TrustAnchor:     "ak-ca",
		AppraisedAt:     fixedAt,
	}
}

func newIssuer(t *testing.T) (*Issuer, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := NewIssuer("xkms-verifier", key, es256, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	return iss, key
}

func TestValueTiers(t *testing.T) {
	cases := map[Value]Tier{
		-1: TierContraindicated, 0: TierNone, 1: TierNone, 2: TierAffirming, 31: TierAffirming,
		32: TierWarning, 95: TierWarning, 96: TierContraindicated, 127: TierContraindicated,
	}
	for v, want := range cases {
		if got := v.Tier(); got != want {
			t.Errorf("Value(%d).Tier() = %s, want %s", v, got, want)
		}
	}
	if s := (TrustVector{}).Status(); s != TierNone {
		t.Errorf("empty vector status = %s, want none", s)
	}
	if s := (TrustVector{Hardware: ValueAffirming, Executables: ValueWarning}).Status(); s != TierWarning {
		t.Errorf("status = %s, want the worst claim (warning)", s)
	}
}

func TestIssuer_PerLayerResultsCarryVectorClassAndBasis(t *testing.T) {
	iss, _ := newIssuer(t)
	rs, err := iss.Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[0].Layer != LayerHardware || rs[1].Layer != LayerBoot {
		t.Fatalf("layers = %+v, want hardware then boot", rs)
	}
	hw, boot := rs[0], rs[1]
	if hw.Class != ClassTPM2 || boot.Class != ClassTPM2 {
		t.Fatalf("classes = %q, %q; want %q", hw.Class, boot.Class, ClassTPM2)
	}
	if hw.TrustVector != (TrustVector{Hardware: ValueAffirming, InstanceIdentity: ValueAffirming}) || hw.Status != TierAffirming {
		t.Fatalf("hardware vector = %+v (%s)", hw.TrustVector, hw.Status)
	}
	if hw.Basis.TrustAnchor != "ak-ca" || len(hw.Basis.Checks) != 1 || hw.Basis.Checks[0].Name != appraisal.AppraisalCheckAKCertificate {
		t.Fatalf("hardware basis = %+v", hw.Basis)
	}
	want := TrustVector{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Configuration: ValueAffirming}
	if boot.TrustVector != want || boot.Status != TierAffirming {
		t.Fatalf("boot vector = %+v (%s), want %+v", boot.TrustVector, boot.Status, want)
	}
	b := boot.Basis
	if b.ReferenceValues != "golden" || b.ManifestID != "manifest-1" || b.Signer != "rv-ca" || b.BaselineSource != appraisal.BaselineSourceSigned {
		t.Fatalf("boot basis = %+v", b)
	}
	if len(b.Checks) != 2 {
		t.Fatalf("boot basis checks = %+v, want quote and baseline (the skipped event log left out)", b.Checks)
	}
	for _, r := range rs {
		if r.ID == "" || r.Issuer != "xkms-verifier" || r.Tenant != "acme" || !r.AppraisedAt.Equal(fixedAt) ||
			r.IssuedAt != fixedAt.Unix() || r.ExpiresAt != fixedAt.Add(DefaultLifetime).Unix() {
			t.Fatalf("result envelope = %+v", r)
		}
	}
	if rs[0].ID == rs[1].ID {
		t.Fatal("layers share a result ID")
	}
}

func TestIssuer_ForgedAndAbsentChecks(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := tpmAppraisal()
	ar.Checks[1].Outcome = appraisal.AppraisalForged // quote
	ar.Checks[3].Outcome = appraisal.AppraisalAbsent // baseline
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	boot := rs[1]
	if boot.TrustVector.InstanceIdentity != ValueContraindicated || boot.TrustVector.Configuration != ValueWarning ||
		boot.Status != TierContraindicated {
		t.Fatalf("boot = %+v (%s), want a forged quote contraindicated and an absent baseline warning", boot.TrustVector, boot.Status)
	}
	if rs[0].Status != TierAffirming {
		t.Fatalf("hardware status = %s, want its own layer's verdict (affirming)", rs[0].Status)
	}
}

// TestIssuer_LaunchLogJudgedInBootLayer: a launch-log check is part of the
// boot layer's basis and a forged launch log contraindicates its
// executables, so a signed result never omits it.
func TestIssuer_LaunchLogJudgedInBootLayer(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := tpmAppraisal()
	ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckLaunchLog, appraisal.AppraisalForged))
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[1].Layer != LayerBoot {
		t.Fatalf("results = %+v, want hardware and boot layers", rs)
	}
	boot := rs[1]
	found := false
	for _, c := range boot.Basis.Checks {
		if c.Name == appraisal.AppraisalCheckLaunchLog {
			found = true
		}
	}
	if !found {
		t.Fatalf("boot basis %+v omits the launch-log check", boot.Basis.Checks)
	}
	if boot.TrustVector.Executables != ValueContraindicated || boot.Status != TierContraindicated {
		t.Fatalf("boot = %+v (%s), want a forged launch log contraindicated", boot.TrustVector, boot.Status)
	}
	for _, c := range rs[0].Basis.Checks {
		if c.Name == appraisal.AppraisalCheckLaunchLog {
			t.Fatalf("hardware basis %+v carries the launch-log check", rs[0].Basis.Checks)
		}
	}
}

// TestIssuer_JudgedIMAListInBootLayer: once a judged IMA list replaces the
// fixed comparison of register 10, its check is part of the boot layer's
// basis, so a forged file contraindicates the signed boot result and a
// list that does not pass never leaves it affirming. An unanchored list,
// which left register 10 in the fixed comparison, does not change it.
func TestIssuer_JudgedIMAListInBootLayer(t *testing.T) {
	iss, _ := newIssuer(t)
	for name, tc := range map[string]struct {
		m       *appraisal.IMAMeasurements
		outcome appraisal.AppraisalOutcome
		want    Value
	}{
		"judged, forged file":   {&appraisal.IMAMeasurements{Class: "measured"}, appraisal.AppraisalForged, ValueContraindicated},
		"judged, unknown file":  {&appraisal.IMAMeasurements{Class: "measured"}, appraisal.AppraisalAbsent, ValueWarning},
		"judged, pass":          {&appraisal.IMAMeasurements{Class: "measured"}, appraisal.AppraisalPass, ValueAffirming},
		"unanchored":            {&appraisal.IMAMeasurements{Class: "declared", Unanchored: true}, appraisal.AppraisalAbsent, ValueAffirming},
		"unanchored, malformed": {&appraisal.IMAMeasurements{Class: "declared", Unanchored: true}, appraisal.AppraisalForged, ValueContraindicated},
	} {
		t.Run(name, func(t *testing.T) {
			ar := tpmAppraisal()
			ar.IMAMeasurements = tc.m
			ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckIMALog, tc.outcome))
			rs, err := iss.Results("acme", ar)
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) != 3 || rs[1].Layer != LayerBoot || rs[2].Layer != LayerOS {
				t.Fatalf("results = %+v, want hardware, boot and os layers", rs)
			}
			if got := rs[1].TrustVector.Executables; got != tc.want {
				t.Fatalf("boot executables = %v, want %v (basis %+v)", got, tc.want, rs[1].Basis.Checks)
			}
		})
	}
}

// TestIssuer_ResultsNameTheirAppraisal: every signed result of an
// appraisal that issues an os result, that result included, names the
// appraisal it was issued for, so a relying
// party ties the os result to the quote and boot results of the same
// appraisal and an audit finds the stored result.
func TestIssuer_ResultsNameTheirAppraisal(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := tpmAppraisal()
	ar.ID = "appraisal-1"
	ar.IMAMeasurements = &appraisal.IMAMeasurements{Class: "measured"}
	ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalPass))
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 || rs[2].Layer != LayerOS {
		t.Fatalf("results = %+v, want hardware, boot and os layers", rs)
	}
	for _, r := range rs {
		if r.Appraisal != "appraisal-1" {
			t.Fatalf("%s result names appraisal %q, want %q", r.Layer, r.Appraisal, "appraisal-1")
		}
	}

	// An appraisal without an IMA list issues no os result: its results
	// carry no shared identifier, so their payload is as before (#3471).
	ar = tpmAppraisal()
	ar.ID = "appraisal-2"
	rs, err = iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Layer == LayerOS || r.Appraisal != "" {
			t.Fatalf("%s result names appraisal %q, want no os result and no appraisal", r.Layer, r.Appraisal)
		}
		payload, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(payload), `"appraisal"`) {
			t.Fatalf("%s payload = %s, want no appraisal member", r.Layer, payload)
		}
	}
}

// TestIssuer_ResetRegister10FirmwareContradiction: the appraisal of a quote
// whose register 10 is at reset while the firmware log extended it returns
// event-log forged beside an unanchored list (#3395,
// TestAppraise_ResetRegister10KeepsTheFirmwareComparison). The signed boot
// result is then contraindicated: the unanchored list leaves the boot
// layer, the firmware contradiction does not.
func TestIssuer_ResetRegister10FirmwareContradiction(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := tpmAppraisal()
	for i := range ar.Checks {
		if ar.Checks[i].Name == appraisal.AppraisalCheckEventLog {
			ar.Checks[i].Outcome = appraisal.AppraisalForged
		}
	}
	ar.IMAMeasurements = &appraisal.IMAMeasurements{Class: "declared", Unanchored: true}
	ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalAbsent))
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 || rs[1].Layer != LayerBoot {
		t.Fatalf("results = %+v, want hardware, boot and os layers", rs)
	}
	if got := rs[1].TrustVector.Executables; got != ValueContraindicated {
		t.Fatalf("boot executables = %v, want contraindicated (basis %+v)", got, rs[1].Basis.Checks)
	}
}

func TestIssuer_AndroidClassAndHardwareOnly(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := &appraisal.AttestationResult{
		Checks:      []appraisal.AppraisalCheck{check(appraisal.AppraisalCheckAndroidKey, appraisal.AppraisalForged)},
		TrustAnchor: "google-root", BootState: "Verified",
	}
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Layer != LayerHardware || rs[0].Class != ClassAndroidKeyAttestation {
		t.Fatalf("results = %+v, want one android hardware layer", rs)
	}
	if rs[0].TrustVector.Hardware != ValueContraindicated || rs[0].Basis.BootState != "Verified" {
		t.Fatalf("result = %+v", rs[0])
	}
}

func TestIssuer_NoLayer(t *testing.T) {
	iss, _ := newIssuer(t)
	for _, ar := range []*appraisal.AttestationResult{nil, {}, {Checks: []appraisal.AppraisalCheck{
		check(appraisal.AppraisalCheckEventLog, appraisal.AppraisalSkipped)}}} {
		if _, err := iss.IssueResults("acme", ar); !errors.Is(err, ErrNoLayer) {
			t.Fatalf("IssueResults(%+v) = %v, want ErrNoLayer", ar, err)
		}
	}
}

func TestIssueAndVerify(t *testing.T) {
	iss, key := newIssuer(t)
	tokens, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 {
		t.Fatalf("tokens = %d, want one per layer", len(tokens))
	}
	for n, layer := range []Layer{LayerHardware, LayerBoot} {
		r, err := Verify(tokens[n], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil {
			t.Fatalf("Verify %s: %v", layer, err)
		}
		if r.Layer != layer || r.Status != TierAffirming || r.Class != ClassTPM2 || len(r.Basis.Checks) == 0 {
			t.Fatalf("verified %s result = %+v", layer, r)
		}
	}
}

// TestIssueAndVerify_OSResult: an appraisal given an IMA list issues a
// signed os result carrying the list's claims and its check, anchored or
// not, so an unanchored list and no list never read alike; an appraisal
// with no list issues none.
func TestIssueAndVerify_OSResult(t *testing.T) {
	iss, key := newIssuer(t)
	for name, tc := range map[string]struct {
		m       *appraisal.IMAMeasurements
		outcome appraisal.AppraisalOutcome
		want    Value
		status  Tier
	}{
		"anchored":   {&appraisal.IMAMeasurements{Class: "measured", Entries: 4, Proven: 4, Matched: 3, BootAggregate: "matched"}, appraisal.AppraisalPass, ValueAffirming, TierAffirming},
		"unanchored": {&appraisal.IMAMeasurements{Class: "declared", Unanchored: true, Entries: 4, Unjudged: 4}, appraisal.AppraisalAbsent, ValueWarning, TierWarning},
		"absent":     {nil, "", ValueNoClaim, TierNone},
	} {
		t.Run(name, func(t *testing.T) {
			ar := tpmAppraisal()
			ar.IMAMeasurements = tc.m
			if tc.m != nil {
				ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckIMALog, tc.outcome))
				ar.IMAPolicyExceptions = []string{"/var/cache/"}
			}
			tokens, err := iss.IssueResults("acme", ar)
			if err != nil {
				t.Fatal(err)
			}
			var os *Result
			for _, token := range tokens {
				r, err := Verify(token, key.Public(), es256, fixedAt.Add(time.Minute))
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if r.Layer == LayerOS {
					os = r
				}
			}
			if tc.m == nil {
				if os != nil || len(tokens) != 2 {
					t.Fatalf("no list issued %d tokens, os result %+v; want no os result", len(tokens), os)
				}
				return
			}
			if os == nil {
				t.Fatalf("issued %d tokens, want an os result", len(tokens))
			}
			if os.TrustVector.Executables != tc.want || os.Status != tc.status {
				t.Fatalf("os executables %v status %v, want %v %v", os.TrustVector.Executables, os.Status, tc.want, tc.status)
			}
			if len(os.Basis.Checks) != 1 || os.Basis.Checks[0].Name != appraisal.AppraisalCheckIMALog || os.Basis.Checks[0].Outcome != tc.outcome {
				t.Fatalf("os basis checks = %+v, want the ima-log check", os.Basis.Checks)
			}
			m := os.Basis.IMAMeasurements
			if m == nil || !reflect.DeepEqual(m, tc.m) || len(os.Basis.IMAPolicyExceptions) != 1 {
				t.Fatalf("os claims = %+v, %q; want %+v and the exceptions", m, os.Basis.IMAPolicyExceptions, tc.m)
			}
		})
	}
}

func TestVerify_Refusals(t *testing.T) {
	iss, key := newIssuer(t)
	tokens, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	token := tokens[1]
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	parts := strings.Split(token, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	tampered := strings.Replace(string(payload), `"status":"affirming"`, `"status":"warning"`, 1)
	tamperedToken := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(tampered)) + "." + parts[2]
	// The same signed result in the flattened JSON serialization: a result
	// is a compact JWS only.
	jsonToken := `{"protected":"` + parts[0] + `","payload":"` + parts[1] + `","signature":"` + parts[2] + `"}`

	cases := []struct {
		name  string
		token string
		pub   crypto.PublicKey
		sig   cryptoagility.Name
		at    time.Time
	}{
		{"WrongKey", token, other.Public(), es256, fixedAt},
		{"Tampered", tamperedToken, key.Public(), es256, fixedAt},
		{"WrongAlgorithm", token, key.Public(), cryptoagility.Name(types.SigECDSAWithSHA384), fixedAt},
		{"Expired", token, key.Public(), es256, fixedAt.Add(DefaultLifetime)},
		{"FutureIssued", token, key.Public(), es256, fixedAt.Add(-time.Second)},
		{"NotAJWS", "not-a-token", key.Public(), es256, fixedAt},
		{"JSONSerialization", jsonToken, key.Public(), es256, fixedAt},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if r, err := Verify(c.token, c.pub, c.sig, c.at); !errors.Is(err, ErrInvalidResult) || r != nil {
				t.Fatalf("Verify = %+v, %v; want ErrInvalidResult", r, err)
			}
		})
	}
}

func TestIssuer_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := NewIssuer("xkms-verifier", priv, eddsa, WithIssuerClock(func() time.Time { return fixedAt }), WithLifetime(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	r, err := Verify(tokens[0], pub, eddsa, fixedAt.Add(30*time.Minute))
	if err != nil || r.Layer != LayerHardware {
		t.Fatalf("Verify = %+v, %v", r, err)
	}
}

func TestNewIssuer_Refusals(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := NewIssuer("", key, es256); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("no name: %v", err)
	}
	if _, err := NewIssuer("v", nil, es256); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("no key: %v", err)
	}
	if _, err := NewIssuer("v", key, cryptoagility.Name(types.QuantumAlgorithmMLDSA65)); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("ML-DSA: %v, want ErrAlgorithm (no JOSE name)", err)
	}
	if _, err := Verify("x", key.Public(), "no-such-alg", fixedAt); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("Verify unknown alg: %v, want ErrAlgorithm", err)
	}
}

// A key that does not fit the algorithm is refused when the issuer is
// built, never on the first appraisal.
func TestNewIssuer_RefusesKeyThatMisfitsAlgorithm(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewIssuer("v", ed, es256); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("Ed25519 key under ES256: %v, want ErrInvalidIssuer", err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewIssuer("v", p384, es256); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("P-384 key under ES256: %v, want ErrInvalidIssuer", err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewIssuer("v", p256, eddsa); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("P-256 key under EdDSA: %v, want ErrInvalidIssuer", err)
	}
}
