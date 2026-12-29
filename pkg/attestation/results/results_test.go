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
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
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
		// The appraisal tied the AK to an EK under a TPM manufacturer.
		RootClass: claims.RootHardwareRooted,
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

// stageAt is a stage claim of class at PCR pcr, event pos.
func stageAt(stage, class string, pcr, pos uint32) appraisal.StageClaim {
	return appraisal.StageClaim{Stage: stage, Class: class, Register: &pcr, Position: &pos, Algorithm: "sha256", Digest: make([]byte, 32)}
}

// stagedAppraisal is a verified TPM appraisal whose stage table named
// firmware and boot stages.
func stagedAppraisal() *appraisal.AttestationResult {
	ar := tpmAppraisal()
	ar.Checks[2].Outcome = appraisal.AppraisalPass // the event log replayed
	ar.FirmwareStages = appraisal.StageList{
		{Stage: "boot-rom", Class: appraisal.StageEndorsed, Report: "hardware-report"},
		stageAt("trusted-firmware", appraisal.StageMeasured, 0, 0),
	}
	ar.BootStages = appraisal.StageList{stageAt("kernel", appraisal.StageMeasured, 4, 0)}
	return ar
}

// The firmware layer has a signed result of its own only when the
// appraisal made firmware stage claims. It rests on the same quote, log
// and baseline as the boot layer and lists its stages; the boot result
// lists the boot stages. A layer with an unlisted event warns.
func TestResults_FirmwareLayerOnlyWithStages(t *testing.T) {
	iss, key := newIssuer(t)
	ar := stagedAppraisal()
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 || rs[0].Layer != LayerHardware || rs[1].Layer != LayerFirmware || rs[2].Layer != LayerBoot {
		t.Fatalf("layers = %+v, want hardware, firmware, boot", rs)
	}
	firmware, boot := rs[1], rs[2]
	want := TrustVector{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Configuration: ValueAffirming}
	if firmware.TrustVector != want || firmware.Status != TierAffirming || firmware.Class != ClassTPM2 {
		t.Fatalf("firmware = %+v (%s), want %+v", firmware.TrustVector, firmware.Status, want)
	}
	if len(firmware.Basis.Stages) != 2 || firmware.Basis.Stages[0].Stage != "boot-rom" || firmware.Basis.Stages[1].Stage != "trusted-firmware" {
		t.Fatalf("firmware stages = %+v", firmware.Basis.Stages)
	}
	if len(firmware.Basis.Checks) != 3 || firmware.Basis.ReferenceValues != "golden" || firmware.Basis.ManifestID != "manifest-1" {
		t.Fatalf("firmware basis = %+v, want the quote, log and baseline against the stage table", firmware.Basis)
	}
	if len(boot.Basis.Stages) != 1 || boot.Basis.Stages[0].Stage != "kernel" || boot.Status != TierAffirming {
		t.Fatalf("boot = %+v (%s), want the kernel stage, affirming", boot.Basis, boot.Status)
	}
	if rs[0].ID == rs[1].ID || rs[1].ID == rs[2].ID {
		t.Fatal("layers share a result ID")
	}
	tokens, err := iss.IssueResults("acme", ar)
	if err != nil || len(tokens) != 3 {
		t.Fatalf("IssueResults = %d tokens, %v; want three", len(tokens), err)
	}
	signed, err := Verify(tokens[1], key.Public(), es256, fixedAt.Add(time.Minute))
	if err != nil || signed.Layer != LayerFirmware || len(signed.Basis.Stages) != 2 {
		t.Fatalf("signed firmware result = %+v, %v", signed, err)
	}

	t.Run("UnlistedEventWarns", func(t *testing.T) {
		// The appraiser leaves the shared baseline absent when either
		// layer's stages do not affirm; the fixture does the same.
		ar := stagedAppraisal()
		ar.FirmwareStages = append(ar.FirmwareStages, stageAt("", appraisal.StageUnlisted, 0, 1))
		ar.Checks[3] = appraisal.AppraisalCheck{Name: appraisal.AppraisalCheckBaseline, Outcome: appraisal.AppraisalAbsent, Reason: "the stage table does not affirm the boot"}
		rs, err := iss.Results("acme", ar)
		if err != nil {
			t.Fatal(err)
		}
		if rs[1].TrustVector.Executables != ValueWarning || rs[1].Status != TierWarning {
			t.Fatalf("firmware = %+v (%s), want its executables warning", rs[1].TrustVector, rs[1].Status)
		}
		if rs[2].Status != TierAffirming {
			t.Fatalf("boot status = %s, want affirming: the unlisted event is a firmware one", rs[2].Status)
		}
		tokens, err := iss.IssueResults("acme", ar)
		if err != nil || len(tokens) != 3 {
			t.Fatalf("IssueResults = %d tokens, %v; want three", len(tokens), err)
		}
		firmware, err := Verify(tokens[1], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil || firmware.Status != TierWarning {
			t.Fatalf("signed firmware = %+v, %v; want warning", firmware, err)
		}
		boot, err := Verify(tokens[2], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil || boot.Status != TierAffirming || boot.TrustVector.Configuration != ValueAffirming {
			t.Fatalf("signed boot = %+v, %v; want affirming", boot, err)
		}
		if baseline := boot.Basis.Checks[len(boot.Basis.Checks)-1]; baseline.Name != appraisal.AppraisalCheckBaseline || baseline.Outcome != appraisal.AppraisalAbsent {
			t.Fatalf("signed boot basis = %+v, want the appraisal's absent baseline recorded", boot.Basis.Checks)
		}
	})
	t.Run("AbsentStageWarns", func(t *testing.T) {
		ar := stagedAppraisal()
		ar.FirmwareStages[0] = appraisal.StageClaim{Stage: "boot-rom", Class: appraisal.StageAbsent}
		rs, err := iss.Results("acme", ar)
		if err != nil {
			t.Fatal(err)
		}
		if rs[1].TrustVector.Executables != ValueWarning {
			t.Fatalf("firmware = %+v, want its executables warning", rs[1].TrustVector)
		}
	})
	t.Run("FirmwareOnlyAbsentStageKeepsBootFromAffirming", func(t *testing.T) {
		// A firmware-only table with an absent stage: the appraiser leaves
		// the shared baseline absent and makes no boot stage claim. The
		// boot result has no stage of its own to affirm, so it keeps the
		// absent baseline and does not affirm.
		ar := stagedAppraisal()
		ar.BootStages = nil
		ar.FirmwareStages[0] = appraisal.StageClaim{Stage: "boot-rom", Class: appraisal.StageAbsent}
		ar.Checks[3] = appraisal.AppraisalCheck{Name: appraisal.AppraisalCheckBaseline, Outcome: appraisal.AppraisalAbsent, Reason: "the stage table does not affirm the boot"}
		tokens, err := iss.IssueResults("acme", ar)
		if err != nil || len(tokens) != 3 {
			t.Fatalf("IssueResults = %d tokens, %v; want three", len(tokens), err)
		}
		boot, err := Verify(tokens[2], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if boot.Layer != LayerBoot || boot.Status == TierAffirming ||
			boot.TrustVector.Executables == ValueAffirming || boot.TrustVector.Configuration == ValueAffirming {
			t.Fatalf("signed boot = %+v (%s), want no affirming executables or configuration", boot.TrustVector, boot.Status)
		}
	})
	t.Run("ForgedLaunchLogStaysInBoot", func(t *testing.T) {
		// A forged container launch log judges what ran after the
		// firmware: the firmware result, whose quote, replay, baseline and
		// stages all passed, still affirms; the boot result does not.
		ar := stagedAppraisal()
		ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckLaunchLog, appraisal.AppraisalForged))
		tokens, err := iss.IssueResults("acme", ar)
		if err != nil || len(tokens) != 3 {
			t.Fatalf("IssueResults = %d tokens, %v; want three", len(tokens), err)
		}
		firmware, err := Verify(tokens[1], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		boot, err := Verify(tokens[2], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if firmware.Layer != LayerFirmware || firmware.Status != TierAffirming || firmware.TrustVector.Executables != ValueAffirming {
			t.Fatalf("signed firmware = %+v (%s), want affirming", firmware.TrustVector, firmware.Status)
		}
		for _, c := range firmware.Basis.Checks {
			if c.Name == appraisal.AppraisalCheckLaunchLog {
				t.Fatalf("firmware basis holds the launch-log check: %+v", firmware.Basis.Checks)
			}
		}
		if boot.Layer != LayerBoot || boot.TrustVector.Executables != ValueContraindicated || boot.Status == TierAffirming {
			t.Fatalf("signed boot = %+v (%s), want its executables contraindicated", boot.TrustVector, boot.Status)
		}
	})
	t.Run("BootStagesOnly", func(t *testing.T) {
		ar := stagedAppraisal()
		ar.FirmwareStages = nil
		ar.BootStages = append(ar.BootStages, stageAt("", appraisal.StageUnlisted, 4, 1))
		rs, err := iss.Results("acme", ar)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 2 || rs[1].Layer != LayerBoot || len(rs[1].Basis.Stages) != 2 || rs[1].TrustVector.Executables != ValueWarning {
			t.Fatalf("results = %+v, want hardware and a warning boot result with its stages", rs)
		}
	})
}

// A PC or UEFI log's claims need no stage table: its firmware claims make
// one signed firmware result, its boot claims are in the boot result, and
// an event the appraiser could not class keeps only its layer from
// affirming. A log without such claims gives the same two results.
func TestResults_UEFIFirmwareClaimsSignedWithoutStageTable(t *testing.T) {
	iss, key := newIssuer(t)
	issue := func(t *testing.T, ar *appraisal.AttestationResult) []*Result {
		t.Helper()
		tokens, err := iss.IssueResults("acme", ar)
		if err != nil {
			t.Fatal(err)
		}
		var out []*Result
		for _, token := range tokens {
			r, err := Verify(token, key.Public(), es256, fixedAt.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	pc := func() *appraisal.AttestationResult {
		ar := tpmAppraisal()
		ar.Checks[2].Outcome = appraisal.AppraisalPass // the event log replayed
		state := stageAt(appraisal.UEFIStageSecureBoot, appraisal.StageMeasured, 7, 0)
		state.Contents = []byte{0}
		ar.UEFIFirmware = appraisal.StageList{stageAt(appraisal.UEFIStageFirstMeasurement, appraisal.StageMeasured, 0, 0), state}
		ar.UEFIBoot = appraisal.StageList{stageAt(appraisal.UEFIStageUnifiedKernelImage, appraisal.StageMeasured, 4, 1)}
		return ar
	}

	rs := issue(t, pc())
	if len(rs) != 3 || rs[0].Layer != LayerHardware || rs[1].Layer != LayerFirmware || rs[2].Layer != LayerBoot {
		t.Fatalf("results = %+v, want hardware, firmware, boot", rs)
	}
	firmware, boot := rs[1], rs[2]
	if len(firmware.Basis.UEFI) != 2 || firmware.Basis.UEFI[1].Stage != appraisal.UEFIStageSecureBoot ||
		len(firmware.Basis.UEFI[1].Contents) != 1 || firmware.Basis.Stages != nil || firmware.Status != TierAffirming {
		t.Fatalf("firmware = %+v (%s), want both firmware claims, no stage table's, affirming", firmware.Basis, firmware.Status)
	}
	if len(boot.Basis.UEFI) != 1 || boot.Basis.UEFI[0].Stage != appraisal.UEFIStageUnifiedKernelImage || boot.Status != TierAffirming {
		t.Fatalf("boot = %+v (%s), want the unified kernel image, affirming", boot.Basis, boot.Status)
	}

	for _, tc := range []struct {
		name           string
		add            func(*appraisal.AttestationResult)
		firmware, boot Value
	}{
		{"BootEvent", func(ar *appraisal.AttestationResult) {
			ar.UEFIBoot = append(ar.UEFIBoot, stageAt("", appraisal.StageUnclassified, 4, 2))
		}, ValueAffirming, ValueWarning},
		{"FirmwareEvent", func(ar *appraisal.AttestationResult) {
			ar.UEFIFirmware = append(ar.UEFIFirmware, stageAt("", appraisal.StageUnclassified, 1, 0))
		}, ValueWarning, ValueAffirming},
	} {
		t.Run("Unclassified"+tc.name, func(t *testing.T) {
			ar := pc()
			tc.add(ar)
			rs := issue(t, ar)
			if len(rs) != 3 || rs[1].TrustVector.Executables != tc.firmware || rs[2].TrustVector.Executables != tc.boot {
				t.Fatalf("results = %+v, want firmware executables %d and boot executables %d", rs, tc.firmware, tc.boot)
			}
		})
	}
	t.Run("NoSuchClaims", func(t *testing.T) {
		rs := issue(t, tpmAppraisal())
		if len(rs) != 2 || rs[0].Layer != LayerHardware || rs[1].Layer != LayerBoot || rs[1].Basis.UEFI != nil {
			t.Fatalf("results = %+v, want the same two without PC claims", rs)
		}
	})
}

// An appraisal without stage claims gives the same two results as before:
// hardware then boot, and a boot basis with no stages member.
func TestResults_OldConsumersSeeTheSameTwo(t *testing.T) {
	iss, key := newIssuer(t)
	tokens, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 {
		t.Fatalf("IssueResults = %d tokens, want two", len(tokens))
	}
	for n, layer := range []Layer{LayerHardware, LayerBoot} {
		r, err := Verify(tokens[n], key.Public(), es256, fixedAt.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if r.Layer != layer || r.Basis.Stages != nil {
			t.Fatalf("result %d = layer %s with stages %+v, want %s without stages", n, r.Layer, r.Basis.Stages, layer)
		}
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(tokens[n], ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(payload), `"stages"`) {
			t.Fatalf("%s payload %s carries a stages member", layer, payload)
		}
	}
}

// vmResult is the unsigned vm layer result of a vTPM on a hypervisor whose
// host's stored result affirms.
func vmResult() Result {
	return Result{
		AppraisedAt: fixedAt,
		TrustVector: TrustVector{
			InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Configuration: ValueAffirming,
		},
		RootClass:      claims.RootVirtual,
		VTPMBoundary:   claims.BoundaryHypervisor,
		VTPMGeneration: 3,
		HostClass:      claims.HostClassNone,
		HostResult:     TierAffirming,
		Basis:          Basis{HostAppraisal: "host-appraisal-1"},
	}
}

func TestVM_NeverAboveHost(t *testing.T) {
	iss, key := newIssuer(t)
	cases := []struct {
		host     Tier
		hardware Value
	}{
		{TierAffirming, ValueAffirming},
		{TierWarning, ValueWarning},
		{TierContraindicated, ValueContraindicated},
	}
	for _, tc := range cases {
		t.Run(string(tc.host), func(t *testing.T) {
			in := vmResult()
			in.HostResult = tc.host
			// A caller's own hardware claim and status never stand: both
			// come from the host's result and the vector.
			in.TrustVector.Hardware = ValueAffirming
			in.Status = TierAffirming
			r, token, err := iss.IssueVM("acme", "appraisal-1", in)
			if err != nil {
				t.Fatal(err)
			}
			if r.Layer != LayerVM || r.TrustVector.Hardware != tc.hardware {
				t.Fatalf("layer %q hardware %d, want vm and %d (the host's status)", r.Layer, r.TrustVector.Hardware, tc.hardware)
			}
			if r.Status != tc.host || r.Status != r.TrustVector.Status() {
				t.Fatalf("status = %s, want %s, the worst claim", r.Status, tc.host)
			}
			got, err := Verify(token, &key.PublicKey, es256, fixedAt.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.host || got.RootClass != claims.RootVirtual || got.HostResult != tc.host ||
				got.VTPMBoundary != claims.BoundaryHypervisor || got.VTPMGeneration != 3 || got.HostClass != claims.HostClassNone ||
				got.Basis.HostAppraisal != "host-appraisal-1" {
				t.Fatalf("signed vm result = %+v", got)
			}
		})
	}
}

func TestVM_NoHardwareLayer(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := tpmAppraisal()
	ar.ID = "appraisal-1"
	ar.RootClass = claims.RootVirtual
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Layer == LayerHardware {
			t.Fatalf("a virtual appraisal yields a hardware layer result: %+v", r)
		}
	}
	if len(rs) != 1 || rs[0].Layer != LayerBoot || rs[0].RootClass != claims.RootVirtual {
		t.Fatalf("layers = %+v, want the boot layer only, root class virtual", rs)
	}
	vm, _, err := iss.IssueVM("acme", ar.ID, vmResult())
	if err != nil {
		t.Fatal(err)
	}
	if vm.Layer != LayerVM || LayerVM != Layer(claims.LayerVM) {
		t.Fatalf("vm layer = %q, want %q", vm.Layer, claims.LayerVM)
	}
}

// A TPM hardware layer affirms its hardware claim only for an attestation
// key whose root class the appraisal established from an EK certificate:
// without one the claim is at most a warning.
func TestResults_HardwareAffirmsOnlyWithRootClass(t *testing.T) {
	iss, _ := newIssuer(t)
	for _, tc := range []struct {
		root claims.RootClass
		want Value
	}{
		{"", ValueWarning},
		{claims.RootPlatformRooted, ValueAffirming},
		{claims.RootHardwareRooted, ValueAffirming},
	} {
		ar := tpmAppraisal()
		ar.RootClass = tc.root
		rs, err := iss.Results("acme", ar)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 || rs[0].Layer != LayerHardware {
			t.Fatalf("root class %q: layers = %+v, want a hardware layer first", tc.root, rs)
		}
		if rs[0].TrustVector.Hardware != tc.want {
			t.Fatalf("root class %q: hardware claim %d, want %d", tc.root, rs[0].TrustVector.Hardware, tc.want)
		}
	}
}

func TestVM_HostResultRequired(t *testing.T) {
	iss, _ := newIssuer(t)
	cases := map[string]func(*Result){
		"no host result":           func(r *Result) { r.HostResult = "" },
		"no host appraisal":        func(r *Result) { r.Basis.HostAppraisal = "" },
		"unknown host result":      func(r *Result) { r.HostResult = "trusted" },
		"no root class":            func(r *Result) { r.RootClass = "" },
		"root class above virtual": func(r *Result) { r.RootClass = claims.RootHardwareRooted },
		"unknown boundary":         func(r *Result) { r.VTPMBoundary = "cloud" },
		"no boundary":              func(r *Result) { r.VTPMBoundary = "" },
		"unknown host class":       func(r *Result) { r.HostClass = "sgx" },
		"no generation":            func(r *Result) { r.VTPMGeneration = 0 },
		"another layer":            func(r *Result) { r.Layer = LayerHardware },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := vmResult()
			mutate(&in)
			if _, _, err := iss.IssueVM("acme", "appraisal-1", in); !errors.Is(err, ErrInvalidResult) {
				t.Fatalf("IssueVM err = %v, want ErrInvalidResult", err)
			}
		})
	}
	if _, _, err := iss.IssueVM("acme", "", vmResult()); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("IssueVM without an appraisal identifier: err = %v, want ErrInvalidResult", err)
	}
	// A boundary other than the hypervisor's does not need the host.
	in := vmResult()
	in.VTPMBoundary, in.HostResult, in.Basis.HostAppraisal = claims.BoundaryInGuestSVSM, "", ""
	if _, _, err := iss.IssueVM("acme", "appraisal-1", in); err != nil {
		t.Fatalf("in-guest-svsm result without a host result: %v", err)
	}
}

// A vm result that names no host result signs no hardware claim: the
// caller's own claim does not stand for a host verdict the issuer never saw.
func TestVM_NoHostResultMakesNoHardwareClaim(t *testing.T) {
	iss, key := newIssuer(t)
	for _, boundary := range []string{claims.BoundaryInGuestSVSM, claims.BoundaryInGuestSoftware} {
		in := vmResult()
		in.VTPMBoundary, in.HostResult, in.Basis.HostAppraisal = boundary, "", ""
		in.TrustVector.Hardware = ValueAffirming
		r, token, err := iss.IssueVM("acme", "appraisal-1", in)
		if err != nil {
			t.Fatalf("%s: %v", boundary, err)
		}
		if r.TrustVector.Hardware != ValueNoClaim {
			t.Fatalf("%s: hardware claim %d, want no claim", boundary, r.TrustVector.Hardware)
		}
		got, err := Verify(token, &key.PublicKey, es256, fixedAt.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if got.TrustVector.Hardware != ValueNoClaim {
			t.Fatalf("%s: signed hardware claim %d, want no claim", boundary, got.TrustVector.Hardware)
		}
	}
}

func TestResults_LayersShareTheAppraisalID(t *testing.T) {
	iss, _ := newIssuer(t)
	ar := tpmAppraisal()
	ar.ID = "0123456789abcdef0123456789abcdef"
	ar.RootClass = claims.RootPlatformRooted
	rs, err := iss.Results("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Fatalf("layers = %+v, want hardware and boot", rs)
	}
	for _, r := range rs {
		if r.ID != ar.ID+"."+string(r.Layer) {
			t.Fatalf("%s jti = %q, want %q", r.Layer, r.ID, ar.ID+"."+string(r.Layer))
		}
		if r.RootClass != claims.RootPlatformRooted {
			t.Fatalf("%s root.class = %q, want %q", r.Layer, r.RootClass, claims.RootPlatformRooted)
		}
	}
	vm, _, err := iss.IssueVM("acme", ar.ID, vmResult())
	if err != nil {
		t.Fatal(err)
	}
	if vm.ID != ar.ID+".vm" {
		t.Fatalf("vm jti = %q, want %q", vm.ID, ar.ID+".vm")
	}

	// An appraisal without an identifier gets one drawn for the call, shared
	// by its layers and new on every call.
	first, err := iss.Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	second, err := iss.Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	id, ok := strings.CutSuffix(first[0].ID, "."+string(LayerHardware))
	if !ok || id == "" || first[1].ID != id+"."+string(LayerBoot) {
		t.Fatalf("jti = %q, %q; want one drawn identifier per call", first[0].ID, first[1].ID)
	}
	if second[0].ID == first[0].ID {
		t.Fatal("two calls drew the same appraisal identifier")
	}
}

func TestVerify_OldTokenStillReads(t *testing.T) {
	_, key := newIssuer(t)
	// The payload of a result signed before results carried root.class and
	// the <appraisal identifier>.<layer> jti.
	old := `{"jti":"00000000000000000000000000000001","iss":"xkms-verifier","tenant":"acme",` +
		`"iat":` + strconv.FormatInt(fixedAt.Unix(), 10) + `,"exp":` + strconv.FormatInt(fixedAt.Add(DefaultLifetime).Unix(), 10) + `,` +
		`"appraised-at":"2026-12-11T12:00:00Z","layer":"hardware","class":"tpm2","status":"affirming",` +
		`"trust-vector":{"instance-identity":2,"hardware":2},"basis":{"checks":[{"name":"ak-certificate","outcome":"pass"}]}}`
	token, err := signToken(key, jose.ES256, []byte(old))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Verify(token, &key.PublicKey, es256, fixedAt.Add(time.Minute))
	if err != nil {
		t.Fatalf("old token: %v", err)
	}
	if r.ID != "00000000000000000000000000000001" || r.Layer != LayerHardware || r.Status != TierAffirming || r.RootClass != "" {
		t.Fatalf("old result = %+v", r)
	}
}
