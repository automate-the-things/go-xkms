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
	"errors"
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
		ar := stagedAppraisal()
		ar.FirmwareStages = append(ar.FirmwareStages, stageAt("", appraisal.StageUnlisted, 0, 1))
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
