package claims

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// decodeAs decodes a producer's JSON value into the Go shape a consumer
// following the registered type would use, so a registered type that cannot
// hold what a producer emits fails to decode or loses data.
func decodeAs(typ Type, raw json.RawMessage) (any, error) {
	var v any
	switch typ {
	case TypeString:
		v = new(string)
	case TypeInt:
		v = new(int64)
	case TypeBool:
		v = new(bool)
	case TypeDigest, TypeBytes:
		v = new([]byte)
	case TypeTime:
		v = new(time.Time)
	case TypeIndexedDigest:
		v = new(map[uint32][]byte)
	case TypeStageList:
		v = new([]stageEntry)
	default:
		return nil, fmt.Errorf("no consumer shape for type %q", typ)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, err
	}
	return v, nil
}

// stageEntry is the shape a consumer following the stage_list type reads
// one stage as: a stage with no register is one the hardware root vouches
// for.
type stageEntry struct {
	Stage     string  `json:"stage"`
	Register  *uint32 `json:"register"`
	Position  *uint32 `json:"position"`
	Algorithm string  `json:"algorithm"`
	Digest    []byte  `json:"digest"`
}

// producerFields marshals a producer value and returns its JSON members.
func producerFields(t *testing.T, v any) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

// TestPCRsTypeHoldsMultiRegisterQuote: the attester's PCRs are a map from
// register index to digest. A consumer following the registered pcrs type
// must keep every register of a multi-register quote under its index.
func TestPCRsTypeHoldsMultiRegisterQuote(t *testing.T) {
	req := appraisal.AppraiseQuoteRequest{PCRs: map[uint32][]byte{
		0:  bytes.Repeat([]byte{0xa0}, 32),
		7:  bytes.Repeat([]byte{0xa7}, 32),
		14: bytes.Repeat([]byte{0xae}, 32),
	}}
	c, ok := Lookup("pcrs")
	if !ok {
		t.Fatal("pcrs is not registered")
	}
	v, err := decodeAs(c.Type, producerFields(t, req)["pcrs"])
	if err != nil {
		t.Fatalf("pcrs as registered type %q: %v", c.Type, err)
	}
	got, ok := v.(*map[uint32][]byte)
	if !ok {
		t.Fatalf("pcrs as registered type %q decodes to %T, want registers by index", c.Type, v)
	}
	if !maps.EqualFunc(*got, req.PCRs, bytes.Equal) {
		t.Fatalf("pcrs = %x, want %x", *got, req.PCRs)
	}
}

// TestAKCertificateUnderProducerName: quote evidence carries the AK
// certificate chain as ak_certificate_pem, both in the appraisal request and
// in the peer evidence transport. The registry must know the claim under
// that name, with a type that holds the serialized chain, so a consumer can
// keep the endorsed or verified provenance of an appraised chain.
func TestAKCertificateUnderProducerName(t *testing.T) {
	chain := []byte("-----BEGIN CERTIFICATE-----\nAK\n-----END CERTIFICATE-----\n")
	producers := map[string]any{
		"appraisal request": appraisal.AppraiseQuoteRequest{AKCertificatePEM: chain},
		"peer evidence":     transport.SubmitPeerAttestationRequest{AKCertificatePEM: chain},
	}
	for producer, v := range producers {
		raw, ok := producerFields(t, v)["ak_certificate_pem"]
		if !ok {
			t.Fatalf("%s carries no ak_certificate_pem", producer)
		}
		c, ok := Lookup("ak_certificate_pem")
		if !ok {
			t.Fatal("ak_certificate_pem is not registered")
		}
		got, err := decodeAs(c.Type, raw)
		if err != nil {
			t.Fatalf("%s ak_certificate_pem as registered type %q: %v", producer, c.Type, err)
		}
		if b, ok := got.(*[]byte); !ok || !bytes.Equal(*b, chain) {
			t.Fatalf("%s ak_certificate_pem = %v, want the chain", producer, got)
		}
	}
	for _, class := range []Class{ClassEndorsed, ClassVerified} {
		if err := Check("ak_certificate_pem", class); err != nil {
			t.Fatalf("Check(ak_certificate_pem, %s) = %v, want nil", class, err)
		}
	}
	if _, ok := Lookup("ak_certificate"); ok {
		t.Fatal("ak_certificate is registered under a name no producer carries")
	}
}

// TestAttestationResultClaimsRegistered: every claim the appraiser emits in
// an attestation result is registered as appraiser-verified with a type that
// holds the emitted value. The per-check detail list is not a claim.
func TestAttestationResultClaimsRegistered(t *testing.T) {
	// A forged-evidence verdict: not verified, and a cryptographic failure,
	// which is the distinction between forged and merely missing evidence.
	register, position := uint32(4), uint32(0)
	result := appraisal.AttestationResult{
		Verified:             false,
		CryptographicFailure: true,
		ReferenceValues:      "baseline",
		ManifestID:           "manifest",
		Signer:               "signer",
		BaselineSource:       appraisal.BaselineSourceSigned,
		TrustAnchor:          "anchor",
		BootState:            "verified",
		KeyOrigin:            "generated",
		AppraisedAt:          time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		FirmwareStages: appraisal.StageList{
			{Stage: "boot-rom", Class: appraisal.StageEndorsed, Algorithm: "sha256", Digest: bytes.Repeat([]byte{0xb0}, 32), Report: appraisal.AppraisalCheckAKCertificate},
			{Class: appraisal.StageUnlisted, Register: &register, Position: &position, Algorithm: "sha256", Digest: bytes.Repeat([]byte{0x0e}, 32)},
		},
		BootStages: appraisal.StageList{
			{Stage: "kernel", Class: appraisal.StageMeasured, Register: &register, Position: &position, Algorithm: "sha256", Digest: bytes.Repeat([]byte{0x04}, 32)},
		},
	}
	fields := producerFields(t, result)
	for name, raw := range fields {
		if name == "checks" {
			continue
		}
		c, ok := Lookup(name)
		if !ok {
			t.Errorf("result claim %s is not registered", name)
			continue
		}
		if _, err := decodeAs(c.Type, raw); err != nil {
			t.Errorf("result claim %s as registered type %q: %v", name, c.Type, err)
		}
	}
	for _, name := range []string{"verified", "cryptographic_failure"} {
		if err := Check(name, ClassVerified); err != nil {
			t.Errorf("Check(%s, verified) = %v, want nil", name, err)
		}
	}
	if c, ok := Lookup("cryptographic_failure"); ok {
		v, err := decodeAs(c.Type, fields["cryptographic_failure"])
		if err != nil || !*v.(*bool) {
			t.Errorf("cryptographic_failure = %v, %v; want true", v, err)
		}
	}
}

// TestStageClaimsMeasuredOrEndorsed: a stage table's claims sit in the
// firmware and boot layers. A stage is measured when the replayed log
// holds it, or endorsed when only the hardware root's report vouches for
// it; the Verifier never states a stage as its own verification.
func TestStageClaimsMeasuredOrEndorsed(t *testing.T) {
	register, position := uint32(0), uint32(1)
	result := appraisal.AttestationResult{FirmwareStages: appraisal.StageList{
		{Stage: "boot-rom", Class: appraisal.StageEndorsed, Algorithm: "sha384", Digest: bytes.Repeat([]byte{0xb0}, 48), Report: appraisal.AppraisalCheckAKCertificate},
		{Stage: "trusted-firmware", Class: appraisal.StageMeasured, Register: &register, Position: &position, Algorithm: "sha384", Digest: bytes.Repeat([]byte{0x02}, 48)},
	}}
	fields := producerFields(t, result)
	for name, layer := range map[string]Layer{"firmware_stages": LayerFirmware, "boot_stages": LayerBoot} {
		c, ok := Lookup(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		if c.Type != TypeStageList || c.Layer != layer {
			t.Fatalf("%s = %s in layer %s, want %s in layer %s", name, c.Type, c.Layer, TypeStageList, layer)
		}
		for _, class := range []Class{ClassMeasured, ClassEndorsed} {
			if err := Check(name, class); err != nil {
				t.Fatalf("Check(%s, %s) = %v, want nil", name, class, err)
			}
		}
		for _, class := range []Class{ClassVerified, ClassDeclared} {
			if err := Check(name, class); !errors.Is(err, ErrClassNotAllowed) {
				t.Fatalf("Check(%s, %s) = %v, want ErrClassNotAllowed", name, class, err)
			}
		}
	}
	v, err := decodeAs(TypeStageList, fields["firmware_stages"])
	if err != nil {
		t.Fatal(err)
	}
	got := *v.(*[]stageEntry)
	if len(got) != 2 || got[0].Register != nil || got[0].Position != nil || got[1].Register == nil || *got[1].Position != 1 ||
		got[1].Algorithm != "sha384" || !bytes.Equal(got[1].Digest, bytes.Repeat([]byte{0x02}, 48)) {
		t.Fatalf("firmware_stages = %+v, want the endorsed stage without a register, then the measured one", got)
	}
	if _, emitted := fields["boot_stages"]; emitted {
		t.Fatal("an empty stage list is emitted")
	}
}

// TestSignedManifestClaimsEndorsed: the stored record of a verified signed
// CoRIM copies the manifest identity, profile, signer and validity interval
// from the manifest. Each is registered as endorsed, with a type that holds
// what the record emits, so a consumer keeps the provenance of the expiry
// instead of falling through to the declared-only rule.
func TestSignedManifestClaimsEndorsed(t *testing.T) {
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	record := appraisal.ReferenceValues{
		Name:       "baseline",
		ManifestID: "manifest",
		Profile:    "tag:example.com,2026:tpm",
		Signer:     "signer",
		NotBefore:  notBefore,
		NotAfter:   notAfter,
	}
	fields := producerFields(t, record)
	for _, name := range []string{"manifest_id", "profile", "signer", "not_before", "not_after"} {
		raw, ok := fields[name]
		if !ok {
			t.Fatalf("the signed manifest record carries no %s", name)
		}
		c, ok := Lookup(name)
		if !ok {
			t.Fatalf("signed manifest claim %s is not registered", name)
		}
		v, err := decodeAs(c.Type, raw)
		if err != nil {
			t.Fatalf("%s as registered type %q: %v", name, c.Type, err)
		}
		if err := Check(name, ClassEndorsed); err != nil {
			t.Fatalf("Check(%s, endorsed) = %v, want nil", name, err)
		}
		if err := Check(name, ClassDeclared); !errors.Is(err, ErrClassNotAllowed) {
			t.Fatalf("Check(%s, declared) = %v, want ErrClassNotAllowed", name, err)
		}
		if name == "not_after" {
			if got, ok := v.(*time.Time); !ok || !got.Equal(notAfter) {
				t.Fatalf("not_after = %v, want %v", v, notAfter)
			}
		}
	}
}
