package claims_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
)

// decodeAs decodes a producer's JSON value into the Go shape a consumer
// following the registered type would use, so a registered type that cannot
// hold what a producer emits fails to decode or loses data.
func decodeAs(typ claims.Type, raw json.RawMessage) (any, error) {
	var v any
	switch typ {
	case claims.TypeString:
		v = new(string)
	case claims.TypeInt:
		v = new(int64)
	case claims.TypeBool:
		v = new(bool)
	case claims.TypeDigest, claims.TypeBytes:
		v = new([]byte)
	case claims.TypeTime:
		v = new(time.Time)
	case claims.TypeIndexedDigest:
		v = new(map[uint32][]byte)
	case claims.TypeObject:
		v = new(map[string]json.RawMessage)
	case claims.TypeStringList:
		v = new([]string)
	case claims.TypeStageList:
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
	Contents  []byte  `json:"contents"`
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
	c, ok := claims.Lookup("pcrs")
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
		c, ok := claims.Lookup("ak_certificate_pem")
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
	for _, class := range []claims.Class{claims.ClassEndorsed, claims.ClassVerified} {
		if err := claims.Check("ak_certificate_pem", class); err != nil {
			t.Fatalf("Check(ak_certificate_pem, %s) = %v, want nil", class, err)
		}
	}
	if _, ok := claims.Lookup("ak_certificate"); ok {
		t.Fatal("ak_certificate is registered under a name no producer carries")
	}
}

// TestEKCertificateUnderProducerName: quote evidence carries the EK
// certificate chain as ek_certificate_pem. The registry must know the
// claim under that name, with a type that holds the serialized chain.
func TestEKCertificateUnderProducerName(t *testing.T) {
	chain := []byte("-----BEGIN CERTIFICATE-----\nEK\n-----END CERTIFICATE-----\n")
	raw, ok := producerFields(t, appraisal.AppraiseQuoteRequest{EKCertificatePEM: chain})["ek_certificate_pem"]
	if !ok {
		t.Fatal("the appraisal request carries no ek_certificate_pem")
	}
	c, ok := claims.Lookup("ek_certificate_pem")
	if !ok {
		t.Fatal("ek_certificate_pem is not registered")
	}
	got, err := decodeAs(c.Type, raw)
	if err != nil {
		t.Fatalf("ek_certificate_pem as registered type %q: %v", c.Type, err)
	}
	if b, ok := got.(*[]byte); !ok || !bytes.Equal(*b, chain) {
		t.Fatalf("ek_certificate_pem = %v, want the chain", got)
	}
	for _, class := range []claims.Class{claims.ClassEndorsed, claims.ClassVerified} {
		if err := claims.Check("ek_certificate_pem", class); err != nil {
			t.Fatalf("Check(ek_certificate_pem, %s) = %v, want nil", class, err)
		}
	}
	// The registry is version 1 with no migration: the name it carried
	// before ek_certificate_pem stays registered as it was, so a disclosure
	// policy or stored claim set that names it still resolves.
	old, ok := claims.Lookup("ek_certificate")
	if !ok {
		t.Fatal("ek_certificate is no longer registered: a rename needs the old entry or a versioned migration")
	}
	if old.Type != c.Type || old.Layer != c.Layer || old.Default != c.Default || old.Floor != c.Floor || old.Mandatory != c.Mandatory {
		t.Fatalf("ek_certificate = %+v, want the entry ek_certificate_pem renamed: %+v", old, c)
	}
	for _, class := range []claims.Class{claims.ClassEndorsed, claims.ClassVerified} {
		if err := claims.Check("ek_certificate", class); err != nil {
			t.Fatalf("Check(ek_certificate, %s) = %v, want nil", class, err)
		}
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
		UEFIFirmware: appraisal.StageList{
			{Stage: appraisal.UEFIStageSecureBoot, Class: appraisal.StageMeasured, Register: &register, Position: &position, Algorithm: "sha256", Digest: bytes.Repeat([]byte{0x07}, 32), Contents: []byte{1}},
		},
		UEFIBoot:  appraisal.StageList{{Class: appraisal.StageUnclassified, Register: &register, Position: &position}},
		RootClass: claims.RootHardwareRooted,
		IMAMeasurements: &appraisal.IMAMeasurements{
			Class: "measured", Entries: 3, Proven: 3, Matched: 2,
			Forged: []string{"/usr/bin/bash"}, Violations: 1, ViolationPathsListed: []string{"/var/log/app.log"},
		},
		IMAPolicyExceptions: []string{"/var/lib/data/", "/var/log/"},
	}
	fields := producerFields(t, result)
	for _, name := range []string{"ima_measurements", "ima_policy_exceptions"} {
		if _, ok := fields[name]; !ok {
			t.Fatalf("the result carries no %s", name)
		}
	}
	for name, raw := range fields {
		if name == "checks" {
			continue
		}
		c, ok := claims.Lookup(name)
		if !ok {
			t.Errorf("result claim %s is not registered", name)
			continue
		}
		if _, err := decodeAs(c.Type, raw); err != nil {
			t.Errorf("result claim %s as registered type %q: %v", name, c.Type, err)
		}
	}
	for _, name := range []string{"verified", "cryptographic_failure"} {
		if err := claims.Check(name, claims.ClassVerified); err != nil {
			t.Errorf("Check(%s, verified) = %v, want nil", name, err)
		}
	}
	if c, ok := claims.Lookup("ima_policy_exceptions"); ok {
		v, err := decodeAs(c.Type, fields["ima_policy_exceptions"])
		if err != nil || !slices.Equal(*v.(*[]string), result.IMAPolicyExceptions) {
			t.Errorf("ima_policy_exceptions = %v, %v; want %v", v, err, result.IMAPolicyExceptions)
		}
	}
	if c, ok := claims.Lookup("ima_measurements"); ok {
		v, err := decodeAs(c.Type, fields["ima_measurements"])
		if err != nil {
			t.Errorf("ima_measurements: %v", err)
		} else if m := *v.(*map[string]json.RawMessage); string(m["forged"]) != `["/usr/bin/bash"]` || string(m["class"]) != `"measured"` {
			t.Errorf("ima_measurements = %s, want its members", m)
		}
	}
	if c, ok := claims.Lookup("cryptographic_failure"); ok {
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
	for name, layer := range map[string]claims.Layer{"firmware_stages": claims.LayerFirmware, "boot_stages": claims.LayerBoot} {
		c, ok := claims.Lookup(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		if c.Type != claims.TypeStageList || c.Layer != layer {
			t.Fatalf("%s = %s in layer %s, want %s in layer %s", name, c.Type, c.Layer, claims.TypeStageList, layer)
		}
		for _, class := range []claims.Class{claims.ClassMeasured, claims.ClassEndorsed} {
			if err := claims.Check(name, class); err != nil {
				t.Fatalf("Check(%s, %s) = %v, want nil", name, class, err)
			}
		}
		for _, class := range []claims.Class{claims.ClassVerified, claims.ClassDeclared} {
			if err := claims.Check(name, class); !errors.Is(err, claims.ErrClassNotAllowed) {
				t.Fatalf("Check(%s, %s) = %v, want ErrClassNotAllowed", name, class, err)
			}
		}
	}
	v, err := decodeAs(claims.TypeStageList, fields["firmware_stages"])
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

// TestUEFIClaimsMeasuredAtEventLogLevel: a PC log's claims sit in the
// firmware and boot layers, are only ever measured, and are disclosed no
// wider than the event log, whose contents (such as the command line) they
// carry.
func TestUEFIClaimsMeasuredAtEventLogLevel(t *testing.T) {
	log, ok := claims.Lookup("event_log")
	if !ok {
		t.Fatal("event_log is not registered")
	}
	for name, layer := range map[string]claims.Layer{"uefi_firmware": claims.LayerFirmware, "uefi_boot": claims.LayerBoot} {
		c, ok := claims.Lookup(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		if c.Type != claims.TypeStageList || c.Layer != layer || c.Default != log.Default || c.Floor != log.Floor {
			t.Fatalf("%s = %+v, want a stage list in layer %s at the event log's levels", name, c, layer)
		}
		if err := claims.Check(name, claims.ClassMeasured); err != nil {
			t.Fatalf("Check(%s, measured) = %v, want nil", name, err)
		}
		for _, class := range []claims.Class{claims.ClassEndorsed, claims.ClassVerified, claims.ClassDeclared} {
			if err := claims.Check(name, class); !errors.Is(err, claims.ErrClassNotAllowed) {
				t.Fatalf("Check(%s, %s) = %v, want ErrClassNotAllowed", name, class, err)
			}
		}
	}
	fields := producerFields(t, appraisal.AttestationResult{UEFIFirmware: appraisal.StageList{{Stage: appraisal.UEFIStageSecureBoot, Contents: []byte{0}}}})
	v, err := decodeAs(claims.TypeStageList, fields["uefi_firmware"])
	if err != nil {
		t.Fatal(err)
	}
	if got := *v.(*[]stageEntry); len(got) != 1 || !bytes.Equal(got[0].Contents, []byte{0}) {
		t.Fatalf("uefi_firmware = %+v, want Secure Boot off with its contents", got)
	}
}

// The root class of a quote appraisal describes the attesting TPM: it is a
// hardware-layer claim the Verifier establishes.
func TestRootClassClaimIsHardwareLayer(t *testing.T) {
	c, ok := claims.Lookup("root_class")
	if !ok {
		t.Fatal("root_class is not registered")
	}
	if c.Layer != claims.LayerHardware {
		t.Errorf("root_class layer = %q, want %q", c.Layer, claims.LayerHardware)
	}
	if err := claims.Check("root_class", claims.ClassVerified); err != nil {
		t.Errorf("Check(root_class, verified) = %v, want nil", err)
	}
}

// Every claim the signed vm layer result carries about the virtual TPM and
// its host is registered under the name the result emits, as a vm-layer
// claim the Verifier establishes.
func TestVMResultClaimsRegistered(t *testing.T) {
	vm := results.Result{
		Layer:          results.LayerVM,
		RootClass:      claims.RootVirtual,
		VTPMBoundary:   claims.BoundaryHypervisor,
		VTPMGeneration: 3,
		HostClass:      claims.HostClassNone,
		HostResult:     results.TierAffirming,
	}
	fields := producerFields(t, vm)
	for _, name := range []string{"root.class", "vtpm.boundary", "vtpm.generation", "host.class", "host.result"} {
		raw, ok := fields[name]
		if !ok {
			t.Errorf("the vm result carries no %s", name)
			continue
		}
		c, ok := claims.Lookup(name)
		if !ok {
			t.Errorf("vm result claim %s is not registered", name)
			continue
		}
		if c.Layer != claims.LayerVM {
			t.Errorf("%s layer = %q, want %q", name, c.Layer, claims.LayerVM)
		}
		if _, err := decodeAs(c.Type, raw); err != nil {
			t.Errorf("vm result claim %s as registered type %q: %v", name, c.Type, err)
		}
		if err := claims.Check(name, claims.ClassVerified); err != nil {
			t.Errorf("Check(%s, verified) = %v, want nil", name, err)
		}
	}
	// No name is registered that no producer emits.
	for _, name := range []string{"vtpm_boundary", "vtpm_generation", "host_class", "host_result"} {
		if _, ok := claims.Lookup(name); ok {
			t.Errorf("%s is registered but no producer emits it", name)
		}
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
		c, ok := claims.Lookup(name)
		if !ok {
			t.Fatalf("signed manifest claim %s is not registered", name)
		}
		v, err := decodeAs(c.Type, raw)
		if err != nil {
			t.Fatalf("%s as registered type %q: %v", name, c.Type, err)
		}
		if err := claims.Check(name, claims.ClassEndorsed); err != nil {
			t.Fatalf("Check(%s, endorsed) = %v, want nil", name, err)
		}
		if err := claims.Check(name, claims.ClassDeclared); !errors.Is(err, claims.ErrClassNotAllowed) {
			t.Fatalf("Check(%s, declared) = %v, want claims.ErrClassNotAllowed", name, err)
		}
		if name == "not_after" {
			if got, ok := v.(*time.Time); !ok || !got.Equal(notAfter) {
				t.Fatalf("not_after = %v, want %v", v, notAfter)
			}
		}
	}
}
