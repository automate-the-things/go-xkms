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

package keyrelease

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

const (
	formatSNP  EvidenceFormat = "test/sev-snp-report"
	formatTPM  EvidenceFormat = "test/tpm2-quote"
	classCVM                  = "confidential-vm"
	classTPM                  = "tpm"
	refValues                 = "payments-cvm-2026-12"
	resultName                = "ar-0001"
)

var testNow = time.Date(2026, 12, 10, 22, 0, 0, 0, time.UTC)

// testHostResultID identifies the host appraisal a hypervisor vTPM relies on.
const testHostResultID = "ar-host-0001"

type fakeAppraisal struct {
	resultID     string
	format       EvidenceFormat
	verified     bool
	refValues    string
	measurements map[string][]byte
	exceptions   []string
	evidenceTime time.Time
	boundKey     []byte
	binding      []byte
	rootClass    string
	boundary     string
	hostID       string
	hostAffirm   bool
}

func (a *fakeAppraisal) ResultID() string                { return a.resultID }
func (a *fakeAppraisal) Format() EvidenceFormat          { return a.format }
func (a *fakeAppraisal) Verified() bool                  { return a.verified }
func (a *fakeAppraisal) ReferenceValues() string         { return a.refValues }
func (a *fakeAppraisal) Measurements() map[string][]byte { return a.measurements }
func (a *fakeAppraisal) PolicyExceptions() []string      { return a.exceptions }
func (a *fakeAppraisal) EvidenceTime() time.Time         { return a.evidenceTime }
func (a *fakeAppraisal) BoundKey() []byte                { return a.boundKey }
func (a *fakeAppraisal) KeyBinding() []byte              { return a.binding }
func (a *fakeAppraisal) RootClass() string               { return a.rootClass }
func (a *fakeAppraisal) VTPMBoundary() string            { return a.boundary }
func (a *fakeAppraisal) HostResult() (string, bool)      { return a.hostID, a.hostAffirm }

type recordingSink struct {
	mu     sync.Mutex
	events []AuditEvent
	err    error
}

func (s *recordingSink) RecordRelease(_ context.Context, ev AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return s.err
}

func launchDigest() []byte { return []byte{0xaa, 0xbb, 0xcc} }

func testRecord() *keypolicy.Record {
	rec := keypolicy.Implicit("payments-dek", "software")
	rec.Policy = &keypolicy.Policy{
		Version: 1,
		Release: &keypolicy.ReleaseCondition{
			PlatformClasses: []string{classCVM},
			ReferenceValues: []string{refValues},
			LaunchMeasurements: []keypolicy.LaunchMeasurement{
				{Name: "launch", Digest: launchDigest()},
			},
			MaxEvidenceAgeSeconds: 300,
		},
	}
	return rec
}

func boundAppraisal(t *testing.T, pub *ecdh.PublicKey) *fakeAppraisal {
	t.Helper()
	raw := pub.Bytes()
	sum := sha512.Sum512(raw)
	return &fakeAppraisal{
		resultID:     resultName,
		format:       formatSNP,
		verified:     true,
		refValues:    refValues,
		measurements: map[string][]byte{"launch": launchDigest(), "other": {0x01}},
		evidenceTime: testNow.Add(-time.Minute),
		boundKey:     raw,
		binding:      sum[:],
		rootClass:    string(claims.RootPlatformRooted),
	}
}

func testRegistry(t *testing.T) *format.Registry {
	t.Helper()
	reg, err := format.NewRegistry(
		format.Entry{Name: formatSNP, Class: classCVM},
		format.Entry{Name: formatTPM, Class: classTPM},
	)
	require.NoError(t, err)
	return reg
}

func newTestReleaser(t *testing.T, sink AuditSink) *Releaser {
	t.Helper()
	r, err := NewReleaser(testRegistry(t), sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	return r
}

func workloadKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return priv
}

func keyMaterial(t *testing.T) []byte {
	t.Helper()
	m := make([]byte, 32)
	_, err := rand.Read(m)
	require.NoError(t, err)
	return m
}

func openRelease(t *testing.T, priv *ecdh.PrivateKey, rel *Release) ([]byte, error) {
	t.Helper()
	k, err := hpke.NewDHKEMPrivateKey(priv)
	require.NoError(t, err)
	return hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), rel.Info, rel.Ciphertext)
}

// The release suite is a suite name of the cryptographic agility contract
// (§1): ParseSuite accepts it and prints it back unchanged, and it is the
// contract's default for the key release wrap (§3).
func TestReleaseSuite_ParsesAsAContractName(t *testing.T) {
	suite, err := cryptoagility.ParseSuite(string(SuiteDHKEMP256HKDFSHA256AES256GCM))
	require.NoError(t, err)
	assert.Equal(t, string(SuiteDHKEMP256HKDFSHA256AES256GCM), suite.String())
	assert.Equal(t, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", string(SuiteDHKEMP256HKDFSHA256AES256GCM))
	assert.Equal(t, []cryptoagility.Name{suite.Name()}, cryptoagility.UseKeyReleaseWrap.Defaults())
}

// A release wraps the key with HPKE DHKEM(P-256)/HKDF-SHA-256/AES-256-GCM
// to the public key the evidence binds; only that key's holder opens it.
func TestReleaseKeyWrapsToBoundKey(t *testing.T) {
	sink := &recordingSink{}
	r := newTestReleaser(t, sink)
	priv := workloadKey(t)
	material := keyMaterial(t)

	rel, err := r.ReleaseKey(context.Background(), Request{
		Record:    testRecord(),
		Material:  material,
		Appraisal: boundAppraisal(t, priv.PublicKey()),
	})
	require.NoError(t, err)
	require.NotNil(t, rel)
	assert.Equal(t, "payments-dek", rel.KeyID)
	assert.Equal(t, resultName, rel.ResultID)
	assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
	assert.Equal(t, Info("payments-dek"), rel.Info)
	assert.NotContains(t, string(rel.Ciphertext), string(material))

	opened, err := openRelease(t, priv, rel)
	require.NoError(t, err)
	assert.Equal(t, material, opened)

	_, err = openRelease(t, workloadKey(t), rel)
	assert.Error(t, err, "a key the evidence did not bind cannot open the release")

	require.Len(t, sink.events, 1)
	ev := sink.events[0]
	assert.True(t, ev.Released)
	assert.Equal(t, "payments-dek", ev.KeyID)
	assert.Equal(t, resultName, ev.ResultID)
	assert.Equal(t, formatSNP, ev.Format)
	assert.Empty(t, ev.Reason)
	assert.Equal(t, testNow, ev.At)
}

// Evidence exactly at the maximum age still releases.
func TestReleaseKeyAtMaximumAge(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	priv := workloadKey(t)
	a := boundAppraisal(t, priv.PublicKey())
	a.evidenceTime = testNow.Add(-5 * time.Minute)

	rel, err := r.ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// Every unmet condition is a typed refusal that carries no key material,
// and every refusal is audited with the attestation result it judged.
func TestReleaseKeyRefusals(t *testing.T) {
	other := workloadKey(t)
	cases := []struct {
		name   string
		reason Reason
		record func(*keypolicy.Record)
		apprl  func(*fakeAppraisal)
	}{
		{name: "key disabled", reason: ReasonKeyUnavailable, record: func(r *keypolicy.Record) { r.Status = keypolicy.StatusDisabled }},
		{name: "no policy", reason: ReasonNoCondition, record: func(r *keypolicy.Record) { r.Policy = nil }},
		{name: "no condition", reason: ReasonNoCondition, record: func(r *keypolicy.Record) { r.Policy.Release = nil }},
		{name: "invalid condition", reason: ReasonInvalidCondition, record: func(r *keypolicy.Record) { r.Policy.Release.MaxEvidenceAgeSeconds = 0 }},
		{name: "not verified", reason: ReasonNotVerified, apprl: func(a *fakeAppraisal) { a.verified = false }},
		{name: "unregistered format", reason: ReasonUnknownFormat, apprl: func(a *fakeAppraisal) { a.format = "test/unknown" }},
		{name: "class not allowed", reason: ReasonPlatformClass, apprl: func(a *fakeAppraisal) { a.format = formatTPM }},
		{name: "root class missing", reason: ReasonRootClassMissing, apprl: func(a *fakeAppraisal) { a.rootClass = "" }},
		{name: "root class below minimum", reason: ReasonRootClassBelowMinimum, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootVirtual) }},
		{name: "reference values not named", reason: ReasonReferenceValues, apprl: func(a *fakeAppraisal) { a.refValues = "other-values" }},
		{name: "measurement missing", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { delete(a.measurements, "launch") }},
		{name: "measurement differs", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { a.measurements["launch"] = []byte{0xaa, 0xbb, 0xcd} }},
		{name: "policy exception in log", reason: ReasonPolicyException, apprl: func(a *fakeAppraisal) { a.exceptions = []string{"secure-boot-disabled"} }},
		{name: "evidence too old", reason: ReasonEvidenceStale, apprl: func(a *fakeAppraisal) { a.evidenceTime = testNow.Add(-5*time.Minute - time.Second) }},
		{name: "evidence time missing", reason: ReasonEvidenceStale, apprl: func(a *fakeAppraisal) { a.evidenceTime = time.Time{} }},
		{name: "evidence from the future", reason: ReasonEvidenceFuture, apprl: func(a *fakeAppraisal) { a.evidenceTime = testNow.Add(time.Second) }},
		{name: "binding mismatch", reason: ReasonKeyBinding, apprl: func(a *fakeAppraisal) { a.boundKey = other.PublicKey().Bytes() }},
		{name: "binding not SHA-512", reason: ReasonKeyBinding, apprl: func(a *fakeAppraisal) { a.binding = a.binding[:32] }},
		{name: "bound key not P-256", reason: ReasonKeyBinding, apprl: func(a *fakeAppraisal) {
			a.boundKey = []byte("not a key")
			sum := sha512.Sum512(a.boundKey)
			a.binding = sum[:]
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			priv := workloadKey(t)
			rec := testRecord()
			if tc.record != nil {
				tc.record(rec)
			}
			a := boundAppraisal(t, priv.PublicKey())
			if tc.apprl != nil {
				tc.apprl(a)
			}

			rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel, "a refusal returns no key material")
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, tc.reason, refusal.Reason)
			assert.Equal(t, "payments-dek", refusal.KeyID)
			assert.Equal(t, resultName, refusal.ResultID)
			assert.Contains(t, refusal.Error(), string(tc.reason))

			require.Len(t, sink.events, 1)
			ev := sink.events[0]
			assert.False(t, ev.Released)
			assert.Equal(t, tc.reason, ev.Reason)
			assert.Equal(t, resultName, ev.ResultID)
			assert.Equal(t, "payments-dek", ev.KeyID)
		})
	}
}

// virtualAppraisal is a verified virtual TPM result behind boundary.
func virtualAppraisal(t *testing.T, boundary string) *fakeAppraisal {
	t.Helper()
	a := boundAppraisal(t, workloadKey(t).PublicKey())
	a.rootClass = string(claims.RootVirtual)
	a.boundary = boundary
	return a
}

// virtualRecord accepts a virtual result behind any of boundaries.
func virtualRecord(boundaries ...string) *keypolicy.Record {
	rec := testRecord()
	rec.Policy.Release.MinRootClass = claims.RootVirtual
	rec.Policy.Release.VTPMBoundaries = boundaries
	return rec
}

// TestReleaseKey_ClassRefusalIsErrReleaseClassRefused checks that a release
// refused for the result's root class below the condition's minimum,
// including the empty minimum that means platform-rooted, or for its
// platform class, unwraps to ErrReleaseClassRefused, and that a refusal for
// any other reason does not.
func TestReleaseKey_ClassRefusalIsErrReleaseClassRefused(t *testing.T) {
	cases := []struct {
		name    string
		reason  Reason
		minimum claims.RootClass
		apprl   func(*fakeAppraisal)
	}{
		{name: "virtual below the empty minimum", reason: ReasonRootClassBelowMinimum, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootVirtual) }},
		{name: "virtual below platform-rooted", reason: ReasonRootClassBelowMinimum, minimum: claims.RootPlatformRooted, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootVirtual) }},
		{name: "platform-rooted below hardware-rooted", reason: ReasonRootClassBelowMinimum, minimum: claims.RootHardwareRooted, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootPlatformRooted) }},
		{name: "platform class not allowed", reason: ReasonPlatformClass, apprl: func(a *fakeAppraisal) { a.format = formatTPM }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestReleaser(t, &recordingSink{})
			rec := testRecord()
			rec.Policy.Release.MinRootClass = tc.minimum
			a := boundAppraisal(t, workloadKey(t).PublicKey())
			tc.apprl(a)

			rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			require.ErrorIs(t, err, ErrReleaseClassRefused)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, tc.reason, refusal.Reason)
		})
	}

	t.Run("other refusals are not class refusals", func(t *testing.T) {
		r := newTestReleaser(t, &recordingSink{})
		a := boundAppraisal(t, workloadKey(t).PublicKey())
		a.verified = false
		_, err := r.ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrReleaseClassRefused)
	})
}

func requireJudged(t *testing.T, r *Releaser, rec *keypolicy.Record, a *fakeAppraisal, want Reason) {
	t.Helper()
	pub, reason, detail := r.judge(rec, a, testNow)
	require.Equal(t, want, reason, "detail %q", detail)
	if want == "" {
		assert.NotNil(t, pub)
	} else {
		assert.Nil(t, pub)
	}
	requireReleaseDecision(t, rec, a, want)
}

// requireReleaseDecision sends the case through the public ReleaseKey and
// checks what it returns and what it audits (SPEC key release): a release
// when want is empty, otherwise a typed refusal with reason want and no key
// material; either way one audit event with the verdict, the reason and the
// attestation result's ID.
func requireReleaseDecision(t *testing.T, rec *keypolicy.Record, a *fakeAppraisal, want Reason) {
	t.Helper()
	sink := &recordingSink{}
	r := newTestReleaser(t, sink)

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
	if want == "" {
		require.NoError(t, err)
		require.NotNil(t, rel)
		assert.Equal(t, rec.KeyID, rel.KeyID)
		assert.Equal(t, a.resultID, rel.ResultID)
		assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
		assert.NotEmpty(t, rel.Ciphertext)
	} else {
		assert.Nil(t, rel, "a refusal returns no key material")
		var refusal *RefusalError
		require.True(t, errors.As(err, &refusal), "got %v", err)
		assert.Equal(t, want, refusal.Reason)
		assert.Equal(t, rec.KeyID, refusal.KeyID)
		assert.Equal(t, a.resultID, refusal.ResultID)
	}

	require.Len(t, sink.events, 1, "every release decision is audited once")
	ev := sink.events[0]
	assert.Equal(t, want == "", ev.Released, "audit verdict")
	assert.Equal(t, want, ev.Reason, "audit reason")
	assert.Equal(t, a.resultID, ev.ResultID, "audit result ID")
	assert.Equal(t, rec.KeyID, ev.KeyID)
	assert.Equal(t, a.format, ev.Format)
	assert.Equal(t, testNow, ev.At)
}

// A condition written before root classes existed, for TPM evidence, does
// not release to a virtual TPM: its empty minimum is platform-rooted.
func TestJudge_OldTPMConditionRefusesVirtual(t *testing.T) {
	sink := &recordingSink{}
	r := newTestReleaser(t, sink)
	var cond keypolicy.ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["`+refValues+
		`"],"launch_measurements":[{"name":"launch","digest":"qrvM"}],"max_evidence_age_seconds":300}`), &cond))
	rec := testRecord()
	rec.Policy.Release = &cond

	a := virtualAppraisal(t, claims.BoundaryHypervisor)
	a.format = formatTPM
	a.hostID, a.hostAffirm = testHostResultID, true
	requireJudged(t, r, rec, a, ReasonRootClassBelowMinimum)

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
	assert.Nil(t, rel)
	assert.ErrorIs(t, err, ErrReleaseClassRefused)

	a.rootClass = string(claims.RootPlatformRooted)
	a.boundary, a.hostID, a.hostAffirm = "", "", false
	requireJudged(t, r, rec, a, "")
}

// Every root class against every minimum: a result releases only at or
// above the minimum, and an empty minimum is platform-rooted.
func TestJudge_RootClassTable(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	classes := []claims.RootClass{claims.RootHardwareRooted, claims.RootPlatformRooted, claims.RootVirtual}
	want := map[claims.RootClass]map[claims.RootClass]bool{
		"":                        {claims.RootHardwareRooted: true, claims.RootPlatformRooted: true, claims.RootVirtual: false},
		claims.RootHardwareRooted: {claims.RootHardwareRooted: true, claims.RootPlatformRooted: false, claims.RootVirtual: false},
		claims.RootPlatformRooted: {claims.RootHardwareRooted: true, claims.RootPlatformRooted: true, claims.RootVirtual: false},
		claims.RootVirtual:        {claims.RootHardwareRooted: true, claims.RootPlatformRooted: true, claims.RootVirtual: true},
	}
	for minimum, row := range want {
		for _, class := range classes {
			t.Run(fmt.Sprintf("%s/min=%s", class, minimum), func(t *testing.T) {
				rec := testRecord()
				rec.Policy.Release.MinRootClass = minimum
				if minimum == claims.RootVirtual {
					rec.Policy.Release.VTPMBoundaries = []string{claims.BoundaryInGuestSVSM}
				}
				a := boundAppraisal(t, workloadKey(t).PublicKey())
				a.rootClass = string(class)
				if class == claims.RootVirtual {
					a.boundary = claims.BoundaryInGuestSVSM
				}
				expect := ReasonRootClassBelowMinimum
				if row[class] {
					expect = ""
				}
				requireJudged(t, r, rec, a, expect)
			})
		}
	}
}

// A result that names no root class, or one that is not approved, releases
// nothing, whatever the minimum.
func TestJudge_MissingClassRefused(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	for _, rec := range []*keypolicy.Record{testRecord(), virtualRecord(claims.BoundaryInGuestSVSM)} {
		a := boundAppraisal(t, workloadKey(t).PublicKey())
		a.rootClass = ""
		requireJudged(t, r, rec, a, ReasonRootClassMissing)

		rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
		assert.Nil(t, rel)
		assert.ErrorIs(t, err, ErrReleaseClassRefused)

		a.rootClass = "firmware-rooted"
		requireJudged(t, r, rec, a, ReasonRootClassBelowMinimum)
	}
}

// A virtual result releases only behind a boundary the condition lists.
func TestJudge_BoundaryNotListed(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	rec := virtualRecord(claims.BoundaryInGuestSVSM, "paravisor:openhcl")

	requireJudged(t, r, rec, virtualAppraisal(t, claims.BoundaryInGuestSVSM), "")
	requireJudged(t, r, rec, virtualAppraisal(t, "paravisor:openhcl"), "")
	for _, b := range []string{claims.BoundaryInGuestSoftware, claims.BoundaryHypervisor, "paravisor:other", ""} {
		requireJudged(t, r, rec, virtualAppraisal(t, b), ReasonVTPMBoundary)
	}

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: virtualAppraisal(t, claims.BoundaryInGuestSoftware)})
	assert.Nil(t, rel)
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal))
	assert.Equal(t, ReasonVTPMBoundary, refusal.Reason)
	assert.ErrorIs(t, err, ErrReleaseClassRefused)
}

// A virtual TPM behind the hypervisor is judged with its host: without a
// host result it is not verified.
func TestJudge_HypervisorWithoutHostResult(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	rec := virtualRecord(claims.BoundaryHypervisor)

	cases := map[string]struct {
		id     string
		affirm bool
	}{
		"no host result":            {"", false},
		"affirming without an id":   {"", true},
		"identified, not affirming": {testHostResultID, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a := virtualAppraisal(t, claims.BoundaryHypervisor)
			a.hostID, a.hostAffirm = tc.id, tc.affirm
			requireJudged(t, r, rec, a, ReasonNotVerified)

			rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal))
			assert.Equal(t, ReasonNotVerified, refusal.Reason)
			assert.NotErrorIs(t, err, ErrReleaseClassRefused)
		})
	}
}

// A virtual TPM behind the hypervisor whose host result is identified and
// affirming releases.
func TestJudge_HypervisorIdentifiedAffirmingHostReleases(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	rec := virtualRecord(claims.BoundaryHypervisor)

	a := virtualAppraisal(t, claims.BoundaryHypervisor)
	a.hostID, a.hostAffirm = testHostResultID, true
	requireJudged(t, r, rec, a, "")

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// The root class and boundary are judged after the platform class and
// before the reference values, measurements and evidence age.
func TestJudge_ClassBeforeTCBAndReferenceValues(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	spoil := func(a *fakeAppraisal) {
		a.refValues = "other-values"
		delete(a.measurements, "launch")
		a.exceptions = []string{"secure-boot-disabled"}
		a.evidenceTime = testNow.Add(-time.Hour)
	}

	a := boundAppraisal(t, workloadKey(t).PublicKey())
	spoil(a)
	a.rootClass = string(claims.RootVirtual)
	requireJudged(t, r, testRecord(), a, ReasonRootClassBelowMinimum)

	a.rootClass = ""
	requireJudged(t, r, testRecord(), a, ReasonRootClassMissing)

	b := virtualAppraisal(t, claims.BoundaryInGuestSoftware)
	spoil(b)
	requireJudged(t, r, virtualRecord(claims.BoundaryInGuestSVSM), b, ReasonVTPMBoundary)

	a.format = formatTPM
	requireJudged(t, r, testRecord(), a, ReasonPlatformClass)

	a.format = formatSNP
	a.rootClass = string(claims.RootPlatformRooted)
	requireJudged(t, r, testRecord(), a, ReasonReferenceValues)
}

// A release the audit sink cannot record is withheld.
func TestReleaseKeyAuditFailureWithholdsKey(t *testing.T) {
	sinkErr := errors.New("audit store down")
	sink := &recordingSink{err: sinkErr}
	r := newTestReleaser(t, sink)
	priv := workloadKey(t)

	rel, err := r.ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: boundAppraisal(t, priv.PublicKey())})
	assert.Nil(t, rel)
	var auditErr *AuditError
	require.True(t, errors.As(err, &auditErr))
	assert.ErrorIs(t, err, sinkErr)
}

// A refusal the audit sink cannot record still refuses, and reports both.
func TestReleaseKeyRefusalAuditFailure(t *testing.T) {
	sinkErr := errors.New("audit store down")
	r := newTestReleaser(t, &recordingSink{err: sinkErr})
	priv := workloadKey(t)
	a := boundAppraisal(t, priv.PublicKey())
	a.verified = false

	rel, err := r.ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
	assert.Nil(t, rel)
	var refusal *RefusalError
	assert.True(t, errors.As(err, &refusal))
	assert.ErrorIs(t, err, sinkErr)
}

func TestReleaseKeyRejectsMalformedRequests(t *testing.T) {
	sink := &recordingSink{}
	r := newTestReleaser(t, sink)
	priv := workloadKey(t)
	ctx := context.Background()

	_, err := r.ReleaseKey(ctx, Request{Material: keyMaterial(t), Appraisal: boundAppraisal(t, priv.PublicKey())})
	assert.ErrorIs(t, err, ErrNilRecord)
	_, err = r.ReleaseKey(ctx, Request{Record: testRecord(), Material: keyMaterial(t)})
	assert.ErrorIs(t, err, ErrNilAppraisal)
	_, err = r.ReleaseKey(ctx, Request{Record: testRecord(), Appraisal: boundAppraisal(t, priv.PublicKey())})
	assert.ErrorIs(t, err, ErrNoMaterial)
	assert.Empty(t, sink.events, "a malformed request is not a release decision")
}

func TestNewReleaserRejectsNil(t *testing.T) {
	_, err := NewReleaser(nil, &recordingSink{})
	assert.ErrorIs(t, err, ErrNilRegistry)
	_, err = NewReleaser(testRegistry(t), nil)
	assert.ErrorIs(t, err, ErrNilAuditSink)
}

// Hardware classes are the shared registry of evidence formats: a format
// registered at run time is judged by the class it was registered under.
func TestRegistry(t *testing.T) {
	reg := testRegistry(t)
	added := EvidenceFormat("test/new-tee-report")
	_, ok := reg.Class(added)
	assert.False(t, ok)

	require.NoError(t, reg.Register(format.Entry{Name: added, Class: "new-tee"}))
	class, ok := reg.Class(added)
	assert.True(t, ok)
	assert.Equal(t, "new-tee", class)
	assert.ErrorIs(t, reg.Register(format.Entry{Name: added, Class: classTPM}), format.ErrFormatConflict)
}

// The trustzone class (dice, Android key attestation) is not a release
// target: its evidence is refused even under a condition that names it.
func TestReleaseKeyRefusesTrustZoneEvidence(t *testing.T) {
	const formatDICE = EvidenceFormat("dice")
	reg := testRegistry(t)
	require.NoError(t, reg.Register(format.Entry{Name: formatDICE, Class: "trustzone"}))
	sink := &recordingSink{}
	r, err := NewReleaser(reg, sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)

	rec := testRecord()
	rec.Policy.Release.PlatformClasses = []string{classCVM, "trustzone"}
	a := boundAppraisal(t, workloadKey(t).PublicKey())
	a.format = formatDICE

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
	assert.Nil(t, rel)
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal), "got %v", err)
	assert.Equal(t, ReasonClassUnsupported, refusal.Reason)
	assert.ErrorIs(t, err, ErrReleaseClassUnsupported, "an unsupported class is told apart from a policy mismatch")
	assert.Contains(t, refusal.Error(), "not a release target")
	require.Len(t, sink.events, 1)
	assert.False(t, sink.events[0].Released)
	assert.Equal(t, string(ReasonClassUnsupported), string(sink.events[0].Reason), "the audit records the unsupported-class refusal")
}
