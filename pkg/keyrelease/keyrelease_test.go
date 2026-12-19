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
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

const (
	formatSNP EvidenceFormat = "test/sev-snp-report"
	formatTPM EvidenceFormat = "test/tpm2-quote"
	// formatCVMReport is a confidential-VM format of classCVM, so it binds
	// by the protocol binding; formatOtherTEE a format of the sev-snp class,
	// which binds by it too.
	formatCVMReport EvidenceFormat = formatTDXQuote
	formatOtherTEE  EvidenceFormat = "test/other-tee-report"
	classOtherTEE                  = platformClassSEVSNP
	classCVM                       = "confidential-vm"
	classTPM                       = "tpm"
	refValues                      = "payments-cvm-2026-12"
	resultName                     = "ar-0001"
)

var testNow = time.Date(2026, 12, 10, 22, 0, 0, 0, time.UTC)

// testIssuedAt is when a test's release nonce was issued: just before its
// evidence was produced.
var testIssuedAt = testNow.Add(-time.Minute - time.Second)

// testNonce is the release nonce a test's request presents and its
// evidence binds.
var testNonce = bytes.Repeat([]byte{0x5a}, NonceSize)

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
	hostResult   *HostAppraisal
	params       Params
	// nonce is the nonce the evidence binds; nil stands for testNonce.
	nonce []byte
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
func (a *fakeAppraisal) HostResult() *HostAppraisal      { return a.hostResult }
func (a *fakeAppraisal) BindingParams() Params           { return a.params }

func (a *fakeAppraisal) Nonce() []byte {
	if a.nonce == nil {
		return testNonce
	}
	return a.nonce
}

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
		params:       Params{BindingHash: DefaultBindingHash, Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}},
	}
}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	reg := NewRegistry()
	require.NoError(t, reg.Register(formatSNP, classCVM))
	require.NoError(t, reg.Register(formatTPM, classTPM))
	require.NoError(t, reg.Register(formatCVMReport, classCVM))
	require.NoError(t, reg.Register(formatOtherTEE, classOtherTEE))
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
		Nonce:         testNonce,
		NonceIssuedAt: testIssuedAt,
		Record:        testRecord(),
		Material:      material,
		Appraisal:     boundAppraisal(t, priv.PublicKey()),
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

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// A TPM quote's binding is the SHA-512 digest of the raw key, which does not
// cover the nonce, so a quote with no production time is refused as stale
// even when it echoes the freshly consumed nonce: an old quote for the same
// recipient key, replayed with a fresh nonce, releases nothing. Evidence
// whose protocol binding the releaser computes over the nonce needs no
// production time, and its age is the nonce's (contract §3).
func TestReleaseKey_NonceReplayWithoutEvidenceTimeRefused(t *testing.T) {
	challenges := NewChallengeStore(time.Minute, func() time.Time { return testNow.Add(-10 * time.Second) })
	ch, err := challenges.Issue("acme", "workload", "payments-dek")
	require.NoError(t, err)
	issued, err := challenges.Consume("acme", "workload", "payments-dek", ch.Nonce)
	require.NoError(t, err)
	priv := workloadKey(t)

	t.Run("raw-key binding refused", func(t *testing.T) {
		sink := &recordingSink{}
		rec := testRecord()
		rec.Policy.Release.PlatformClasses = []string{classTPM}
		a := boundAppraisal(t, priv.PublicKey())
		a.format = formatTPM
		a.evidenceTime = time.Time{}
		a.nonce = ch.Nonce
		rel, err := newTestReleaser(t, sink).ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a, Nonce: ch.Nonce, NonceIssuedAt: issued})
		assert.Nil(t, rel)
		var refusal *RefusalError
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, ReasonEvidenceStale, refusal.Reason)
		assert.Contains(t, refusal.Error(), "evidence time missing")
		require.Len(t, sink.events, 1)
		assert.Equal(t, ReasonEvidenceStale, sink.events[0].Reason)
	})

	t.Run("protocol binding releases", func(t *testing.T) {
		a := protocolBound(t, priv.PublicKey())
		a.evidenceTime = time.Time{}
		rel, err := newTestReleaser(t, &recordingSink{}).ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: a, Nonce: testNonce, NonceIssuedAt: issued})
		require.NoError(t, err)
		require.NotNil(t, rel)

		stale := protocolBound(t, priv.PublicKey())
		stale.evidenceTime = time.Time{}
		rel, err = newTestReleaser(t, &recordingSink{}).ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: stale, Nonce: testNonce, NonceIssuedAt: testNow.Add(-5*time.Minute - time.Second)})
		assert.Nil(t, rel)
		var refusal *RefusalError
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, ReasonEvidenceStale, refusal.Reason)
	})
}

// Evidence age is measured from the nonce's issue, the server timestamp
// ChallengeStore.Consume returns (contract §3, #3402): with a two-minute
// maximum, a nonce issued three minutes ago and still unexpired refuses the
// release even though the evidence claims it was produced five seconds ago,
// and the same evidence on a nonce issued a minute ago releases.
func TestReleaseKey_AgeMeasuredFromNonceIssue(t *testing.T) {
	rec := testRecord()
	rec.Policy.Release.MaxEvidenceAgeSeconds = 120

	cases := []struct {
		name      string
		nonceAge  time.Duration
		reason    Reason
		evidenceT time.Duration
	}{
		{"nonce older than the maximum", 3 * time.Minute, ReasonEvidenceStale, 5 * time.Second},
		{"nonce at the maximum", 2 * time.Minute, "", 5 * time.Second},
		{"nonce within the maximum", time.Minute, "", 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			challenges := NewChallengeStore(5*time.Minute, clock.now)
			ch, err := challenges.Issue("acme", "workload", "payments-dek")
			require.NoError(t, err)
			clock.add(tc.nonceAge)
			issued, err := challenges.Consume("acme", "workload", "payments-dek", ch.Nonce)
			require.NoError(t, err, "the nonce is still valid")
			require.Equal(t, ch.IssuedAt, issued)

			r, err := NewReleaser(testRegistry(t), &recordingSink{}, WithClock(clock.now))
			require.NoError(t, err)
			priv := workloadKey(t)
			a := boundAppraisal(t, priv.PublicKey())
			a.evidenceTime = clock.now().Add(-tc.evidenceT)
			a.nonce = ch.Nonce

			rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a, Nonce: ch.Nonce, NonceIssuedAt: issued})
			if tc.reason == "" {
				require.NoError(t, err)
				require.NotNil(t, rel)
				return
			}
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, tc.reason, refusal.Reason)
		})
	}
}

// A request without the server's nonce issue time, or with one later than
// the clock, releases nothing.
func TestReleaseKey_NoNonceIssueTimeRefused(t *testing.T) {
	for name, issued := range map[string]time.Time{"zero": {}, "future": testNow.Add(time.Second)} {
		t.Run(name, func(t *testing.T) {
			r := newTestReleaser(t, &recordingSink{})
			priv := workloadKey(t)
			rel, err := r.ReleaseKey(context.Background(), Request{Record: testRecord(), Material: keyMaterial(t), Appraisal: boundAppraisal(t, priv.PublicKey()), Nonce: testNonce, NonceIssuedAt: issued})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonEvidenceStale, refusal.Reason)
		})
	}
}

// The nonce issue time a request carries times the nonce it presents, so
// it says how old the evidence is only when the evidence binds that same
// nonce. A request whose nonce is missing or is not the one the appraisal
// found bound releases nothing, however fresh the presented nonce is.
func TestReleaseKey_NonceMustBeTheAppraisals(t *testing.T) {
	other := bytes.Repeat([]byte{0xa5}, NonceSize)
	for name, tc := range map[string]struct {
		presented []byte
		bound     []byte
	}{
		"another nonce":         {presented: other, bound: testNonce},
		"no presented nonce":    {presented: nil, bound: testNonce},
		"evidence binds none":   {presented: testNonce, bound: []byte{}},
		"neither names a nonce": {presented: nil, bound: []byte{}},
	} {
		t.Run(name, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			priv := workloadKey(t)
			a := boundAppraisal(t, priv.PublicKey())
			a.nonce = tc.bound
			rel, err := r.ReleaseKey(context.Background(), Request{
				Record:        testRecord(),
				Material:      keyMaterial(t),
				Appraisal:     a,
				Nonce:         tc.presented,
				NonceIssuedAt: testIssuedAt,
			})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonKeyBinding, refusal.Reason)
			require.Len(t, sink.events, 1)
			assert.False(t, sink.events[0].Released)
			assert.Equal(t, ReasonKeyBinding, sink.events[0].Reason)
		})
	}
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
		{name: "invalid condition", reason: ReasonInvalidCondition, record: func(r *keypolicy.Record) { r.Policy.Release.MaxEvidenceAgeSeconds = -1 }},
		{name: "invalid condition zero age", reason: ReasonInvalidCondition, record: func(r *keypolicy.Record) { r.Policy.Release.MaxEvidenceAgeSeconds = 0 }},
		{name: "not verified", reason: ReasonNotVerified, apprl: func(a *fakeAppraisal) { a.verified = false }},
		{name: "unregistered format", reason: ReasonUnknownFormat, apprl: func(a *fakeAppraisal) { a.format = "test/unknown" }},
		{name: "class not allowed", reason: ReasonPlatformClass, apprl: func(a *fakeAppraisal) { a.format = formatTPM }},
		{name: "root class missing", reason: ReasonRootClassMissing, apprl: func(a *fakeAppraisal) { a.rootClass = "" }},
		{name: "root class below minimum", reason: ReasonRootClassBelowMinimum, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootVirtual) }},
		{name: "reference values not named", reason: ReasonReferenceValues, apprl: func(a *fakeAppraisal) { a.refValues = "other-values" }},
		{name: "measurement missing", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { delete(a.measurements, "launch") }},
		{name: "measurement differs", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { a.measurements["launch"] = []byte{0xaa, 0xbb, 0xcd} }},
		{name: "policy exception in log", reason: ReasonPolicyException, apprl: func(a *fakeAppraisal) { a.exceptions = []string{"secure-boot-disabled"} }},
		{name: "evidence time missing", reason: ReasonEvidenceStale, apprl: func(a *fakeAppraisal) { a.evidenceTime = time.Time{} }},
		{name: "evidence too old", reason: ReasonEvidenceStale, apprl: func(a *fakeAppraisal) { a.evidenceTime = testNow.Add(-5*time.Minute - time.Second) }},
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

			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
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

func requireJudged(t *testing.T, r *Releaser, rec *keypolicy.Record, a *fakeAppraisal, want Reason) {
	t.Helper()
	pub, suite, reason, detail := r.judge(rec, a, testNonce, testIssuedAt, testNow)
	require.Equal(t, want, reason, "detail %q", detail)
	if want == "" {
		assert.NotNil(t, pub)
		assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, suite)
	} else {
		assert.Nil(t, pub)
		assert.Empty(t, suite)
	}
	requireReleaseDecision(t, r, rec, a, want)
}

// requireReleaseDecision sends the case through the public ReleaseKey, on a
// releaser with r's registry, and checks what it returns and what it audits:
// a release when want is empty, otherwise a typed refusal with reason want
// and no key material; either way one audit event with the verdict, the
// reason and the attestation result's ID.
func requireReleaseDecision(t *testing.T, r *Releaser, rec *keypolicy.Record, a *fakeAppraisal, want Reason) {
	t.Helper()
	sink := &recordingSink{}
	rr, err := NewReleaser(r.registry, sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)

	rel, err := rr.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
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
	a.hostResult = affirmingHost()
	requireJudged(t, r, rec, a, ReasonRootClassBelowMinimum)

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
	assert.Nil(t, rel)
	assert.ErrorIs(t, err, ErrReleaseClassRefused)

	a.rootClass = string(claims.RootPlatformRooted)
	a.boundary, a.hostResult = "", nil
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

		rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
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

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: virtualAppraisal(t, claims.BoundaryInGuestSoftware)})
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

	a := virtualAppraisal(t, claims.BoundaryHypervisor)
	requireJudged(t, r, rec, a, ReasonNotVerified)

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
	assert.Nil(t, rel)
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal))
	assert.Equal(t, ReasonNotVerified, refusal.Reason)
	assert.NotErrorIs(t, err, ErrReleaseClassRefused)

	a.hostResult = affirmingHost()
	requireJudged(t, r, rec, a, "")
}

// A condition stored with a repeated vTPM boundary before writes refused one
// is still judged by the release: an eligible appraisal receives a release
// its bound key opens, and the audit records it as released.
func TestReleaseKey_StoredRepeatedBoundaryReleases(t *testing.T) {
	sink := &recordingSink{}
	r := newTestReleaser(t, sink)
	rec := virtualRecord(claims.BoundaryHypervisor, claims.BoundaryHypervisor)
	priv := workloadKey(t)
	a := boundAppraisal(t, priv.PublicKey())
	a.rootClass = string(claims.RootVirtual)
	a.boundary = claims.BoundaryHypervisor
	a.hostResult = affirmingHost()
	material := keyMaterial(t)

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: material, Appraisal: a})
	require.NoError(t, err)
	require.NotNil(t, rel)
	opened, err := openRelease(t, priv, rel)
	require.NoError(t, err)
	assert.Equal(t, material, opened)

	require.Len(t, sink.events, 1)
	assert.True(t, sink.events[0].Released)
	assert.Empty(t, sink.events[0].Reason)
	assert.Equal(t, "payments-dek", sink.events[0].KeyID)
}

// A hypervisor vTPM whose host binding quote binds a suite offer is held to
// that offer as confidential-VM evidence is: a valid result bound by the
// SHA-512 digest of its key releases nothing when the offer names no suite
// this build seals with, and releases when the offer names one. An absent
// offer takes the agility contract's choice (cryptoagility.Choose) and
// releases.
func TestReleaseKey_TPMBindingJudgesTheOffer(t *testing.T) {
	cases := []struct {
		name   string
		suites []Suite
		want   Reason
	}{
		{"no usable suite", []Suite{"DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM"}, ReasonNoAllowedAlgorithm},
		{"absent offer takes the default suite", nil, ""},
		{"sealed suite offered second", []Suite{"DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", SuiteDHKEMP256HKDFSHA256AES256GCM}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestReleaser(t, &recordingSink{})
			rec := virtualRecord(claims.BoundaryHypervisor)
			rec.Policy.Release.PlatformClasses = []string{classTPM}
			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.format = formatTPM
			a.rootClass = string(claims.RootVirtual)
			a.boundary = claims.BoundaryHypervisor
			a.hostResult = affirmingHost()
			a.params.Suites = tc.suites
			requireJudged(t, r, rec, a, tc.want)
		})
	}
}

// affirmingHost is a verified, affirming host result rooted in a manufacturer's TPM.
func affirmingHost() *HostAppraisal {
	return &HostAppraisal{
		ResultID:  "ar-host-0001",
		Verified:  true,
		Affirming: true,
		HostClass: claims.HostClassNone,
		RootClass: string(claims.RootHardwareRooted),
	}
}

func TestJudge_HostResultJudged(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	rec := virtualRecord(claims.BoundaryHypervisor)
	tests := []struct {
		name  string
		edit  func(h *HostAppraisal)
		want  Reason
		class bool
	}{
		{"no result id", func(h *HostAppraisal) { h.ResultID = "" }, ReasonNotVerified, false},
		{"not verified", func(h *HostAppraisal) { h.Verified = false }, ReasonNotVerified, false},
		{"verified, not affirming", func(h *HostAppraisal) { h.Affirming = false }, ReasonNotVerified, false},
		{"affirming, not verified", func(h *HostAppraisal) { h.Verified = false; h.Affirming = true }, ReasonNotVerified, false},
		{"no host class", func(h *HostAppraisal) { h.HostClass = "" }, ReasonNotVerified, false},
		{"unknown host class", func(h *HostAppraisal) { h.HostClass = "sgx" }, ReasonNotVerified, false},
		{"no root class", func(h *HostAppraisal) { h.RootClass = "" }, ReasonRootClassMissing, true},
		{"unknown root class", func(h *HostAppraisal) { h.RootClass = "firmware-rooted" }, ReasonRootClassBelowMinimum, true},
		{"virtual host", func(h *HostAppraisal) { h.RootClass = string(claims.RootVirtual) }, ReasonRootClassBelowMinimum, true},
		{"platform-rooted host", func(h *HostAppraisal) { h.RootClass = string(claims.RootPlatformRooted) }, "", false},
		{"sev-snp host", func(h *HostAppraisal) { h.HostClass = claims.HostClassSEVSNP }, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := virtualAppraisal(t, claims.BoundaryHypervisor)
			a.hostResult = affirmingHost()
			tc.edit(a.hostResult)
			requireJudged(t, r, rec, a, tc.want)
			if tc.want == "" {
				return
			}
			// Each case audits to its own sink: the one refusal names the
			// guest's appraisal result, never the host's (SPEC: every refusal
			// names the attestation result) (#3434).
			sink := &recordingSink{}
			rel, err := newTestReleaser(t, sink).ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal))
			assert.Equal(t, tc.want, refusal.Reason)
			assert.Equal(t, resultName, refusal.ResultID)
			assert.Equal(t, tc.class, errors.Is(err, ErrReleaseClassRefused))

			require.Len(t, sink.events, 1)
			ev := sink.events[0]
			assert.False(t, ev.Released)
			assert.Equal(t, resultName, ev.ResultID)
			assert.NotEqual(t, a.hostResult.ResultID, ev.ResultID)
			assert.Equal(t, "payments-dek", ev.KeyID)
			assert.Equal(t, tc.want, ev.Reason)
		})
	}
}

// An eligible vTPM result is released through ReleaseKey, wrapped to the
// bound key, and audited once as released; a result whose boundary the
// condition does not list is refused with a typed refusal and audited once
// as refused.
func TestReleaseKey_VirtualAudited(t *testing.T) {
	released := []struct {
		name     string
		boundary string
		host     *HostAppraisal
		accepted []string
		format   EvidenceFormat // the appraisal's format; empty keeps formatSNP
		classes  []string       // the condition's platform classes; empty keeps classCVM
	}{
		{"in-guest svsm", claims.BoundaryInGuestSVSM, nil, []string{claims.BoundaryInGuestSVSM}, "", nil},
		{"paravisor", "paravisor:openhcl", nil, []string{claims.BoundaryInGuestSVSM, "paravisor:openhcl"}, "", nil},
		{"hypervisor with host result", claims.BoundaryHypervisor, affirmingHost(), []string{claims.BoundaryHypervisor}, "", nil},
		// The hypervisor vTPM path of SPEC virtual-tpm-appraisal: a TPM quote
		// of the guest's vTPM, a tpm platform class, a listed hypervisor
		// boundary and a verified host result.
		{"hypervisor tpm quote", claims.BoundaryHypervisor, affirmingHost(), []string{claims.BoundaryHypervisor}, formatTPM, []string{classTPM}},
	}
	for _, tc := range released {
		t.Run("released/"+tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			priv := workloadKey(t)
			material := keyMaterial(t)
			a := boundAppraisal(t, priv.PublicKey())
			a.rootClass = string(claims.RootVirtual)
			a.boundary = tc.boundary
			a.hostResult = tc.host
			if tc.format != "" {
				a.format = tc.format
			}
			rec := virtualRecord(tc.accepted...)
			if tc.classes != nil {
				rec.Policy.Release.PlatformClasses = tc.classes
			}

			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: material, Appraisal: a})
			require.NoError(t, err)
			require.NotNil(t, rel)
			assert.Equal(t, resultName, rel.ResultID)
			opened, err := openRelease(t, priv, rel)
			require.NoError(t, err)
			assert.Equal(t, material, opened)

			require.Len(t, sink.events, 1)
			ev := sink.events[0]
			assert.True(t, ev.Released)
			assert.Equal(t, resultName, ev.ResultID)
			assert.Equal(t, "payments-dek", ev.KeyID)
			assert.Equal(t, a.format, ev.Format)
			assert.Empty(t, ev.Reason)
		})
	}

	for _, b := range []string{claims.BoundaryInGuestSoftware, claims.BoundaryHypervisor, "paravisor:other", ""} {
		t.Run("refused/"+b, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			rec := virtualRecord(claims.BoundaryInGuestSVSM, "paravisor:openhcl")

			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: virtualAppraisal(t, b)})
			assert.Nil(t, rel, "a refusal returns no key material")
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonVTPMBoundary, refusal.Reason)
			assert.Equal(t, resultName, refusal.ResultID)
			assert.ErrorIs(t, err, ErrReleaseClassRefused)

			require.Len(t, sink.events, 1)
			ev := sink.events[0]
			assert.False(t, ev.Released)
			assert.Equal(t, ReasonVTPMBoundary, ev.Reason)
			assert.Equal(t, resultName, ev.ResultID)
			assert.Equal(t, "payments-dek", ev.KeyID)
		})
	}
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

// The binding is judged before the class policy (steps 6 and 7 of the
// decision): evidence that binds another recipient key and is also below the
// minimum root class, or outside the accepted boundaries, is refused and
// audited as a binding mismatch through ReleaseKey.
func TestReleaseKey_BindingBeforeClass(t *testing.T) {
	other := workloadKey(t)
	cases := []struct {
		name string
		rec  *keypolicy.Record
		a    func(*testing.T) *fakeAppraisal
	}{
		{"root class below minimum", testRecord(), func(t *testing.T) *fakeAppraisal {
			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.rootClass = string(claims.RootVirtual)
			return a
		}},
		{"root class missing", testRecord(), func(t *testing.T) *fakeAppraisal {
			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.rootClass = ""
			return a
		}},
		{"platform class not allowed", testRecord(), func(t *testing.T) *fakeAppraisal {
			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.format = formatTPM
			return a
		}},
		{"boundary not accepted", virtualRecord(claims.BoundaryInGuestSVSM), func(t *testing.T) *fakeAppraisal {
			return virtualAppraisal(t, claims.BoundaryInGuestSoftware)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			a := tc.a(t)
			a.boundKey = other.PublicKey().Bytes()

			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: tc.rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel, "a refusal returns no key material")
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonKeyBinding, refusal.Reason)
			assert.Equal(t, resultName, refusal.ResultID)

			require.Len(t, sink.events, 1)
			ev := sink.events[0]
			assert.False(t, ev.Released)
			assert.Equal(t, ReasonKeyBinding, ev.Reason)
			assert.Equal(t, resultName, ev.ResultID)
		})
	}
}

// protocolAppraisal is a confidential-VM appraisal whose report data is the
// protocol's binding (contract §3), not the SHA-512 digest of the raw key.
type protocolAppraisal struct {
	*fakeAppraisal
}

// protocolBound returns an appraisal binding pub by BindingDigest over the
// challenge parameters, the test nonce and pub's DER encoding.
func protocolBound(t *testing.T, pub *ecdh.PublicKey) *protocolAppraisal {
	t.Helper()
	a := boundAppraisal(t, pub)
	params := Params{BindingHash: DefaultBindingHash, Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	a.binding, err = BindingDigest(params, testNonce, spki)
	require.NoError(t, err)
	a.format, a.params = formatCVMReport, params
	return &protocolAppraisal{fakeAppraisal: a}
}

// Confidential-VM evidence that binds the recipient key by the protocol's
// BindingDigest releases to that key, and a class it may not release under
// is refused for its class, never as a key-binding mismatch. The same
// evidence naming another key is still a key-binding refusal.
func TestReleaseKey_ProtocolBindingJudged(t *testing.T) {
	ctx := context.Background()
	priv := workloadKey(t)
	material := keyMaterial(t)

	r := newTestReleaser(t, &recordingSink{})
	rel, err := r.ReleaseKey(ctx, Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: material, Appraisal: protocolBound(t, priv.PublicKey())})
	require.NoError(t, err)
	got, err := openRelease(t, priv, rel)
	require.NoError(t, err)
	assert.Equal(t, material, got)

	cases := []struct {
		name   string
		mutate func(*protocolAppraisal)
		want   Reason
	}{
		{"platform class not allowed", func(a *protocolAppraisal) { a.format = formatOtherTEE }, ReasonPlatformClass},
		{"root class below minimum", func(a *protocolAppraisal) { a.rootClass = string(claims.RootVirtual) }, ReasonRootClassBelowMinimum},
		{"root class missing", func(a *protocolAppraisal) { a.rootClass = "" }, ReasonRootClassMissing},
		{"other key", func(a *protocolAppraisal) { a.boundKey = workloadKey(t).PublicKey().Bytes() }, ReasonKeyBinding},
		{"other parameters", func(a *protocolAppraisal) { a.params.BindingHash = "SHA-384" }, ReasonKeyBinding},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			a := protocolBound(t, priv.PublicKey())
			tc.mutate(a)
			rel, err := r.ReleaseKey(ctx, Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, tc.want, refusal.Reason)
			require.Len(t, sink.events, 1)
			assert.Equal(t, tc.want, sink.events[0].Reason)
		})
	}
}

// rebind returns a re-bound to its key by BindingDigest over params, so the
// binding itself holds and only the parameters are judged.
func rebind(t *testing.T, a *protocolAppraisal, params Params) *protocolAppraisal {
	t.Helper()
	pub, err := ecdh.P256().NewPublicKey(a.boundKey)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	a.params = params
	if a.binding, err = BindingDigest(params, testNonce, spki); err != nil {
		a.binding = make([]byte, ReportDataSize)
	}
	return a
}

// A binding hash this build does not compute is refused as no allowed
// algorithm, never as a key-binding mismatch, and so is a bound offer that
// does not name the suite the release is wrapped with: a caller that offers
// suites is never wrapped with one it did not offer. An absent offer is not
// a refusal; TestReleaseKey_AbsentOfferReleases covers it.
func TestReleaseKey_ProtocolBindingAlgorithms(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		params Params
	}{
		{"unsupported binding hash", Params{BindingHash: "SHA3-512", Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}}},
		{"suite not offered", Params{BindingHash: DefaultBindingHash, Suites: []Suite{"DHKEM-X25519/HKDF-SHA-256/CHACHA20-POLY1305"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			a := rebind(t, protocolBound(t, workloadKey(t).PublicKey()), tc.params)
			rel, err := r.ReleaseKey(ctx, Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonNoAllowedAlgorithm, refusal.Reason)
			assert.ErrorIs(t, err, ErrNoAllowedAlgorithm)
			require.Len(t, sink.events, 1)
			assert.Equal(t, ReasonNoAllowedAlgorithm, sink.events[0].Reason)
		})
	}

}

// seal wraps with the suite it is given and refuses one it cannot seal
// with, so a negotiated suite is never silently replaced by another.
func TestSeal_UsesTheChosenSuite(t *testing.T) {
	priv := workloadKey(t)
	rel, err := seal(priv.PublicKey(), SuiteDHKEMP256HKDFSHA256AES256GCM, "payments-dek", "result-1", keyMaterial(t))
	require.NoError(t, err)
	assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)

	rel, err = seal(priv.PublicKey(), "DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", "payments-dek", "result-1", keyMaterial(t))
	require.Error(t, err)
	assert.Nil(t, rel)
	rel, err = seal(priv.PublicKey(), "", "payments-dek", "result-1", keyMaterial(t))
	require.Error(t, err)
	assert.Nil(t, rel)
}

// An absent suite offer means the default (contract §3, Suites): the
// agility contract's choice (cryptoagility.Choose), the use's default
// DHKEM-P-256/HKDF-SHA-256/AES-256-GCM when it is allowed, otherwise the
// strongest allowed suite. An otherwise eligible release succeeds on both
// binding paths, wrapped with the default. A caller that needs a
// post-quantum or hybrid wrap offers it, and an offer naming only suites
// this build does not seal with is refused
// (TestReleaseKey_ProtocolBindingAlgorithms).
func TestReleaseKey_AbsentOfferReleases(t *testing.T) {
	t.Run("protocol binding", func(t *testing.T) {
		r := newTestReleaser(t, &recordingSink{})
		priv := workloadKey(t)
		material := keyMaterial(t)
		a := rebind(t, protocolBound(t, priv.PublicKey()), Params{BindingHash: DefaultBindingHash})
		rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: material, Appraisal: a})
		require.NoError(t, err)
		assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
		got, err := openRelease(t, priv, rel)
		require.NoError(t, err)
		assert.Equal(t, material, got)
	})
	t.Run("raw-key binding", func(t *testing.T) {
		r := newTestReleaser(t, &recordingSink{})
		priv := workloadKey(t)
		material := keyMaterial(t)
		a := boundAppraisal(t, priv.PublicKey())
		a.params.Suites = nil
		rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: material, Appraisal: a})
		require.NoError(t, err)
		assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
		got, err := openRelease(t, priv, rel)
		require.NoError(t, err)
		assert.Equal(t, material, got)
	})
}

// The raw-key (TPM) binding path judges the appraised binding hash as the
// protocol path does: an empty or unsupported hash is refused and audited
// as ReasonNoAllowedAlgorithm, however well the key digest matches.
func TestReleaseKey_TPMBindingJudgesTheBindingHash(t *testing.T) {
	for _, hash := range []string{"", "SHA3-512", "SHA-256"} {
		t.Run(hash, func(t *testing.T) {
			sink := &recordingSink{}
			r := newTestReleaser(t, sink)
			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.format = formatTPM
			a.params.BindingHash = hash
			rec := testRecord()
			rec.Policy.Release.PlatformClasses = []string{classTPM}
			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonNoAllowedAlgorithm, refusal.Reason)
			assert.ErrorIs(t, err, ErrNoAllowedAlgorithm)
			require.Len(t, sink.events, 1)
			assert.Equal(t, ReasonNoAllowedAlgorithm, sink.events[0].Reason)
		})
	}
}

// boundVTPMAppraisal is confidential-VM evidence in its bound-vTPM form: the
// report data binds the vTPM attestation key, which the Verifier found
// certifies the recipient key.
type boundVTPMAppraisal struct {
	*fakeAppraisal
	ak, certified []byte
}

func (a *boundVTPMAppraisal) VTPMAttestationKey() []byte { return a.ak }
func (a *boundVTPMAppraisal) VTPMKeyBinding() []byte     { return a.certified }

// certifiedDigest is the SHA-512 digest of key's raw form, the recipient
// key a vTPM attestation key certified.
func certifiedDigest(key *ecdh.PublicKey) []byte {
	sum := sha512.Sum512(key.Bytes())
	return sum[:]
}

// An SEV-SNP report with a bound vTPM binds the vTPM attestation key, not
// the recipient key: the release judges the report data against that key's
// VTPMBindingDigest, computed here independently, and releases; report data
// over another attestation key, or over the recipient key, is refused.
func TestReleaseKey_BoundVTPMChainReleases(t *testing.T) {
	reg := testRegistry(t)
	require.NoError(t, reg.Register(formatSEVSNPReport, classCVM))
	r, err := NewReleaser(reg, &recordingSink{}, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)

	akSPKI := func(t *testing.T) []byte {
		t.Helper()
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
		require.NoError(t, err)
		return der
	}
	priv := workloadKey(t)
	material := keyMaterial(t)
	ak := akSPKI(t)
	params := Params{BindingHash: DefaultBindingHash, Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}}
	newAppraisal := func(boundAK []byte) *boundVTPMAppraisal {
		a := boundAppraisal(t, priv.PublicKey())
		a.format, a.params = formatSEVSNPReport, params
		var err error
		a.binding, err = VTPMBindingDigest(params, testNonce, boundAK)
		require.NoError(t, err)
		return &boundVTPMAppraisal{fakeAppraisal: a, ak: ak, certified: certifiedDigest(priv.PublicKey())}
	}

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: material, Appraisal: newAppraisal(ak)})
	require.NoError(t, err)
	got, err := openRelease(t, priv, rel)
	require.NoError(t, err)
	assert.Equal(t, material, got)

	other := newAppraisal(akSPKI(t))
	_, err = r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: other})
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal), "got %v", err)
	assert.Equal(t, ReasonKeyBinding, refusal.Reason)

	recipient := protocolBound(t, priv.PublicKey())
	recipient.format = formatSEVSNPReport
	_, err = r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: &boundVTPMAppraisal{fakeAppraisal: recipient.fakeAppraisal, ak: ak, certified: certifiedDigest(priv.PublicKey())}})
	require.True(t, errors.As(err, &refusal), "got %v", err)
	assert.Equal(t, ReasonKeyBinding, refusal.Reason)
}

// A bound vTPM whose attestation key the report data binds correctly still
// releases only to the recipient key that attestation key certified: a
// certification of another key, or none, is refused and audited as a key
// binding mismatch, and nothing is sealed.
func TestReleaseKey_BoundVTPMWrongRecipientRefused(t *testing.T) {
	akKey, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	ak, err := x509.MarshalPKIXPublicKey(akKey.PublicKey())
	require.NoError(t, err)
	params := Params{BindingHash: DefaultBindingHash, Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}}
	recipient := workloadKey(t)
	for name, certified := range map[string][]byte{
		"another key certified": certifiedDigest(workloadKey(t).PublicKey()),
		"no certification":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			reg := testRegistry(t)
			require.NoError(t, reg.Register(formatSEVSNPReport, classCVM))
			sink := &recordingSink{}
			r, err := NewReleaser(reg, sink, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)
			a := boundAppraisal(t, recipient.PublicKey())
			a.format, a.params = formatSEVSNPReport, params
			a.binding, err = VTPMBindingDigest(params, testNonce, ak)
			require.NoError(t, err)
			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: &boundVTPMAppraisal{fakeAppraisal: a, ak: ak, certified: certified}})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonKeyBinding, refusal.Reason)
			require.Len(t, sink.events, 1)
			assert.Equal(t, ReasonKeyBinding, sink.events[0].Reason)
		})
	}
}

// Confidential-VM evidence must bind the key by the protocol's binding
// digest: an appraisal of an SEV-SNP report or a TDX quote that is not a
// bound by the protocol digest is refused, even when its binding is the SHA-512 digest
// of the key, since that leaves the nonce and the offer unbound.
func TestReleaseKey_ConfidentialVMNeedsProtocolBinding(t *testing.T) {
	for _, format := range []EvidenceFormat{formatSEVSNPReport, formatTDXQuote} {
		t.Run(string(format), func(t *testing.T) {
			reg := testRegistry(t)
			require.NoError(t, reg.Register(format, classCVM))
			sink := &recordingSink{}
			r, err := NewReleaser(reg, sink, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)

			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.format = format
			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonKeyBinding, refusal.Reason)
			require.Len(t, sink.events, 1)
			assert.False(t, sink.events[0].Released)

			p := protocolBound(t, workloadKey(t).PublicKey())
			p.format = format
			_, err = r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: p})
			require.NoError(t, err, "the same format bound by the protocol digest releases")
		})
	}
}

// A confidential-VM appraisal not bound by the protocol digest is refused for
// its key binding even when it names a vTPM boundary: the boundary is a
// string the appraisal reports, not proof of what the report data binds.
func TestReleaseKey_ConfidentialVMBoundaryDoesNotSelectTPMBinding(t *testing.T) {
	for _, format := range []EvidenceFormat{formatSEVSNPReport, formatTDXQuote} {
		t.Run(string(format), func(t *testing.T) {
			reg := testRegistry(t)
			require.NoError(t, reg.Register(format, classCVM))
			r, err := NewReleaser(reg, &recordingSink{}, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)

			// The appraisal names a vTPM boundary and carries the SHA-512
			// digest of the raw key, which binds neither the nonce nor the
			// offer: a boundary string alone never selects the TPM binding.
			priv := workloadKey(t)
			rec := virtualRecord(claims.BoundaryInGuestSVSM)
			a := boundAppraisal(t, priv.PublicKey())
			a.format = format
			a.rootClass = string(claims.RootVirtual)
			a.boundary = claims.BoundaryInGuestSVSM
			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: a})
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, ReasonKeyBinding, refusal.Reason)
		})
	}
}

// A release the audit sink cannot record is withheld.
func TestReleaseKeyAuditFailureWithholdsKey(t *testing.T) {
	sinkErr := errors.New("audit store down")
	sink := &recordingSink{err: sinkErr}
	r := newTestReleaser(t, sink)
	priv := workloadKey(t)

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: boundAppraisal(t, priv.PublicKey())})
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

	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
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
	_, err = r.ReleaseKey(ctx, Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t)})
	assert.ErrorIs(t, err, ErrNilAppraisal)
	_, err = r.ReleaseKey(ctx, Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Appraisal: boundAppraisal(t, priv.PublicKey())})
	assert.ErrorIs(t, err, ErrNoMaterial)
	assert.Empty(t, sink.events, "a malformed request is not a release decision")
}

func TestNewReleaserRejectsNil(t *testing.T) {
	_, err := NewReleaser(nil, &recordingSink{})
	assert.ErrorIs(t, err, ErrNilRegistry)
	_, err = NewReleaser(NewRegistry(), nil)
	assert.ErrorIs(t, err, ErrNilAuditSink)
}

// Hardware classes are a registry of evidence formats: a format registered
// at run time is judged by the class it was registered under.
func TestRegistry(t *testing.T) {
	reg := NewRegistry()
	_, ok := reg.Class(formatSNP)
	assert.False(t, ok)

	require.NoError(t, reg.Register(formatSNP, classCVM))
	class, ok := reg.Class(formatSNP)
	assert.True(t, ok)
	assert.Equal(t, classCVM, class)

	require.NoError(t, reg.Register(formatSNP, classCVM), "re-registering the same entry is idempotent")
	assert.ErrorIs(t, reg.Register(formatSNP, classTPM), ErrFormatConflict)
	assert.ErrorIs(t, reg.Register("", classCVM), ErrInvalidRegistration)
	assert.ErrorIs(t, reg.Register(formatTPM, " "), ErrInvalidRegistration)

	added := EvidenceFormat("test/new-tee-report")
	require.NoError(t, reg.Register(added, "new-tee"))
	class, ok = reg.Class(added)
	assert.True(t, ok)
	assert.Equal(t, "new-tee", class)
}

// A format's binding is recorded with its own registration: registering
// the canonical SEV-SNP format under the same class changes neither the
// raw-key binding another format was registered with nor its release, and
// the TDX format registered under that class is held to the protocol
// binding.
func TestJudge_FormatBindingIsItsOwnRegistration(t *testing.T) {
	reg := NewRegistry()
	require.NoError(t, reg.Register(formatSNP, classCVM))
	const custom EvidenceFormat = formatTDXQuote
	require.NoError(t, reg.Register(custom, classCVM))
	r, err := NewReleaser(reg, &recordingSink{}, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)

	a := boundAppraisal(t, workloadKey(t).PublicKey())
	requireJudged(t, r, testRecord(), a, "")
	require.NoError(t, reg.Register(formatSEVSNPReport, classCVM))
	requireJudged(t, r, testRecord(), a, "")

	c := boundAppraisal(t, workloadKey(t).PublicKey())
	c.format = custom
	requireJudged(t, r, testRecord(), c, ReasonKeyBinding)
	p := protocolBound(t, workloadKey(t).PublicKey())
	p.format = custom
	requireJudged(t, r, testRecord(), p.fakeAppraisal, "")
}

// A confidential-VM report registered under a name and class the registry
// does not know as protocol-bound is held to the raw-key binding, which its
// report data does not meet: it is refused as a key binding mismatch, never
// released on a weaker binding.
func TestJudge_UnknownCVMRegistrationFailsClosed(t *testing.T) {
	const vendor EvidenceFormat = "test/vendor-snp-report"
	reg := NewRegistry()
	require.NoError(t, reg.Register(vendor, "vendor-cvm"))
	r, err := NewReleaser(reg, &recordingSink{}, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	rec := testRecord()
	rec.Policy.Release.PlatformClasses = []string{"vendor-cvm"}
	p := protocolBound(t, workloadKey(t).PublicKey())
	p.format = vendor
	requireJudged(t, r, rec, p.fakeAppraisal, ReasonKeyBinding)
}

// The raw-key path takes its suite offer from the adapter's report, which
// its binding does not authenticate: that is safe only while the build seals
// with one suite. A second sealing suite must first restrict negotiation to
// the protocol-bound paths.
func TestSealSuites_OneSuiteWhileTheRawKeyOfferIsUnauthenticated(t *testing.T) {
	assert.Equal(t, []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}, sealSuites)
}

// The protocol-bound classes are the contract's platform-class names
// themselves, not the claims host-class constants that happen to share them.
func TestProtocolBoundClassesAreThePlatformClassNames(t *testing.T) {
	assert.Equal(t, map[string]bool{"sev-snp": true, "tdx": true}, protocolBoundClasses)
}

// Any format of the contract's SEV-SNP or TDX class, registered alone in
// it with the two-argument Register, is held to the protocol binding.
func TestJudge_AlternateFormatAloneInCVMClassNeedsProtocolBinding(t *testing.T) {
	for _, class := range []string{"sev-snp", "tdx"} {
		t.Run(class, func(t *testing.T) {
			const alternate EvidenceFormat = "test/alternate-cvm-report"
			reg := NewRegistry()
			require.NoError(t, reg.Register(alternate, class))
			r, err := NewReleaser(reg, &recordingSink{}, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)
			rec := testRecord()
			rec.Policy.Release.PlatformClasses = []string{class}

			a := boundAppraisal(t, workloadKey(t).PublicKey())
			a.format = alternate
			requireJudged(t, r, rec, a, ReasonKeyBinding)

			p := protocolBound(t, workloadKey(t).PublicKey())
			p.format = alternate
			_, err = r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: p})
			require.NoError(t, err, "the alternate format bound by the protocol digest releases")
		})
	}
}

// A result whose platform class the condition does not allow is refused by
// the public ReleaseKey with the documented step-7 error.
func TestReleaseKey_ClassRefusalIsErrReleaseClassRefused(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	a := boundAppraisal(t, workloadKey(t).PublicKey())
	a.format = formatTPM
	rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: testRecord(), Material: keyMaterial(t), Appraisal: a})
	assert.Nil(t, rel)
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal), "got %v", err)
	assert.Equal(t, ReasonPlatformClass, refusal.Reason)
	assert.ErrorIs(t, err, ErrReleaseClassRefused)
}
