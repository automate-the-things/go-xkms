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
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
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
	}
}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	reg := NewRegistry()
	require.NoError(t, reg.Register(formatSNP, classCVM))
	require.NoError(t, reg.Register(formatTPM, classTPM))
	return reg
}

func newTestReleaser(t *testing.T, sink AuditSink, opts ...Option) *Releaser {
	t.Helper()
	r, err := NewReleaser(testRegistry(t), sink, append([]Option{WithClock(func() time.Time { return testNow })}, opts...)...)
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

// An update decoded onto a stored condition that names only the platform
// classes and reference values keeps the condition's launch measurements
// and its short age: evidence missing the measurement, or older than the
// short age though within the server's maximum, still releases nothing.
func TestReleaseKey_PartialUpdateKeepsMeasurementsAndAge(t *testing.T) {
	updated := func(t *testing.T) *keypolicy.Record {
		t.Helper()
		rec := testRecord()
		rec.Policy.Release.MaxEvidenceAgeSeconds = 30
		update := fmt.Sprintf(`{"platform_classes":[%q],"reference_values":[%q]}`, classCVM, refValues)
		require.NoError(t, json.Unmarshal([]byte(update), rec.Policy.Release))
		require.Len(t, rec.Policy.Release.LaunchMeasurements, 1)
		require.Equal(t, int64(30), rec.Policy.Release.MaxEvidenceAgeSeconds)
		return rec
	}
	priv := workloadKey(t)
	issued := testNow.Add(-10 * time.Second)
	// The server's maximum is longer than the kept 30-second age, so a
	// refusal of the one-minute-old evidence is the kept age's, not the
	// server's (#3434).
	serverMax := WithMaxEvidenceAge(2 * time.Minute)

	a := boundAppraisal(t, priv.PublicKey())
	a.evidenceTime = testNow.Add(-5 * time.Second)
	rel, err := newTestReleaser(t, &recordingSink{}, serverMax).ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: issued, Record: updated(t), Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	require.NotNil(t, rel)

	for name, tc := range map[string]struct {
		reason Reason
		apprl  func(a *fakeAppraisal)
		issued time.Time
	}{
		"measurement missing":     {reason: ReasonMeasurement, issued: issued, apprl: func(a *fakeAppraisal) { delete(a.measurements, "launch") }},
		"older than the kept age": {reason: ReasonEvidenceStale, issued: testNow.Add(-time.Minute), apprl: func(a *fakeAppraisal) { a.evidenceTime = testNow.Add(-time.Minute) }},
	} {
		t.Run(name, func(t *testing.T) {
			a := boundAppraisal(t, priv.PublicKey())
			a.evidenceTime = testNow.Add(-5 * time.Second)
			tc.apprl(a)
			rel, err := newTestReleaser(t, &recordingSink{}, serverMax).ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: tc.issued, Record: updated(t), Material: keyMaterial(t), Appraisal: a})
			require.Nil(t, rel)
			var refusal *RefusalError
			require.ErrorAs(t, err, &refusal)
			assert.Equal(t, tc.reason, refusal.Reason)
		})
	}

	// Without the kept age the server's longer maximum admits the same
	// one-minute-old nonce and evidence, so the refusal above is the
	// policy's 30 seconds taking precedence.
	rec := updated(t)
	rec.Policy.Release.MaxEvidenceAgeSeconds = 0
	a = boundAppraisal(t, priv.PublicKey())
	a.evidenceTime = testNow.Add(-time.Minute)
	rel, err = newTestReleaser(t, &recordingSink{}, serverMax).ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testNow.Add(-time.Minute), Record: rec, Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	require.NotNil(t, rel)
}

// A verified TPM quote carries TPM uptime, not a wall-clock production
// time, so its appraisal gives no evidence time. Bound to a freshly
// consumed nonce it releases: the age is the nonce's (contract §3). The same
// quote on a nonce older than the maximum is refused as stale.
func TestReleaseKey_TPMQuoteWithoutProductionTime(t *testing.T) {
	challenges := NewChallengeStore(time.Minute, func() time.Time { return testNow.Add(-10 * time.Second) })
	ch, err := challenges.Issue("acme", "workload", "payments-dek")
	require.NoError(t, err)
	issued, err := challenges.Consume("acme", "workload", "payments-dek", ch.Nonce)
	require.NoError(t, err)

	rec := testRecord()
	rec.Policy.Release.PlatformClasses = []string{classTPM}
	priv := workloadKey(t)
	quote := func() *fakeAppraisal {
		a := boundAppraisal(t, priv.PublicKey())
		a.format = formatTPM
		a.evidenceTime = time.Time{}
		a.nonce = ch.Nonce
		return a
	}

	rel, err := newTestReleaser(t, &recordingSink{}).ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: quote(), Nonce: ch.Nonce, NonceIssuedAt: issued})
	require.NoError(t, err)
	require.NotNil(t, rel)

	rel, err = newTestReleaser(t, &recordingSink{}).ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: quote(), Nonce: ch.Nonce, NonceIssuedAt: testNow.Add(-5*time.Minute - time.Second)})
	assert.Nil(t, rel)
	var refusal *RefusalError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, ReasonEvidenceStale, refusal.Reason)
}

// A policy stored without a maximum evidence age is judged against the
// server's configured maximum (contract §5): evidence at that age releases,
// evidence a second beyond it is refused as stale, and with no configured
// maximum the default applies.
func TestReleaseKey_OmittedMaxAgeUsesConfiguredMaximum(t *testing.T) {
	ctx := context.Background()
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	put := testRecord()
	put.Policy.Release.MaxEvidenceAgeSeconds = 0
	require.NoError(t, store.Put(ctx, "acme", put))
	stored, found, err := store.Load(ctx, "acme", "software", "payments-dek")
	require.NoError(t, err)
	require.True(t, found)
	require.Zero(t, stored.Policy.Release.MaxEvidenceAgeSeconds)

	cases := []struct {
		name   string
		opts   []Option
		age    time.Duration
		reason Reason
	}{
		{"at configured maximum", []Option{WithMaxEvidenceAge(2 * time.Minute)}, 2 * time.Minute, ""},
		{"beyond configured maximum", []Option{WithMaxEvidenceAge(2 * time.Minute)}, 2*time.Minute + time.Second, ReasonEvidenceStale},
		// With no configured maximum an omitted age releases nothing, however
		// fresh the evidence (contract §5 names the configured maximum only).
		{"no configured maximum", nil, 0, ReasonInvalidCondition},
		{"non-positive configures none", []Option{WithMaxEvidenceAge(0)}, 0, ReasonInvalidCondition},
		{"negative configures none", []Option{WithMaxEvidenceAge(-time.Minute)}, 0, ReasonInvalidCondition},
		// A later non-positive option clears an earlier maximum (#3434).
		{"zero after positive clears", []Option{WithMaxEvidenceAge(2 * time.Minute), WithMaxEvidenceAge(0)}, 0, ReasonInvalidCondition},
		{"negative after positive clears", []Option{WithMaxEvidenceAge(2 * time.Minute), WithMaxEvidenceAge(-time.Minute)}, 0, ReasonInvalidCondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := append([]Option{WithClock(func() time.Time { return testNow })}, tc.opts...)
			r, err := NewReleaser(testRegistry(t), &recordingSink{}, opts...)
			require.NoError(t, err)
			priv := workloadKey(t)
			a := boundAppraisal(t, priv.PublicKey())
			a.evidenceTime = testNow.Add(-tc.age)

			rel, err := r.ReleaseKey(ctx, Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: stored, Material: keyMaterial(t), Appraisal: a})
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
	assert.Zero(t, stored.Policy.Release.MaxEvidenceAgeSeconds, "judging does not write the configured age back")
}

// A condition stored with an explicit zero maximum evidence age, which an
// older store could hold, is not an omitted age: it stays invalid and
// releases nothing, whatever maximum the server is configured with (#3402).
func TestReleaseKey_StoredExplicitZeroMaxAgeRefused(t *testing.T) {
	stored := []byte(`{"platform_classes":["` + classCVM + `"],"reference_values":["` + refValues + `"],` +
		`"launch_measurements":[{"name":"launch","digest":"qrvM"}],"max_evidence_age_seconds":0}`)
	var cond keypolicy.ReleaseCondition
	require.NoError(t, json.Unmarshal(stored, &cond))
	rec := testRecord()
	rec.Policy.Release = &cond

	for _, opts := range [][]Option{nil, {WithMaxEvidenceAge(time.Hour)}} {
		sink := &recordingSink{}
		r, err := NewReleaser(testRegistry(t), sink, append([]Option{WithClock(func() time.Time { return testNow })}, opts...)...)
		require.NoError(t, err)
		priv := workloadKey(t)
		rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: testIssuedAt, Record: rec, Material: keyMaterial(t), Appraisal: boundAppraisal(t, priv.PublicKey())})
		assert.Nil(t, rel)
		var refusal *RefusalError
		require.True(t, errors.As(err, &refusal), "got %v", err)
		assert.Equal(t, ReasonInvalidCondition, refusal.Reason)
		require.Len(t, sink.events, 1)
		assert.False(t, sink.events[0].Released)
	}
}

// A condition that omits its maximum evidence age is judged against the
// configured duration exactly, never rounded up to whole seconds (#3402):
// with a 500 ms maximum, evidence exactly 500 ms old releases and evidence
// one nanosecond older, or 750 ms old, is stale.
func TestReleaseKey_OmittedMaxAgeComparedExactly(t *testing.T) {
	const limit = 500 * time.Millisecond
	rec := testRecord()
	rec.Policy.Release.MaxEvidenceAgeSeconds = 0
	cases := []struct {
		name   string
		age    time.Duration
		reason Reason
	}{
		{"at the limit", limit, ""},
		{"one nanosecond beyond", limit + time.Nanosecond, ReasonEvidenceStale},
		{"750 ms", 750 * time.Millisecond, ReasonEvidenceStale},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewReleaser(testRegistry(t), &recordingSink{},
				WithClock(func() time.Time { return testNow }), WithMaxEvidenceAge(limit))
			require.NoError(t, err)
			priv := workloadKey(t)
			a := boundAppraisal(t, priv.PublicKey())
			a.evidenceTime = testNow.Add(-tc.age)

			rel, err := r.ReleaseKey(context.Background(), Request{Nonce: testNonce, NonceIssuedAt: a.evidenceTime, Record: rec, Material: keyMaterial(t), Appraisal: a})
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

// Evidence age is measured from the nonce's issue, the server timestamp
// ChallengeStore.Consume returns (contract §3, #3402): with a two-minute
// maximum, a nonce issued three minutes ago and still unexpired refuses the
// release even though the evidence claims it was produced five seconds ago,
// and the same evidence on a nonce issued a minute ago releases. Both an
// omitted age (the configured maximum) and a stored one are judged so.
func TestReleaseKey_AgeMeasuredFromNonceIssue(t *testing.T) {
	omitted := testRecord()
	omitted.Policy.Release.MaxEvidenceAgeSeconds = 0
	given := testRecord()
	given.Policy.Release.MaxEvidenceAgeSeconds = 120
	records := map[string]*keypolicy.Record{"omitted age": omitted, "stored age": given}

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
	for recName, rec := range records {
		for _, tc := range cases {
			t.Run(recName+"/"+tc.name, func(t *testing.T) {
				clock := newClock()
				challenges := NewChallengeStore(5*time.Minute, clock.now)
				ch, err := challenges.Issue("acme", "workload", "payments-dek")
				require.NoError(t, err)
				clock.add(tc.nonceAge)
				issued, err := challenges.Consume("acme", "workload", "payments-dek", ch.Nonce)
				require.NoError(t, err, "the nonce is still valid")
				require.Equal(t, ch.IssuedAt, issued)

				r, err := NewReleaser(testRegistry(t), &recordingSink{},
					WithClock(clock.now), WithMaxEvidenceAge(2*time.Minute))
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
	pub, reason, detail := r.judge(rec, a, testNonce, testIssuedAt, testNow)
	require.Equal(t, want, reason, "detail %q", detail)
	if want == "" {
		assert.NotNil(t, pub)
	} else {
		assert.Nil(t, pub)
	}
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

// affirmingHost is a verified host result rooted in a manufacturer's TPM.
func affirmingHost() *HostAppraisal {
	return &HostAppraisal{
		ResultID:  "ar-host-0001",
		Verified:  true,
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

	require.NoError(t, reg.Register(formatSNP, classCVM), "re-registering the same class is idempotent")
	assert.ErrorIs(t, reg.Register(formatSNP, classTPM), ErrFormatConflict)
	assert.ErrorIs(t, reg.Register("", classCVM), ErrInvalidRegistration)
	assert.ErrorIs(t, reg.Register(formatTPM, " "), ErrInvalidRegistration)

	added := EvidenceFormat("test/new-tee-report")
	require.NoError(t, reg.Register(added, "new-tee"))
	class, ok = reg.Class(added)
	assert.True(t, ok)
	assert.Equal(t, "new-tee", class)
}
