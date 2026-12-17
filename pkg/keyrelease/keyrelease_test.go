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
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

type fakeAppraisal struct {
	resultID     string
	format       EvidenceFormat
	verified     bool
	refValues    string
	entries      [][]byte
	exceptions   []string
	evidenceTime time.Time
	boundKey     []byte
	binding      []byte
}

func (a *fakeAppraisal) ResultID() string           { return a.resultID }
func (a *fakeAppraisal) Format() EvidenceFormat     { return a.format }
func (a *fakeAppraisal) Verified() bool             { return a.verified }
func (a *fakeAppraisal) ReferenceValues() string    { return a.refValues }
func (a *fakeAppraisal) LaunchEntries() [][]byte    { return a.entries }
func (a *fakeAppraisal) PolicyExceptions() []string { return a.exceptions }
func (a *fakeAppraisal) EvidenceTime() time.Time    { return a.evidenceTime }
func (a *fakeAppraisal) BoundKey() []byte           { return a.boundKey }
func (a *fakeAppraisal) KeyBinding() []byte         { return a.binding }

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
		Release: &keypolicy.ReleasePolicy{
			PlatformClasses:    []string{classCVM},
			ReferenceValues:    []string{refValues},
			LaunchMeasurements: [][]byte{launchDigest()},
			ForbidExceptions:   true,
			MaxEvidenceAge:     5 * time.Minute,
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
		entries:      [][]byte{{0x01}, launchDigest()},
		evidenceTime: testNow.Add(-time.Minute),
		boundKey:     raw,
		binding:      sum[:],
	}
}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	reg := NewRegistry()
	require.NoError(t, reg.Register(formatSNP, classCVM))
	require.NoError(t, reg.Register(formatTPM, classTPM))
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

// Without ForbidExceptions a policy exception in the log does not block a
// release (section 5).
func TestReleaseKeyExceptionsAllowedUnlessForbidden(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	priv := workloadKey(t)
	rec := testRecord()
	rec.Policy.Release.ForbidExceptions = false
	a := boundAppraisal(t, priv.PublicKey())
	a.exceptions = []string{"secure-boot-disabled"}

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// A node-level key, with no launch measurements, releases whatever the log
// holds.
func TestReleaseKeyNoLaunchCondition(t *testing.T) {
	r := newTestReleaser(t, &recordingSink{})
	priv := workloadKey(t)
	rec := testRecord()
	rec.Policy.Release.LaunchMeasurements = nil
	a := boundAppraisal(t, priv.PublicKey())
	a.entries = nil

	rel, err := r.ReleaseKey(context.Background(), Request{Record: rec, Material: keyMaterial(t), Appraisal: a})
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// A condition with no MaxEvidenceAge takes the server's maximum.
func TestReleaseKeyServerMaxEvidenceAge(t *testing.T) {
	rec := func() *keypolicy.Record {
		r := testRecord()
		r.Policy.Release.MaxEvidenceAge = 0
		return r
	}
	priv := workloadKey(t)
	release := func(r *Releaser, age time.Duration) error {
		a := boundAppraisal(t, priv.PublicKey())
		a.evidenceTime = testNow.Add(-age)
		_, err := r.ReleaseKey(context.Background(), Request{Record: rec(), Material: keyMaterial(t), Appraisal: a})
		return err
	}

	def := newTestReleaser(t, &recordingSink{})
	require.NoError(t, release(def, DefaultMaxEvidenceAge))
	var refusal *RefusalError
	require.ErrorAs(t, release(def, DefaultMaxEvidenceAge+time.Second), &refusal)
	assert.Equal(t, ReasonEvidenceStale, refusal.Reason)

	short, err := NewReleaser(testRegistry(t), &recordingSink{},
		WithClock(func() time.Time { return testNow }), WithMaxEvidenceAge(30*time.Second))
	require.NoError(t, err)
	require.NoError(t, release(short, 30*time.Second))
	require.ErrorAs(t, release(short, 31*time.Second), &refusal)
	assert.Equal(t, ReasonEvidenceStale, refusal.Reason)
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
		{name: "invalid condition", reason: ReasonInvalidCondition, record: func(r *keypolicy.Record) { r.Policy.Release.MaxEvidenceAge = -time.Second }},
		{name: "not verified", reason: ReasonNotVerified, apprl: func(a *fakeAppraisal) { a.verified = false }},
		{name: "unregistered format", reason: ReasonUnknownFormat, apprl: func(a *fakeAppraisal) { a.format = "test/unknown" }},
		{name: "class not allowed", reason: ReasonPlatformClass, apprl: func(a *fakeAppraisal) { a.format = formatTPM }},
		{name: "reference values not named", reason: ReasonReferenceValues, apprl: func(a *fakeAppraisal) { a.refValues = "other-values" }},
		{name: "TCB floor set", reason: ReasonTCB, record: func(r *keypolicy.Record) { r.Policy.Release.MinTCB = []byte{0x01} }},
		{name: "measurement missing", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { a.entries = a.entries[:1] }},
		{name: "measurement differs", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { a.entries[1] = []byte{0xaa, 0xbb, 0xcd} }},
		{name: "no log entries", reason: ReasonMeasurement, apprl: func(a *fakeAppraisal) { a.entries = nil }},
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
