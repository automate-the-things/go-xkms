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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

const (
	formatSNP   EvidenceFormat = "test/sev-snp-report"
	formatTPM   EvidenceFormat = "test/tpm2-quote"
	classCVM                   = "confidential-vm"
	classTPM                   = "tpm"
	refValues                  = "payments-cvm-2026-12"
	resultName                 = "ar-0001"
	testTenant                 = "acme"
	testCaller                 = "spiffe://acme/payments"
	testKeyID                  = "payments-dek"
	suiteX25519                = Suite("DHKEM-X25519/HKDF-SHA-256/AES-256-GCM")
	logTCG      LogFormat      = "test/tcg-event-log"
	// logNoExceptions starts at boot but records no policy exceptions.
	logNoExceptions LogFormat = "test/no-exceptions-log"
	// logNotFromBoot records policy exceptions but does not start at boot.
	logNotFromBoot LogFormat = "test/mid-boot-log"
)

var testNow = time.Date(2026, 12, 10, 22, 0, 0, 0, time.UTC)

// testHostResultID identifies the host appraisal a hypervisor vTPM relies on.
const testHostResultID = "ar-host-0001"

type fakeAppraisal struct {
	resultID   string
	format     EvidenceFormat
	failure    error
	refValues  string
	tcb        keypolicy.TCB
	binding    []byte
	replayed   bool
	fromBoot   bool
	logFormat  LogFormat
	entries    [][]byte
	exceptions []string
	rootClass  string
	boundary   string
	host       *HostAppraisal
}

func (a *fakeAppraisal) ResultID() string           { return a.resultID }
func (a *fakeAppraisal) Format() EvidenceFormat     { return a.format }
func (a *fakeAppraisal) Failure() error             { return a.failure }
func (a *fakeAppraisal) ReferenceValues() string    { return a.refValues }
func (a *fakeAppraisal) TCB() keypolicy.TCB         { return a.tcb }
func (a *fakeAppraisal) KeyBinding() []byte         { return a.binding }
func (a *fakeAppraisal) LogReplayed() bool          { return a.replayed }
func (a *fakeAppraisal) LogFromBoot() bool          { return a.fromBoot }
func (a *fakeAppraisal) LogFormat() LogFormat       { return a.logFormat }
func (a *fakeAppraisal) LaunchEntries() [][]byte    { return a.entries }
func (a *fakeAppraisal) PolicyExceptions() []string { return a.exceptions }
func (a *fakeAppraisal) RootClass() string          { return a.rootClass }
func (a *fakeAppraisal) VTPMBoundary() string       { return a.boundary }
func (a *fakeAppraisal) HostResult() *HostAppraisal { return a.host }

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

func launchDigest() []byte { return bytes.Repeat([]byte{0xaa}, 48) }

func testRecord() *keypolicy.Record {
	rec := keypolicy.Implicit(testKeyID, "software")
	rec.Policy = &keypolicy.Policy{
		Version: 1,
		Release: &keypolicy.ReleaseCondition{
			PlatformClasses:       []string{classCVM},
			ReferenceValues:       []string{refValues},
			LaunchMeasurements:    [][]byte{launchDigest()},
			MinTCB:                map[string]keypolicy.TCB{classCVM: {"snp": 22}},
			MaxEvidenceAgeSeconds: 300,
		},
	}
	return rec
}

// fixtureVerifier stands for the format's verifier: the fake Appraisal is
// already its result, so the Releaser never calls it.
var fixtureVerifier = format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
	return nil, errors.New("the fixture appraises nothing")
})

// evidenceEntry is a format registry entry for a release target's evidence of
// class.
func evidenceEntry(name EvidenceFormat, class string) format.Entry {
	return format.Entry{Name: name, Class: class, Claims: map[string]claims.Class{"key_origin": claims.ClassVerified}, Verifier: fixtureVerifier, ReleaseTarget: true}
}

// logEntry is a format registry entry for a measurement log in class that
// declares log.
func logEntry(name LogFormat, class string, log format.Log) format.Entry {
	return format.Entry{Name: name, Class: class, Claims: map[string]claims.Class{"security_events": claims.ClassMeasured}, Log: log}
}

func testRegistry(t *testing.T) *format.Registry {
	t.Helper()
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(evidenceEntry(formatSNP, classCVM)))
	require.NoError(t, reg.Register(evidenceEntry(formatTPM, classTPM)))
	require.NoError(t, reg.Register(logEntry(logTCG, classTPM, format.Log{StartsAtBoot: true, RecordsExceptions: true})))
	require.NoError(t, reg.Register(logEntry(logNoExceptions, classTPM, format.Log{StartsAtBoot: true})))
	require.NoError(t, reg.Register(logEntry(logNotFromBoot, classTPM, format.Log{RecordsExceptions: true})))
	return reg
}

// fixture is a Releaser over a real ChallengeStore on a settable clock,
// and the workload's recipient key.
type fixture struct {
	r       *Releaser
	sink    *recordingSink
	records *memRecords
	nonces  *ChallengeStore
	mu      sync.Mutex
	clock   time.Time
	priv    *ecdh.PrivateKey
	spki    []byte

	// lastNonce is the nonce of the request the order test starts from.
	lastNonce []byte
}

func newFixture(t *testing.T, opts ...Option) *fixture {
	t.Helper()
	f := &fixture{sink: &recordingSink{}, records: newMemRecords(), clock: testNow}
	now := func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
	f.nonces = NewChallengeStore(time.Hour, now)
	r, err := NewReleaser(testRegistry(t), f.nonces, f.records, f.sink, append([]Option{WithClock(now)}, opts...)...)
	require.NoError(t, err)
	f.r = r
	f.priv = workloadKey(t)
	f.spki = spkiOf(t, f.priv.PublicKey())
	return f
}

// memRecords is a policy record store with keypolicy.Store's guarded
// write: an atomic compare-and-swap of the whole record, strict or not.
// strict decides only a record the test never stored. A strict store, like
// keypolicy.Store, swaps none it does not hold; otherwise the write takes
// expected as stored, so a fixture request passes without seeding and its
// use is still stored.
type memRecords struct {
	mu     sync.Mutex
	recs   map[string][]byte
	err    error
	strict bool
}

func newMemRecords() *memRecords { return &memRecords{recs: map[string][]byte{}} }

func (m *memRecords) CompareAndPut(_ context.Context, tenant string, expected, next *keypolicy.Record) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return false, m.err
	}
	name := tenant + "/" + next.KeyID
	stored, found := m.recs[name]
	switch {
	case expected == nil && found:
		return false, nil
	case expected != nil && !found && m.strict:
		return false, nil
	case expected != nil:
		want, err := json.Marshal(expected)
		if err != nil {
			return false, err
		}
		if found && !bytes.Equal(stored, want) {
			return false, nil
		}
	}
	b, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	m.recs[name] = b
	return true, nil
}

// load returns the stored record of keyID.
func (m *memRecords) Load(_ context.Context, tenant, _, keyID string) (*keypolicy.Record, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, false, m.err
	}
	b, ok := m.recs[tenant+"/"+keyID]
	if !ok {
		return nil, false, nil
	}
	var rec keypolicy.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, false, err
	}
	return &rec, true, nil
}

func (m *memRecords) load(t *testing.T, tenant, keyID string) *keypolicy.Record {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.recs[tenant+"/"+keyID]
	require.True(t, ok, "no record stored for %q", keyID)
	var rec keypolicy.Record
	require.NoError(t, json.Unmarshal(b, &rec))
	return &rec
}

// issue returns a nonce issued at at to the test caller for keyID.
func (f *fixture) issue(t *testing.T, keyID string, at time.Time) []byte {
	t.Helper()
	f.mu.Lock()
	f.clock = at
	f.mu.Unlock()
	c, err := f.nonces.Issue(testTenant, testCaller, keyID)
	require.NoError(t, err)
	f.mu.Lock()
	f.clock = testNow
	f.mu.Unlock()
	return c.Nonce
}

// request returns a request every step of the decision passes, with its
// appraisal.
func (f *fixture) request(t *testing.T) (Request, *fakeAppraisal) {
	t.Helper()
	a := &fakeAppraisal{
		resultID:  resultName,
		format:    formatSNP,
		refValues: refValues,
		tcb:       keypolicy.TCB{"snp": 22, "microcode": 213},
		replayed:  true,
		fromBoot:  true,
		logFormat: logTCG,
		entries:   [][]byte{{0x01}, launchDigest()},
		rootClass: string(claims.RootPlatformRooted),
	}
	req := Request{
		Record:             testRecord(),
		Material:           keyMaterial(t),
		Tenant:             testTenant,
		Caller:             testCaller,
		Nonce:              f.issue(t, testKeyID, testNow.Add(-time.Minute)),
		RecipientPublicKey: f.spki,
		Appraisal:          a,
	}
	bind(t, req, a)
	return req, a
}

// bind sets a's report data to the binding digest of req.
func bind(t *testing.T, req Request, a *fakeAppraisal) {
	t.Helper()
	hash := req.BindingHash
	if hash == "" {
		hash = DefaultBindingHash
	}
	d, err := BindingDigest(Params{BindingHash: hash, Suites: req.Suites}, req.Nonce, req.RecipientPublicKey)
	require.NoError(t, err)
	a.binding = d
}

func workloadKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return priv
}

func spkiOf(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return der
}

func keyMaterial(t *testing.T) []byte {
	t.Helper()
	m := make([]byte, 32)
	_, err := rand.Read(m)
	require.NoError(t, err)
	return m
}

func openRelease(t *testing.T, priv *ecdh.PrivateKey, info []byte, rel *Release) ([]byte, error) {
	t.Helper()
	k, err := hpke.NewDHKEMPrivateKey(priv)
	require.NoError(t, err)
	return hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), info, rel.Ciphertext)
}

func mustInfo(t *testing.T, suite Suite, resultID, keyID string) []byte {
	t.Helper()
	info, err := Info(suite, resultID, keyID)
	require.NoError(t, err)
	return info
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
	assert.Equal(t, []cryptoagility.Name{DefaultBindingHash}, cryptoagility.UseEvidenceBindingDigest.Defaults())
}

// A release wraps the key with HPKE to the recipient key of the request;
// only that key's holder opens it, and the release is audited.
func TestReleaseKeyWrapsToRecipientKey(t *testing.T) {
	f := newFixture(t)
	req, _ := f.request(t)

	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, rel)
	assert.Equal(t, testKeyID, rel.KeyID)
	assert.Equal(t, resultName, rel.ResultID)
	assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
	assert.Equal(t, mustInfo(t, rel.Suite, resultName, testKeyID), rel.Info)
	assert.NotContains(t, string(rel.Ciphertext), string(req.Material))

	opened, err := openRelease(t, f.priv, rel.Info, rel)
	require.NoError(t, err)
	assert.Equal(t, req.Material, opened)

	_, err = openRelease(t, workloadKey(t), rel.Info, rel)
	assert.Error(t, err, "another key cannot open the release")

	require.Len(t, f.sink.events, 1)
	ev := f.sink.events[0]
	assert.Equal(t, VerdictReleased, ev.Verdict)
	assert.Equal(t, testTenant, ev.Tenant)
	assert.Equal(t, testCaller, ev.Caller)
	assert.Equal(t, testKeyID, ev.KeyID)
	assert.Equal(t, resultName, ev.ResultID)
	assert.Equal(t, formatSNP, ev.Format)
	assert.Equal(t, testNow, ev.At)
}

// The chosen suite is the first offered name in the allowed set.
func TestReleaseKeyChoosesFirstAllowedOffer(t *testing.T) {
	f := newFixture(t)
	req, a := f.request(t)
	req.Suites = []Suite{suiteX25519, SuiteDHKEMP256HKDFSHA256AES256GCM}
	bind(t, req, a)

	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
}

// Evidence age runs from the nonce's issue: a nonce issued exactly the
// maximum age ago still releases, and a condition with no age of its own
// takes the server's maximum.
func TestReleaseKeyEvidenceAgeFromNonceIssue(t *testing.T) {
	f := newFixture(t)
	req, a := f.request(t)
	req.Nonce = f.issue(t, testKeyID, testNow.Add(-5*time.Minute))
	bind(t, req, a)
	_, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)

	f = newFixture(t, WithMaxEvidenceAge(10*time.Minute))
	req, a = f.request(t)
	req.Record.Policy.Release.MaxEvidenceAgeSeconds = 0
	req.Nonce = f.issue(t, testKeyID, testNow.Add(-9*time.Minute))
	bind(t, req, a)
	_, err = f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err, "the server maximum applies")

	req, a = f.request(t)
	req.Record.Policy.Release.MaxEvidenceAgeSeconds = 0
	req.Nonce = f.issue(t, testKeyID, testNow.Add(-11*time.Minute))
	bind(t, req, a)
	_, err = f.r.ReleaseKey(context.Background(), req)
	assert.ErrorIs(t, err, ErrEvidenceStale)
}

// TestBindingDigest_Vectors pins the binding digest of fixed inputs and
// shows that the release is refused when the evidence binds another offer,
// hash name, nonce or key than the request presents.
func TestBindingDigest_Vectors(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x07}, NonceSize)
	spki := []byte("spki-der")
	got, err := BindingDigest(Params{BindingHash: "SHA-512", Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}}, nonce, spki)
	require.NoError(t, err)
	assert.Equal(t, bindingVector, hex.EncodeToString(got))

	other := workloadKey(t)
	cases := map[string]func(t *testing.T, f *fixture, p *Params, nonce, spki *[]byte){
		"offer": func(_ *testing.T, _ *fixture, p *Params, _, _ *[]byte) {
			p.Suites = []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}
		},
		"hash name": func(_ *testing.T, _ *fixture, p *Params, _, _ *[]byte) { p.BindingHash = "SHA-384" },
		"nonce": func(t *testing.T, f *fixture, _ *Params, nonce, _ *[]byte) {
			*nonce = f.issue(t, testKeyID, testNow)
		},
		"key": func(t *testing.T, _ *fixture, _ *Params, _, spki *[]byte) { *spki = spkiOf(t, other.PublicKey()) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, WithAllowed(nil, cryptoagility.NewSet("SHA-384", "SHA-512")))
			req, a := f.request(t)
			p := Params{BindingHash: DefaultBindingHash}
			n, k := req.Nonce, req.RecipientPublicKey
			change(t, f, &p, &n, &k)
			d, err := BindingDigest(p, n, k)
			require.NoError(t, err)
			a.binding = d

			_, err = f.r.ReleaseKey(context.Background(), req)
			assert.ErrorIs(t, err, ErrEvidenceNotBound)
		})
	}
}

// bindingVector is SHA-512("xkms-key-release-v1" ‖ P ‖ nonce ‖ spki) for
// P = SHA-512 and the default suite, 32 bytes of 0x07 and "spki-der",
// computed apart from this package.
const bindingVector = "0d853a85aaa2b0b802da0aec15469f060ec331c899a8eab2453e7303a5f6959b07d4aa3c3ef5ba7f6fa9b7cfdfa38dfec365530dae7f4f57a22331469399985d"

// TestInfo_BindsSuiteResultAndKey pins the info's encoding and shows that
// a release opens only with the info of its own suite, result and key.
func TestInfo_BindsSuiteResultAndKey(t *testing.T) {
	info := mustInfo(t, SuiteDHKEMP256HKDFSHA256AES256GCM, resultName, testKeyID)
	want := []byte("xkms-key-release-info-v1")
	for _, v := range []string{string(SuiteDHKEMP256HKDFSHA256AES256GCM), resultName, testKeyID} {
		want = binary.BigEndian.AppendUint16(want, uint16(len(v)))
		want = append(want, v...)
	}
	assert.Equal(t, want, info)

	assert.NotEqual(t, mustInfo(t, "ab", "c", "k"), mustInfo(t, "a", "bc", "k"), "lengths keep the fields apart")

	f := newFixture(t)
	req, _ := f.request(t)
	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, info, rel.Info)
	for name, other := range map[string][]byte{
		"suite":  mustInfo(t, suiteX25519, resultName, testKeyID),
		"result": mustInfo(t, SuiteDHKEMP256HKDFSHA256AES256GCM, "ar-0002", testKeyID),
		"key":    mustInfo(t, SuiteDHKEMP256HKDFSHA256AES256GCM, resultName, "other-dek"),
	} {
		_, err := openRelease(t, f.priv, other, rel)
		assert.Error(t, err, "another %s does not open the release", name)
	}

	for _, bad := range [][3]string{{"", resultName, testKeyID}, {string(SuiteDHKEMP256HKDFSHA256AES256GCM), "", testKeyID}, {string(SuiteDHKEMP256HKDFSHA256AES256GCM), resultName, ""}} {
		_, err := Info(Suite(bad[0]), bad[1], bad[2])
		assert.ErrorIs(t, err, ErrInvalidInfo)
	}
}

// TestJudge_OrderOfRefusals breaks every step of section 7 at once, then
// mends them one by one: each call is refused with the error of the first
// step still broken, and the call with every step mended releases.
func TestJudge_OrderOfRefusals(t *testing.T) {
	type step struct {
		err    error
		break_ func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal)
	}
	steps := []step{
		{ErrReleaseNotPermitted, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) { req.Caller = "" }},
		{ErrNoReleasePolicy, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) { req.Record.Policy.Release = nil }},
		{ErrReleaseNonceInvalid, func(t *testing.T, f *fixture, req *Request, _ *fakeAppraisal) {
			req.Nonce = f.issue(t, "other-dek", testNow)
		}},
		{ErrEvidenceStale, func(t *testing.T, f *fixture, req *Request, _ *fakeAppraisal) {
			if bytes.Equal(req.Nonce, f.lastNonce) { // the nonce step is mended
				req.Nonce = f.issue(t, testKeyID, testNow.Add(-time.Hour+time.Second))
			}
		}},
		{ErrReleaseClassUnsupported, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) { a.format = "test/unknown" }},
		{ErrCollateralUnavailable, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
			a.failure = fmt.Errorf("vcek: %w", ErrCollateralUnavailable)
		}},
		{ErrEvidenceRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) { a.refValues = "other-values" }},
		{ErrNoAllowedAlgorithm, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) { req.Suites = []Suite{suiteX25519} }},
		{ErrEvidenceNotBound, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) { a.binding = make([]byte, ReportDataSize) }},
		{ErrReleaseClassRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) { a.tcb = keypolicy.TCB{"snp": 21} }},
		{ErrLaunchMeasurementAbsent, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) { a.entries = [][]byte{{0x01}} }},
		{ErrPolicyExceptionPresent, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
			a.exceptions = []string{"secure-boot-disabled"}
		}},
	}
	notBound := slices.IndexFunc(steps, func(s step) bool { return s.err == ErrEvidenceNotBound })
	require.GreaterOrEqual(t, notBound, 0)
	for mended := 0; mended <= len(steps); mended++ {
		f := newFixture(t)
		req, a := f.request(t)
		f.lastNonce = req.Nonce
		for _, s := range steps[mended:] {
			if s.err == ErrEvidenceNotBound {
				// Bind what the earlier breaks changed, then break the
				// binding, so it stays broken behind every earlier step.
				bind(t, req, a)
			}
			s.break_(t, f, &req, a)
		}
		if mended <= notBound {
			require.Equal(t, make([]byte, ReportDataSize), a.binding, "the binding step stays broken behind step %d", mended)
		}
		rel, err := f.r.ReleaseKey(context.Background(), req)
		if mended == len(steps) {
			require.NoError(t, err, "every step mended")
			assert.NotNil(t, rel)
			continue
		}
		require.ErrorIs(t, err, steps[mended].err, "steps before %d mended", mended)
		assert.Nil(t, rel)
		require.Len(t, f.sink.events, 1)
		assert.Equal(t, ErrorName(steps[mended].err), f.sink.events[0].Verdict)
	}
}

// TestJudge_ExceptionsAlwaysRefused: a policy exception in the log since
// boot refuses every release; no condition lets one through.
func TestJudge_ExceptionsAlwaysRefused(t *testing.T) {
	for name, node := range map[string]bool{"with launch measurements": false, "node-level key": true} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, ErrPolicyExceptionPresent, func(_ *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
				if node {
					req.Record.Policy.Release.LaunchMeasurements = nil
				}
				a.exceptions = []string{"secure-boot-disabled"}
			})
		})
	}
}

// TestJudge_NoExceptionEvidenceIsRefused: a log that holds no exception
// entry proves none only when it replays, starts at boot and is in a format
// registered as recording policy exceptions. Any other log is refused with
// ErrPolicyExceptionPresent, with or without launch measurements.
func TestJudge_NoExceptionEvidenceIsRefused(t *testing.T) {
	for name, change := range map[string]func(a *fakeAppraisal){
		"absent log":                      func(a *fakeAppraisal) { a.replayed, a.entries, a.logFormat = false, nil, "" },
		"log not replayed":                func(a *fakeAppraisal) { a.replayed = false },
		"log not from boot":               func(a *fakeAppraisal) { a.fromBoot = false },
		"format records no exceptions":    func(a *fakeAppraisal) { a.logFormat = logNoExceptions },
		"format does not start at boot":   func(a *fakeAppraisal) { a.logFormat = logNotFromBoot },
		"format named by no registration": func(a *fakeAppraisal) { a.logFormat = "" },
		"unregistered format":             func(a *fakeAppraisal) { a.logFormat = "test/unregistered-log" },
	} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, ErrPolicyExceptionPresent, func(_ *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
				req.Record.Policy.Release.LaunchMeasurements = nil
				change(a)
			})
		})
	}

	// With launch measurements, a log that does not replay is refused at
	// step 8 first.
	assertRefused(t, ErrLaunchMeasurementAbsent, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) { a.replayed = false })
	// A log that replays from boot, in a registered format, with no
	// exception, releases a node-level key.
	f := newFixture(t)
	req, _ := f.request(t)
	req.Record.Policy.Release.LaunchMeasurements = nil
	_, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
}

// A stored condition refuses a log holding an exception. One naming
// "allow_exceptions", a field no build has, releases nothing, with or
// without an exception.
func TestJudge_StoredConditionWithoutExceptionsFieldRefuses(t *testing.T) {
	digest, err := json.Marshal(launchDigest())
	require.NoError(t, err)
	stored := `{"platform_classes":["` + classCVM + `"],"reference_values":["` + refValues +
		`"],"launch_measurements":[` + string(digest) + `],"max_evidence_age_seconds":300`
	var cond, named keypolicy.ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(stored+`}`), &cond))
	require.NoError(t, json.Unmarshal([]byte(stored+`,"allow_exceptions":true}`), &named))

	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		rec.Policy.Release = &cond
		a.exceptions = []string{"secure-boot-disabled"}
	}, ErrPolicyExceptionPresent)
	requireDecision(t, func(rec *keypolicy.Record, _ *fakeAppraisal) { rec.Policy.Release = &cond }, nil)

	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		rec.Policy.Release = &named
		a.exceptions = []string{"secure-boot-disabled"}
	}, ErrNoReleasePolicy)
	requireDecision(t, func(rec *keypolicy.Record, _ *fakeAppraisal) { rec.Policy.Release = &named }, ErrNoReleasePolicy)
}

// assertRefused runs a passing request changed by change and checks that
// it is refused with want, audited under want's section 10 name, and
// carries no key material.
func assertRefused(t *testing.T, want error, change func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal)) {
	t.Helper()
	f := newFixture(t)
	req, a := f.request(t)
	change(t, f, &req, a)
	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel, "a refusal returns no key material")
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal), "got %v", err)
	require.ErrorIs(t, err, want)
	assert.Equal(t, testKeyID, refusal.KeyID)
	assert.Equal(t, resultName, refusal.ResultID)
	assert.Contains(t, refusal.Error(), verdictName(t, want))
	assert.NotContains(t, refusal.Error(), string(req.Material))
	require.Len(t, f.sink.events, 1)
	assert.Equal(t, verdictName(t, want), f.sink.events[0].Verdict)
	assert.Equal(t, resultName, f.sink.events[0].ResultID)
}

func TestReleaseKey_ErrReleaseNotPermitted(t *testing.T) {
	for name, change := range map[string]func(*Request){
		"unauthenticated":  func(req *Request) { req.Caller = "" },
		"denied principal": func(req *Request) { req.Record.Policy.DeniedPrincipals = []string{testCaller} },
		"not allowed":      func(req *Request) { req.Record.Policy.AllowedPrincipals = []string{"spiffe://acme/other"} },
		"operation":        func(req *Request) { req.Record.Policy.AllowedOperations = []keypolicy.Operation{keypolicy.OpDecrypt} },
		"key disabled":     func(req *Request) { req.Record.Status = keypolicy.StatusDisabled },
		"policy expired":   func(req *Request) { req.Record.Policy.ExpiresAt = testNow.Unix() },
		"uses exhausted":   func(req *Request) { req.Record.Policy.MaxUsageCount, req.Record.Usage.Uses = 1, 1 },
	} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, ErrReleaseNotPermitted, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) { change(req) })
		})
	}
}

// A refusal at steps 1 and 2 names the step, not the key policy: the
// principals it lists and the contents of an invalid condition stay out
// of the text the caller sees.
func TestReleaseKey_RefusalHidesPolicyContents(t *testing.T) {
	const hidden = "spiffe://acme/hidden-admin"
	for name, tc := range map[string]struct {
		want   error
		change func(*Request)
	}{
		"not allowed": {ErrReleaseNotPermitted, func(req *Request) {
			req.Record.Policy.AllowedPrincipals = []string{hidden}
		}},
		"invalid condition": {ErrNoReleasePolicy, func(req *Request) {
			req.Record.Policy.Release.MinTCB = map[string]keypolicy.TCB{hidden: {"firmware": 1}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			req, _ := f.request(t)
			tc.change(&req)
			_, err := f.r.ReleaseKey(context.Background(), req)
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, err.Error(), hidden)
			require.Len(t, f.sink.events, 1)
			assert.NotContains(t, fmt.Sprint(f.sink.events[0]), hidden)
		})
	}
}

// A release counts as one use of the key (section 5): MaxUsageCount runs
// out by releases, and a refused release uses nothing.
func TestReleaseKey_ReleasesUseUpMaxUsageCount(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.records.strict = true
	// A second releaser, as a second server, shares the record store.
	other, err := NewReleaser(testRegistry(t), f.nonces, f.records, f.sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	seed, _ := f.request(t)
	seed.Record.Policy.MaxUsageCount = 2
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, seed.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	refused, a := f.request(t)
	refused.Record = f.records.load(t, testTenant, testKeyID)
	a.exceptions = []string{"secure-boot-disabled"}
	_, err = f.r.ReleaseKey(ctx, refused)
	require.ErrorIs(t, err, ErrPolicyExceptionPresent)
	assert.Zero(t, f.records.load(t, testTenant, testKeyID).Usage.Uses, "a refusal is not a use")

	for i, r := range []*Releaser{f.r, other} {
		next, _ := f.request(t)
		next.Record = f.records.load(t, testTenant, testKeyID)
		_, err := r.ReleaseKey(ctx, next)
		require.NoError(t, err, "release %d is within the limit", i+1)
		assert.Equal(t, uint64(i+1), f.records.load(t, testTenant, testKeyID).Usage.Uses, "release %d is stored", i+1)
	}
	stored := f.records.load(t, testTenant, testKeyID)
	assert.Equal(t, uint64(2), stored.Usage.Uses)
	assert.Equal(t, uint64(2), stored.OperationCounts[keypolicy.OpReleaseKey])
	assert.Equal(t, testNow.Unix(), stored.LastUsedAt)
	assert.Zero(t, stored.Usage.Operations, "a release is not an AEAD invocation of the key")

	for _, r := range []*Releaser{f.r, other} {
		last, _ := f.request(t)
		last.Record = f.records.load(t, testTenant, testKeyID)
		rel, err := r.ReleaseKey(ctx, last)
		assert.Nil(t, rel)
		assert.ErrorIs(t, err, ErrReleaseNotPermitted, "the release past the stored limit is refused")
	}
	assert.Equal(t, uint64(2), f.records.load(t, testTenant, testKeyID).Usage.Uses)

	// A strict store, as keypolicy.Store, holds no record never stored: its
	// use cannot be counted, so nothing is released.
	f.records.recs = map[string][]byte{}
	unseeded, _ := f.request(t)
	rel, err := f.r.ReleaseKey(ctx, unseeded)
	assert.Nil(t, rel)
	assert.ErrorIs(t, err, ErrReleaseNotPermitted)
}

// barrierNonces holds each Consume until n calls have arrived, or wait has
// passed, so concurrent releases meet between the usage check and the use.
type barrierNonces struct {
	f       *fixture
	arrived chan struct{}
	n       int
	wait    time.Duration
}

func (b *barrierNonces) Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error) {
	b.arrived <- struct{}{}
	deadline := time.After(b.wait)
	for len(b.arrived) < b.n {
		select {
		case <-deadline:
			return b.f.nonces.Consume(tenant, caller, keyID, nonce)
		case <-time.After(time.Millisecond):
		}
	}
	return b.f.nonces.Consume(tenant, caller, keyID, nonce)
}

// Concurrent releases of one key with one use left release it once: the
// usage limit is checked and the use counted with no other release of the
// key in between.
func TestReleaseKey_ConcurrentReleasesKeepMaxUsageCount(t *testing.T) {
	const n = 4
	f := newFixture(t)
	now := func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
	nonces := &barrierNonces{f: f, arrived: make(chan struct{}, n), n: n, wait: 200 * time.Millisecond}
	r, err := NewReleaser(testRegistry(t), nonces, f.records, f.sink, WithClock(now))
	require.NoError(t, err)
	f.r = r

	first, _ := f.request(t)
	rec := first.Record
	rec.Policy.MaxUsageCount = 1
	reqs := []Request{first}
	for len(reqs) < n {
		next, _ := f.request(t)
		next.Record = rec
		reqs = append(reqs, next)
	}

	var wg sync.WaitGroup
	errs := make([]error, n)
	for i, req := range reqs {
		wg.Go(func() { _, errs[i] = f.r.ReleaseKey(context.Background(), req) })
	}
	wg.Wait()

	released := 0
	for _, err := range errs {
		if err == nil {
			released++
			continue
		}
		assert.ErrorIs(t, err, ErrReleaseNotPermitted)
	}
	assert.Equal(t, 1, released, "one use left releases the key once")
	assert.Equal(t, uint64(1), rec.Usage.Uses)
}

// Over keypolicy.Store, the store a server uses, concurrent releases that
// each read the same record with one use left release the key once: its
// compare-and-swap is the only guard of the limit.
func TestReleaseKey_PolicyStoreKeepsMaxUsageCount(t *testing.T) {
	const n = 4
	ctx := context.Background()
	f := newFixture(t)
	store, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	seed := testRecord()
	seed.Policy.MaxUsageCount = 1
	require.NoError(t, store.Put(ctx, testTenant, seed))
	load := func() *keypolicy.Record {
		rec, found, err := store.Load(ctx, testTenant, seed.Backend, testKeyID)
		require.NoError(t, err)
		require.True(t, found)
		return rec
	}

	nonces := &barrierNonces{f: f, arrived: make(chan struct{}, n), n: n, wait: 10 * time.Second}
	reqs := make([]Request, n)
	releasers := make([]*Releaser, n)
	for i := range n {
		reqs[i], _ = f.request(t)
		reqs[i].Record = load()
		releasers[i], err = NewReleaser(testRegistry(t), nonces, store, f.sink, WithClock(func() time.Time { return testNow }))
		require.NoError(t, err)
	}
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { _, errs[i] = releasers[i].ReleaseKey(ctx, reqs[i]) })
	}
	wg.Wait()

	released := 0
	for _, err := range errs {
		if err == nil {
			released++
			continue
		}
		assert.ErrorIs(t, err, ErrReleaseNotPermitted)
	}
	assert.Equal(t, 1, released, "one use left releases the key once")
	assert.Equal(t, uint64(1), load().Usage.Uses, "one use is stored")
}

// Two servers that each read a key's record with one use left release it
// once: the use is stored with a guarded write of the record each read, so
// the second, whose record the first release changed, releases nothing.
func TestReleaseKey_CountsUseWithGuardedWrite(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	first, _ := f.request(t)
	first.Record.Policy.MaxUsageCount = 1
	stored := first.Record.Clone()
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, stored)
	require.NoError(t, err)
	require.True(t, swapped)

	second, _ := f.request(t)
	first.Record, second.Record = stored.Clone(), stored.Clone()
	rel, err := f.r.ReleaseKey(ctx, first)
	require.NoError(t, err)
	require.NotNil(t, rel)
	assert.Equal(t, uint64(1), first.Record.Usage.Uses, "the caller's record is the one stored")

	rel, err = f.r.ReleaseKey(ctx, second)
	assert.Nil(t, rel, "a release whose record changed meanwhile returns no key material")
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal), "got %v", err)
	assert.ErrorIs(t, err, ErrReleaseNotPermitted)
	assert.Zero(t, second.Record.Usage.Uses, "a refused release is not a use")
	assert.Equal(t, uint64(1), f.records.load(t, testTenant, testKeyID).Usage.Uses, "one use is stored")
	require.Len(t, f.sink.events, 2)
	assert.Equal(t, VerdictReleased, f.sink.events[0].Verdict)
	assert.Equal(t, verdictName(t, ErrReleaseNotPermitted), f.sink.events[1].Verdict)
}

// A use the record store cannot count releases nothing, and is audited as
// an error.
func TestReleaseKey_RecordStoreFailureWithholds(t *testing.T) {
	f := newFixture(t)
	storeErr := errors.New("policy store down")
	f.records.err = storeErr
	req, _ := f.request(t)
	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel, "the release is withheld")
	assert.ErrorIs(t, err, storeErr)
	var refusal *RefusalError
	assert.False(t, errors.As(err, &refusal), "a store failure is not a refusal")
	require.Len(t, f.sink.events, 1)
	assert.Equal(t, verdictError, f.sink.events[0].Verdict)
	assert.Zero(t, req.Record.Usage.Uses)
}

// A release whose decision passes but whose wrapping fails (here the
// result identifier is too long for the HPKE info) is withheld and audited
// once, with the error verdict; it is not a use of the key. A failure the
// audit sink cannot record reports both.
func TestReleaseKey_WrapFailureIsAudited(t *testing.T) {
	f := newFixture(t)
	req, a := f.request(t)
	a.resultID = strings.Repeat("r", math.MaxUint16+1)
	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel, "the release is withheld")
	assert.ErrorIs(t, err, ErrInvalidInfo)
	var refusal *RefusalError
	assert.False(t, errors.As(err, &refusal), "a wrapping failure is not a refusal")
	require.Len(t, f.sink.events, 1, "the failed release is audited once")
	assert.Equal(t, verdictError, f.sink.events[0].Verdict)
	assert.Equal(t, req.Record.KeyID, f.sink.events[0].KeyID)
	assert.Zero(t, req.Record.Usage.Uses, "a withheld release is not a use")

	again, a := f.request(t)
	a.resultID = strings.Repeat("r", math.MaxUint16+1)
	f.sink.err = errors.New("audit store down")
	rel, err = f.r.ReleaseKey(context.Background(), again)
	assert.Nil(t, rel)
	assert.ErrorIs(t, err, ErrInvalidInfo)
	var auditErr *AuditError
	assert.True(t, errors.As(err, &auditErr), "an unrecorded failure reports both")
}

func TestReleaseKey_ErrNoReleasePolicy(t *testing.T) {
	assertRefused(t, ErrNoReleasePolicy, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) {
		req.Record.Policy.Release = nil
	})
	assertRefused(t, ErrNoReleasePolicy, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) {
		req.Record.Policy = nil
	})
	assertRefused(t, ErrNoReleasePolicy, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) {
		req.Record.Policy.Release.PlatformClasses = nil
	})
}

// A key whose stored condition has a field this build does not know, as a
// newer build may write, is not released to evidence that meets every field
// it does know: the restriction nobody checked is not ignored.
func TestReleaseKey_UnknownStoredConditionFieldReleasesNothing(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	daos := testutil.NewMemoryDAOFactory()
	store, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	raw, err := dao.New(daos, keypolicy.DatabaseName, "key_policies", func() *keypolicy.Entity { return &keypolicy.Entity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	require.NoError(t, err)
	r, err := NewReleaser(testRegistry(t), f.nonces, store, f.sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)

	release := func(member string) (*Release, *keypolicy.Record, error) {
		t.Helper()
		req, _ := f.request(t)
		rec := req.Record
		condition, err := json.Marshal(rec.Policy.Release)
		require.NoError(t, err)
		condition = append(condition[:len(condition)-1], member+"}"...)
		rec.Policy.Release = nil
		doc, err := json.Marshal(&keypolicy.Entity{Name: testTenant + "/" + rec.Backend + "/" + rec.KeyID, Record: *rec})
		require.NoError(t, err)
		var fields, policy map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(doc, &fields))
		require.NoError(t, json.Unmarshal(fields["policy"], &policy))
		policy["release"] = condition
		fields["policy"], err = json.Marshal(policy)
		require.NoError(t, err)
		doc, err = json.Marshal(fields)
		require.NoError(t, err)
		var e keypolicy.Entity
		require.NoError(t, json.Unmarshal(doc, &e))
		require.NoError(t, raw.Save(ctx, &e))

		loaded, found, err := store.Load(ctx, testTenant, rec.Backend, rec.KeyID)
		require.NoError(t, err)
		require.True(t, found)
		req.Record = loaded
		rel, rerr := r.ReleaseKey(ctx, req)
		after, _, err := store.Load(ctx, testTenant, rec.Backend, rec.KeyID)
		require.NoError(t, err)
		return rel, after, rerr
	}

	rel, after, err := release(`,"min_firmware":"7"`)
	require.ErrorIs(t, err, ErrNoReleasePolicy)
	assert.Nil(t, rel)
	assert.Zero(t, after.Usage.Uses, "a refused release is not a use")

	rel, after, err = release("")
	require.NoError(t, err, "the evidence meets every known field")
	assert.NotNil(t, rel)
	assert.Equal(t, uint64(1), after.Usage.Uses)
}

func TestReleaseKey_ErrReleaseNonceInvalid(t *testing.T) {
	assertRefused(t, ErrReleaseNonceInvalid, func(t *testing.T, f *fixture, req *Request, _ *fakeAppraisal) {
		req.Nonce = f.issue(t, "other-dek", testNow)
	})
	assertRefused(t, ErrReleaseNonceInvalid, func(_ *testing.T, _ *fixture, req *Request, _ *fakeAppraisal) {
		req.Nonce = bytes.Repeat([]byte{1}, NonceSize)
	})

	// A nonce is single use: a second call with it is refused.
	f := newFixture(t)
	req, _ := f.request(t)
	_, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	_, err = f.r.ReleaseKey(context.Background(), req)
	assert.ErrorIs(t, err, ErrReleaseNonceInvalid)
}

func TestReleaseKey_ErrEvidenceStale(t *testing.T) {
	assertRefused(t, ErrEvidenceStale, func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
		req.Nonce = f.issue(t, testKeyID, testNow.Add(-5*time.Minute-time.Second))
		bind(t, *req, a)
	})
}

// slowNonces consumes from the fixture's ChallengeStore after advancing
// its clock by delay, as a nonce store slow to answer does.
type slowNonces struct {
	f     *fixture
	delay time.Duration
}

func (n slowNonces) Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error) {
	n.f.mu.Lock()
	n.f.clock = n.f.clock.Add(n.delay)
	n.f.mu.Unlock()
	return n.f.nonces.Consume(tenant, caller, keyID, nonce)
}

// Evidence age is measured when the nonce has been consumed: evidence
// fresh when the call began but stale once a slow nonce store answered is
// refused.
func TestReleaseKey_EvidenceAgeAfterNonceConsumed(t *testing.T) {
	f := newFixture(t)
	now := func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
	r, err := NewReleaser(testRegistry(t), slowNonces{f: f, delay: 2 * time.Minute}, f.records, f.sink, WithClock(now))
	require.NoError(t, err)
	f.r = r
	req, a := f.request(t)
	req.Nonce = f.issue(t, testKeyID, testNow.Add(-4*time.Minute))
	bind(t, req, a)
	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	require.ErrorIs(t, err, ErrEvidenceStale, "evidence older than the maximum once the nonce is consumed")
}

// unsetNonces consumes from the fixture's ChallengeStore and reports no
// issue time, as a store that lost it does.
type unsetNonces struct{ f *fixture }

func (n unsetNonces) Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error) {
	_, err := n.f.nonces.Consume(tenant, caller, keyID, nonce)
	return time.Time{}, err
}

// A nonce issued after the clock reads now, or with no issue time, cannot
// bound the evidence's age: the release is refused as stale.
func TestReleaseKey_EvidenceAgeNeedsAPastIssueTime(t *testing.T) {
	f := newFixture(t)
	req, a := f.request(t)
	req.Nonce = f.issue(t, testKeyID, testNow.Add(time.Hour))
	bind(t, req, a)
	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	require.ErrorIs(t, err, ErrEvidenceStale, "a nonce issued in the future")

	f = newFixture(t)
	r, err := NewReleaser(testRegistry(t), unsetNonces{f: f}, f.records, f.sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	f.r = r
	req, a = f.request(t)
	bind(t, req, a)
	rel, err = f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	require.ErrorIs(t, err, ErrEvidenceStale, "a nonce with no issue time")
}

func TestReleaseKey_ErrReleaseClassUnsupported(t *testing.T) {
	assertRefused(t, ErrReleaseClassUnsupported, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.format = "test/unknown"
	})
}

// A format that is verified but not declared a release target is refused at
// step 4, though the condition accepts its class; the same entry declared a
// target releases.
func TestReleaseKey_VerifiedFormatThatIsNoReleaseTarget(t *testing.T) {
	const added = "test/added-quote"
	accept := func(t *testing.T, f *fixture, req *Request, target bool) {
		t.Helper()
		acceptEntry(t, f, req, added, classTPM, target)
	}
	assertRefused(t, ErrReleaseClassUnsupported, func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
		accept(t, f, req, false)
		a.format = added
	})

	f := newFixture(t)
	req, a := f.request(t)
	accept(t, f, &req, true)
	a.format = added
	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// The contract excludes the class trustzone from release: a format of it is
// refused at step 4 though its entry declares it a release target and the
// condition accepts the class.
func TestReleaseKey_TrustZoneIsNeverAReleaseTarget(t *testing.T) {
	for _, name := range []EvidenceFormat{"dice", "test/hardware-root"} {
		for _, target := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/target=%t", name, target), func(t *testing.T) {
				assertRefused(t, ErrReleaseClassUnsupported, func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
					acceptEntry(t, f, req, name, "trustzone", target)
					a.format = name
				})
			})
		}
	}
}

// acceptEntry registers a verified format of class with f's Releaser, declared
// a release target or not, and makes req's condition accept that class.
func acceptEntry(t *testing.T, f *fixture, req *Request, name EvidenceFormat, class string, target bool) {
	t.Helper()
	entry := evidenceEntry(name, class)
	entry.ReleaseTarget = target
	require.NoError(t, f.r.registry.Register(entry))
	req.Record.Policy.Release.PlatformClasses = []string{class}
	req.Record.Policy.Release.MinTCB = nil
}

// A measurement log format is registered under the class of the registers it
// replays to, so its class alone would pass a condition that accepts that
// class. In the evidence field it is refused; in the log field it releases.
func TestReleaseKey_LaunchLogIsALogNotEvidence(t *testing.T) {
	const launchLog = "xkms-launch-log"
	accept := func(t *testing.T, f *fixture, req *Request) {
		t.Helper()
		require.NoError(t, f.r.registry.Register(logEntry(launchLog, classTPM, format.Log{StartsAtBoot: true, RecordsExceptions: true})))
		req.Record.Policy.Release.PlatformClasses = []string{classTPM}
		req.Record.Policy.Release.MinTCB = nil
	}
	assertRefused(t, ErrReleaseClassUnsupported, func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
		accept(t, f, req)
		a.format = launchLog
	})

	f := newFixture(t)
	req, a := f.request(t)
	accept(t, f, &req)
	a.format, a.logFormat = formatTPM, launchLog
	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

func TestReleaseKey_ErrEvidenceRefused(t *testing.T) {
	assertRefused(t, ErrEvidenceRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.failure = errors.New("signature")
	})
	assertRefused(t, ErrEvidenceRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.refValues = "other-values"
	})
	f := newFixture(t)
	req, a := f.request(t)
	a.refValues = "secret-golden-values"
	_, err := f.r.ReleaseKey(context.Background(), req)
	require.ErrorIs(t, err, ErrEvidenceRefused)
	assert.NotContains(t, err.Error(), "secret-golden-values", "a refusal names the check, not the value")
}

// An appraisal that names no attestation result releases nothing: the
// release and its audit record must name the result the decision used
// (sections 7 and 9), so a passing appraisal without one is refused, not
// wrapped, and is not a use of the key.
func TestReleaseKey_MissingResultIDRefused(t *testing.T) {
	f := newFixture(t)
	req, a := f.request(t)
	a.resultID = ""
	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel, "a refusal returns no key material")
	var refusal *RefusalError
	require.True(t, errors.As(err, &refusal), "got %v", err)
	require.ErrorIs(t, err, ErrEvidenceRefused)
	assert.Contains(t, refusal.Error(), "result identifier")
	assert.Empty(t, refusal.ResultID)
	require.Len(t, f.sink.events, 1, "the refusal is audited once")
	assert.Equal(t, verdictName(t, ErrEvidenceRefused), f.sink.events[0].Verdict)
	assert.Empty(t, f.sink.events[0].ResultID)
	assert.Zero(t, req.Record.Usage.Uses, "a refusal is not a use")
}

func TestReleaseKey_ErrCollateralUnavailable(t *testing.T) {
	assertRefused(t, ErrCollateralUnavailable, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.failure = fmt.Errorf("vcek: %w", ErrCollateralUnavailable)
	})
}

func TestReleaseKey_ErrNoAllowedAlgorithm(t *testing.T) {
	assertRefused(t, ErrNoAllowedAlgorithm, func(t *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
		req.Suites = []Suite{suiteX25519}
		bind(t, *req, a)
	})
	assertRefused(t, ErrNoAllowedAlgorithm, func(t *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
		req.BindingHash = "SHA-384" // computed, but not in the default allowed set
		bind(t, *req, a)
	})
	assertRefused(t, ErrNoAllowedAlgorithm, func(t *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
		x, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		req.RecipientPublicKey = spkiOf(t, x.PublicKey())
		bind(t, *req, a)
	})
}

func TestReleaseKey_ErrEvidenceNotBound(t *testing.T) {
	assertRefused(t, ErrEvidenceNotBound, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.binding = a.binding[:32]
	})
}

// The release has one binding, the binding digest, for every evidence
// format: report data that is the SHA-512 digest of the recipient key,
// in its raw form or as a SubjectPublicKeyInfo, binds neither the nonce
// nor the offer and is refused as not bound, for confidential-VM and TPM
// evidence alike.
func TestReleaseKey_KeyDigestBindingRefused(t *testing.T) {
	for _, format := range []EvidenceFormat{formatSNP, formatTPM} {
		for name, digest := range map[string]func(f *fixture, req *Request) []byte{
			"raw key": func(f *fixture, _ *Request) []byte { return certifiedDigest(f.priv.PublicKey().Bytes()) },
			"spki":    func(_ *fixture, req *Request) []byte { return certifiedDigest(req.RecipientPublicKey) },
		} {
			t.Run(string(format)+"/"+name, func(t *testing.T) {
				assertRefused(t, ErrEvidenceNotBound, func(_ *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
					if format == formatTPM {
						a.format = formatTPM
						req.Record.Policy.Release.PlatformClasses = []string{classTPM}
						req.Record.Policy.Release.MinTCB = nil
					}
					a.binding = digest(f, req)
				})
			})
		}
	}
}

func TestReleaseKey_ErrReleaseClassRefused(t *testing.T) {
	assertRefused(t, ErrReleaseClassRefused, func(t *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
		a.format = formatTPM
	})
	assertRefused(t, ErrReleaseClassRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.tcb = keypolicy.TCB{"snp": 21, "microcode": 250}
	})
	assertRefused(t, ErrReleaseClassRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.tcb = nil
	})
	assertRefused(t, ErrReleaseClassRefused, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.rootClass = string(claims.RootVirtual)
	})
}

func TestReleaseKey_ErrLaunchMeasurementAbsent(t *testing.T) {
	assertRefused(t, ErrLaunchMeasurementAbsent, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.entries = [][]byte{{0x01}}
	})
	assertRefused(t, ErrLaunchMeasurementAbsent, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.replayed = false
	})
}

func TestReleaseKey_ErrPolicyExceptionPresent(t *testing.T) {
	assertRefused(t, ErrPolicyExceptionPresent, func(_ *testing.T, _ *fixture, _ *Request, a *fakeAppraisal) {
		a.exceptions = []string{"secure-boot-disabled"}
	})
}

// requireDecision runs a passing request, with change applied to its
// record and appraisal, through ReleaseKey and checks what it returns and
// what it audits: a release when want is nil, otherwise a refusal that
// unwraps to want and carries no key material; either way one audit event
// with the verdict and the attestation result's ID.
func requireDecision(t *testing.T, change func(rec *keypolicy.Record, a *fakeAppraisal), want error) {
	t.Helper()
	f := newFixture(t)
	req, a := f.request(t)
	change(req.Record, a)

	rel, err := f.r.ReleaseKey(context.Background(), req)
	if want == nil {
		require.NoError(t, err)
		require.NotNil(t, rel)
		assert.Equal(t, req.Record.KeyID, rel.KeyID)
		assert.Equal(t, a.resultID, rel.ResultID)
		assert.Equal(t, SuiteDHKEMP256HKDFSHA256AES256GCM, rel.Suite)
		assert.NotEmpty(t, rel.Ciphertext)
	} else {
		assert.Nil(t, rel, "a refusal returns no key material")
		var refusal *RefusalError
		require.True(t, errors.As(err, &refusal), "got %v", err)
		require.ErrorIs(t, err, want)
		assert.Equal(t, req.Record.KeyID, refusal.KeyID)
		assert.Equal(t, a.resultID, refusal.ResultID)
	}

	require.Len(t, f.sink.events, 1, "every release decision is audited once")
	ev := f.sink.events[0]
	verdict := VerdictReleased
	if want != nil {
		verdict = verdictName(t, want)
	}
	assert.Equal(t, verdict, ev.Verdict, "audit verdict")
	assert.Equal(t, a.resultID, ev.ResultID, "audit result ID")
	assert.Equal(t, req.Record.KeyID, ev.KeyID)
	assert.Equal(t, a.format, ev.Format)
	assert.Equal(t, testNow, ev.At)
}

// virtual makes a a verified virtual TPM result behind boundary.
func virtual(a *fakeAppraisal, boundary string) {
	a.rootClass = string(claims.RootVirtual)
	a.boundary = boundary
}

// acceptVirtual makes rec accept a virtual result behind any of
// boundaries.
func acceptVirtual(rec *keypolicy.Record, boundaries ...string) {
	rec.Policy.Release.MinRootClass = claims.RootVirtual
	rec.Policy.Release.VTPMBoundaries = boundaries
}

// A release refused for the result's root class below the condition's
// minimum, including the empty minimum that means platform-rooted, or for
// its platform class, unwraps to ErrReleaseClassRefused; a refusal for any
// other reason does not.
func TestReleaseKey_ClassRefusalIsErrReleaseClassRefused(t *testing.T) {
	cases := []struct {
		name    string
		minimum claims.RootClass
		apprl   func(*fakeAppraisal)
	}{
		{name: "virtual below the empty minimum", apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootVirtual) }},
		{name: "virtual below platform-rooted", minimum: claims.RootPlatformRooted, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootVirtual) }},
		{name: "platform-rooted below hardware-rooted", minimum: claims.RootHardwareRooted, apprl: func(a *fakeAppraisal) { a.rootClass = string(claims.RootPlatformRooted) }},
		{name: "platform class not allowed", apprl: func(a *fakeAppraisal) { a.format = formatTPM }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
				rec.Policy.Release.MinRootClass = tc.minimum
				tc.apprl(a)
			}, ErrReleaseClassRefused)
		})
	}

	t.Run("other refusals are not class refusals", func(t *testing.T) {
		f := newFixture(t)
		req, a := f.request(t)
		a.failure = errors.New("signature")
		_, err := f.r.ReleaseKey(context.Background(), req)
		require.ErrorIs(t, err, ErrEvidenceRefused)
		assert.NotErrorIs(t, err, ErrReleaseClassRefused)
	})
}

// A condition stored before root classes existed, for TPM evidence, does
// not release to a virtual TPM: its empty minimum is platform-rooted. It
// decodes in either launch measurement form, the bare digests of now or
// the {name, digest} objects stored before, and keeps its digests.
func TestJudge_OldTPMConditionRefusesVirtual(t *testing.T) {
	digest, err := json.Marshal(launchDigest())
	require.NoError(t, err)
	decode := func(t *testing.T, launch string) *keypolicy.ReleaseCondition {
		t.Helper()
		var cond keypolicy.ReleaseCondition
		require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["`+refValues+
			`"],"launch_measurements":[`+launch+`],"max_evidence_age_seconds":300}`), &cond))
		require.Equal(t, [][]byte{launchDigest()}, cond.LaunchMeasurements)
		return &cond
	}
	cond := decode(t, string(digest))

	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		rec.Policy.Release = cond
		a.format = formatTPM
		virtual(a, claims.BoundaryHypervisor)
		a.host = affirmingHost()
	}, ErrReleaseClassRefused)

	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		rec.Policy.Release = cond
		a.format = formatTPM
	}, nil)

	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		rec.Policy.Release = cond
		a.format = formatTPM
		a.entries = [][]byte{{0x01}}
	}, ErrLaunchMeasurementAbsent)
}

// A condition stored with {name, digest} launch measurements named the
// measurement each digest had to equal; matching the digest against any
// launch entry would release to more evidence than its owner set, so it
// releases nothing until it is rewritten as digests.
func TestJudge_StoredNamedLaunchMeasurementsReleaseNothing(t *testing.T) {
	digest, err := json.Marshal(launchDigest())
	require.NoError(t, err)
	var cond keypolicy.ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["`+refValues+
		`"],"launch_measurements":[{"name":"launch","digest":`+string(digest)+`}],"max_evidence_age_seconds":300}`), &cond))
	require.Equal(t, [][]byte{launchDigest()}, cond.LaunchMeasurements)

	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		rec.Policy.Release = &cond
		a.format = formatTPM
	}, ErrNoReleasePolicy)
}

// A condition stored with an explicit zero evidence age released nothing
// before zero meant the server's maximum, and still releases nothing.
func TestJudge_StoredZeroEvidenceAgeReleasesNothing(t *testing.T) {
	var cond keypolicy.ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["`+classCVM+`"],"reference_values":["`+refValues+
		`"],"max_evidence_age_seconds":0}`), &cond))
	requireDecision(t, func(rec *keypolicy.Record, _ *fakeAppraisal) {
		rec.Policy.Release = &cond
	}, ErrNoReleasePolicy)

	var unset keypolicy.ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["`+classCVM+`"],"reference_values":["`+refValues+
		`"]}`), &unset))
	requireDecision(t, func(rec *keypolicy.Record, _ *fakeAppraisal) {
		rec.Policy.Release = &unset
	}, nil)
}

// Every root class against every minimum: a result releases only at or
// above the minimum, and an empty minimum is platform-rooted.
func TestJudge_RootClassTable(t *testing.T) {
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
				expect := ErrReleaseClassRefused
				if row[class] {
					expect = nil
				}
				requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
					rec.Policy.Release.MinRootClass = minimum
					if minimum == claims.RootVirtual {
						rec.Policy.Release.VTPMBoundaries = []string{claims.BoundaryInGuestSVSM}
					}
					a.rootClass = string(class)
					if class == claims.RootVirtual {
						a.boundary = claims.BoundaryInGuestSVSM
					}
				}, expect)
			})
		}
	}
}

// A result that names no root class, or one that is not approved, releases
// nothing, whatever the minimum.
func TestJudge_MissingClassRefused(t *testing.T) {
	for name, accept := range map[string]func(*keypolicy.Record){
		"platform-rooted minimum": func(*keypolicy.Record) {},
		"virtual minimum":         func(rec *keypolicy.Record) { acceptVirtual(rec, claims.BoundaryInGuestSVSM) },
	} {
		t.Run(name, func(t *testing.T) {
			for _, root := range []string{"", "firmware-rooted"} {
				requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
					accept(rec)
					a.rootClass = root
				}, ErrReleaseClassRefused)
			}
		})
	}
}

// A virtual result releases only behind a boundary the condition lists.
func TestJudge_BoundaryNotListed(t *testing.T) {
	accept := func(rec *keypolicy.Record) { acceptVirtual(rec, claims.BoundaryInGuestSVSM, "paravisor:openhcl") }
	for _, b := range []string{claims.BoundaryInGuestSVSM, "paravisor:openhcl"} {
		requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) { accept(rec); virtual(a, b) }, nil)
	}
	for _, b := range []string{claims.BoundaryInGuestSoftware, claims.BoundaryHypervisor, "paravisor:other", ""} {
		t.Run(b, func(t *testing.T) {
			requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
				accept(rec)
				virtual(a, b)
				a.host = affirmingHost()
			}, ErrReleaseClassRefused)
		})
	}
}

// A virtual TPM behind the hypervisor is judged with its host: without an
// identified, affirming host result its evidence is refused (step 5), and
// that is not a class refusal.
func TestJudge_HypervisorWithoutHostResult(t *testing.T) {
	cases := map[string]*HostAppraisal{
		"no host result":            nil,
		"affirming without an id":   withHost(func(h *HostAppraisal) { h.ResultID = "" }),
		"identified, not affirming": withHost(func(h *HostAppraisal) { h.Affirming = false }),
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			change := func(rec *keypolicy.Record, a *fakeAppraisal) {
				acceptVirtual(rec, claims.BoundaryHypervisor)
				virtual(a, claims.BoundaryHypervisor)
				a.host = tc
			}
			requireDecision(t, change, ErrEvidenceRefused)

			f := newFixture(t)
			req, a := f.request(t)
			change(req.Record, a)
			_, err := f.r.ReleaseKey(context.Background(), req)
			assert.NotErrorIs(t, err, ErrReleaseClassRefused)
		})
	}
}

// A virtual TPM behind the hypervisor whose host result is identified and
// affirming releases.
func TestJudge_HypervisorIdentifiedAffirmingHostReleases(t *testing.T) {
	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		acceptVirtual(rec, claims.BoundaryHypervisor)
		virtual(a, claims.BoundaryHypervisor)
		a.host = affirmingHost()
	}, nil)
}

// affirmingHost is a verified, affirming host result rooted in a
// manufacturer's TPM.
func affirmingHost() *HostAppraisal {
	return &HostAppraisal{
		ResultID:  testHostResultID,
		Verified:  true,
		Affirming: true,
		HostClass: claims.HostClassNone,
		RootClass: string(claims.RootHardwareRooted),
	}
}

// withHost is affirmingHost changed by edit.
func withHost(edit func(h *HostAppraisal)) *HostAppraisal {
	h := affirmingHost()
	edit(h)
	return h
}

// A hypervisor vTPM is judged with its host: a host result that is not
// identified, verified and affirming, or names no known host class, is
// refused at step 5; a host root class missing, unknown or below
// platform-rooted is refused at step 7 as a class refusal. Every refusal
// names the guest's appraisal result, never the host's.
func TestJudge_HostResultJudged(t *testing.T) {
	tests := []struct {
		name string
		edit func(h *HostAppraisal)
		want error
	}{
		{"no result id", func(h *HostAppraisal) { h.ResultID = "" }, ErrEvidenceRefused},
		{"not verified", func(h *HostAppraisal) { h.Verified = false }, ErrEvidenceRefused},
		{"verified, not affirming", func(h *HostAppraisal) { h.Affirming = false }, ErrEvidenceRefused},
		{"affirming, not verified", func(h *HostAppraisal) { h.Verified = false; h.Affirming = true }, ErrEvidenceRefused},
		{"no host class", func(h *HostAppraisal) { h.HostClass = "" }, ErrEvidenceRefused},
		{"unknown host class", func(h *HostAppraisal) { h.HostClass = "sgx" }, ErrEvidenceRefused},
		{"no root class", func(h *HostAppraisal) { h.RootClass = "" }, ErrReleaseClassRefused},
		{"unknown root class", func(h *HostAppraisal) { h.RootClass = "firmware-rooted" }, ErrReleaseClassRefused},
		{"virtual host", func(h *HostAppraisal) { h.RootClass = string(claims.RootVirtual) }, ErrReleaseClassRefused},
		{"platform-rooted host", func(h *HostAppraisal) { h.RootClass = string(claims.RootPlatformRooted) }, nil},
		{"sev-snp host", func(h *HostAppraisal) { h.HostClass = claims.HostClassSEVSNP }, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := withHost(tc.edit)
			change := func(rec *keypolicy.Record, a *fakeAppraisal) {
				acceptVirtual(rec, claims.BoundaryHypervisor)
				virtual(a, claims.BoundaryHypervisor)
				a.host = host
			}
			requireDecision(t, change, tc.want)
			if tc.want == nil {
				return
			}

			f := newFixture(t)
			req, a := f.request(t)
			change(req.Record, a)
			rel, err := f.r.ReleaseKey(context.Background(), req)
			assert.Nil(t, rel)
			var refusal *RefusalError
			require.True(t, errors.As(err, &refusal), "got %v", err)
			assert.Equal(t, resultName, refusal.ResultID)
			assert.Equal(t, errors.Is(tc.want, ErrReleaseClassRefused), errors.Is(err, ErrReleaseClassRefused))

			require.Len(t, f.sink.events, 1)
			ev := f.sink.events[0]
			assert.Equal(t, resultName, ev.ResultID)
			assert.NotEqual(t, host.ResultID, ev.ResultID)
			assert.Equal(t, testKeyID, ev.KeyID)
			assert.Equal(t, verdictName(t, tc.want), ev.Verdict)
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

// certifiedDigest is the SHA-512 digest of a recipient key's
// SubjectPublicKeyInfo, the key a vTPM attestation key certified.
func certifiedDigest(spki []byte) []byte {
	sum := sha512.Sum512(spki)
	return sum[:]
}

// attestationKeySPKI is a fresh P-256 vTPM attestation key's
// SubjectPublicKeyInfo.
func attestationKeySPKI(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return spkiOf(t, k.PublicKey())
}

// bindVTPM makes a's report data VTPMBindingDigest over ak for req and
// returns the request carrying it as a bound vTPM certifying certified.
func bindVTPM(t *testing.T, req *Request, a *fakeAppraisal, ak, boundAK, certified []byte) {
	t.Helper()
	d, err := VTPMBindingDigest(Params{BindingHash: DefaultBindingHash, Suites: req.Suites}, req.Nonce, boundAK)
	require.NoError(t, err)
	a.binding = d
	req.Appraisal = &boundVTPMAppraisal{fakeAppraisal: a, ak: ak, certified: certified}
}

// An SEV-SNP report with a bound vTPM binds the vTPM attestation key, not
// the recipient key: the release judges the report data against that key's
// VTPMBindingDigest and releases, wrapped to the recipient key; report data
// over another attestation key, or over the recipient key, is refused.
func TestReleaseKey_BoundVTPMChainReleases(t *testing.T) {
	f := newFixture(t)
	req, a := f.request(t)
	ak := attestationKeySPKI(t)
	bindVTPM(t, &req, a, ak, ak, certifiedDigest(req.RecipientPublicKey))
	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	opened, err := openRelease(t, f.priv, rel.Info, rel)
	require.NoError(t, err)
	assert.Equal(t, req.Material, opened)
	require.Len(t, f.sink.events, 1)
	assert.Equal(t, VerdictReleased, f.sink.events[0].Verdict)

	assertRefused(t, ErrEvidenceNotBound, func(t *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
		bindVTPM(t, req, a, attestationKeySPKI(t), attestationKeySPKI(t), certifiedDigest(req.RecipientPublicKey))
	})
	assertRefused(t, ErrEvidenceNotBound, func(_ *testing.T, _ *fixture, req *Request, a *fakeAppraisal) {
		// a's report data is the BindingDigest over the recipient key.
		req.Appraisal = &boundVTPMAppraisal{fakeAppraisal: a, ak: attestationKeySPKI(t), certified: certifiedDigest(req.RecipientPublicKey)}
	})
}

// A bound vTPM whose attestation key the report data binds correctly still
// releases only to the recipient key that attestation key certified: a
// certification of another key, of the key's raw form, or none, is refused
// and audited as not bound, and nothing is sealed.
func TestReleaseKey_BoundVTPMWrongRecipientRefused(t *testing.T) {
	other := spkiOf(t, workloadKey(t).PublicKey())
	for name, certified := range map[string]func(f *fixture) []byte{
		"another key certified": func(*fixture) []byte { return certifiedDigest(other) },
		"raw key certified":     func(f *fixture) []byte { return certifiedDigest(f.priv.PublicKey().Bytes()) },
		"no certification":      func(*fixture) []byte { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, ErrEvidenceNotBound, func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
				ak := attestationKeySPKI(t)
				bindVTPM(t, req, a, ak, ak, certified(f))
			})
		})
	}
}

// The bound-vTPM path authenticates the algorithm parameters and the nonce as
// the plain path does: report data binding the right attestation key, with
// the right key certified, is refused when it was made for another suite
// offer, hash name or nonce than the request presents.
func TestReleaseKey_BoundVTPMParamsNotBoundRefused(t *testing.T) {
	const hybrid = Suite("DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM")
	for name, change := range map[string]func(t *testing.T, f *fixture, p *Params, nonce *[]byte){
		"hybrid stripped from the offer": func(_ *testing.T, _ *fixture, p *Params, _ *[]byte) {
			p.Suites = append([]Suite{hybrid}, p.Suites...)
		},
		"offer dropped":  func(_ *testing.T, _ *fixture, p *Params, _ *[]byte) { p.Suites = nil },
		"hash name":      func(_ *testing.T, _ *fixture, p *Params, _ *[]byte) { p.BindingHash = "SHA-384" },
		"nonce replaced": func(t *testing.T, f *fixture, _ *Params, nonce *[]byte) { *nonce = f.issue(t, testKeyID, testNow) },
	} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, ErrEvidenceNotBound, func(t *testing.T, f *fixture, req *Request, a *fakeAppraisal) {
				req.Suites = []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}
				p := Params{BindingHash: DefaultBindingHash, Suites: req.Suites}
				nonce := req.Nonce
				change(t, f, &p, &nonce)
				ak := attestationKeySPKI(t)
				d, err := VTPMBindingDigest(p, nonce, ak)
				require.NoError(t, err)
				a.binding = d
				req.Appraisal = &boundVTPMAppraisal{fakeAppraisal: a, ak: ak, certified: certifiedDigest(req.RecipientPublicKey)}
			})
		})
	}
}

// A policy that allows a hybrid suite this build cannot seal with releases
// with the next allowed offer, never under the hybrid's name, and refuses an
// offer of the hybrid alone; a policy that allows only the hybrid refuses
// the classical suite too.
func TestReleaseKey_HybridSuiteUnderPolicy(t *testing.T) {
	const hybrid = Suite("DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM")
	classical := SuiteDHKEMP256HKDFSHA256AES256GCM
	both := cryptoagility.NewSet(cryptoagility.Name(hybrid), cryptoagility.Name(classical))
	hybridOnly := cryptoagility.NewSet(cryptoagility.Name(hybrid))
	for name, tc := range map[string]struct {
		allowed cryptoagility.Set
		offer   []Suite
		want    Suite // empty when the release is refused
	}{
		"hybrid first, classical next": {both, []Suite{hybrid, classical}, classical},
		"hybrid alone":                 {both, []Suite{hybrid}, ""},
		"policy allows hybrid only":    {hybridOnly, []Suite{hybrid, classical}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, WithAllowed(tc.allowed, nil))
			req, a := f.request(t)
			req.Suites = tc.offer
			ak := attestationKeySPKI(t)
			bindVTPM(t, &req, a, ak, ak, certifiedDigest(req.RecipientPublicKey))
			rel, err := f.r.ReleaseKey(context.Background(), req)
			if tc.want == "" {
				require.ErrorIs(t, err, ErrNoAllowedAlgorithm)
				assert.Nil(t, rel)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, rel.Suite)
			opened, err := openRelease(t, f.priv, rel.Info, rel)
			require.NoError(t, err)
			assert.Equal(t, req.Material, opened)
		})
	}
}

// The root class and boundary are judged at step 7 with the platform
// class: after the reference values (step 5) and the binding (step 6),
// before the launch measurements (step 8) and policy exceptions (step 9).
func TestJudge_RootClassAtStep7(t *testing.T) {
	spoilLater := func(a *fakeAppraisal) {
		a.entries = nil
		a.exceptions = []string{"secure-boot-disabled"}
	}

	requireDecision(t, func(_ *keypolicy.Record, a *fakeAppraisal) {
		spoilLater(a)
		a.rootClass = string(claims.RootVirtual)
	}, ErrReleaseClassRefused)
	requireDecision(t, func(_ *keypolicy.Record, a *fakeAppraisal) {
		spoilLater(a)
		a.rootClass = ""
	}, ErrReleaseClassRefused)
	requireDecision(t, func(rec *keypolicy.Record, a *fakeAppraisal) {
		spoilLater(a)
		acceptVirtual(rec, claims.BoundaryInGuestSVSM)
		virtual(a, claims.BoundaryInGuestSoftware)
	}, ErrReleaseClassRefused)

	requireDecision(t, func(_ *keypolicy.Record, a *fakeAppraisal) {
		a.rootClass = string(claims.RootVirtual)
		a.refValues = "other-values"
	}, ErrEvidenceRefused)
	requireDecision(t, func(_ *keypolicy.Record, a *fakeAppraisal) {
		a.rootClass = ""
		a.binding = make([]byte, ReportDataSize)
	}, ErrEvidenceNotBound)

	requireDecision(t, func(_ *keypolicy.Record, a *fakeAppraisal) {
		spoilLater(a)
	}, ErrLaunchMeasurementAbsent)
}

// wantVerdicts are the section 10 names, written out here and not taken
// from the package's own table, so a refusal audited or named under the
// wrong name fails.
var wantVerdicts = map[error]string{
	ErrReleaseNotPermitted:     "ErrReleaseNotPermitted",
	ErrNoReleasePolicy:         "ErrNoReleasePolicy",
	ErrReleaseNonceInvalid:     "ErrReleaseNonceInvalid",
	ErrEvidenceStale:           "ErrEvidenceStale",
	ErrReleaseClassUnsupported: "ErrReleaseClassUnsupported",
	ErrCollateralUnavailable:   "ErrCollateralUnavailable",
	ErrEvidenceRefused:         "ErrEvidenceRefused",
	ErrNoAllowedAlgorithm:      "ErrNoAllowedAlgorithm",
	ErrEvidenceNotBound:        "ErrEvidenceNotBound",
	ErrReleaseClassRefused:     "ErrReleaseClassRefused",
	ErrLaunchMeasurementAbsent: "ErrLaunchMeasurementAbsent",
	ErrPolicyExceptionPresent:  "ErrPolicyExceptionPresent",
}

// verdictName is the section 10 name a refusal unwrapping to want is
// audited under.
func verdictName(t *testing.T, want error) string {
	t.Helper()
	name, ok := wantVerdicts[want]
	require.True(t, ok, "%v is not a section 10 refusal", want)
	return name
}

// Every section 10 error has its name, and no other; an error outside the
// set has none.
func TestErrorName(t *testing.T) {
	for err, name := range wantVerdicts {
		assert.Equal(t, name, ErrorName(fmt.Errorf("wrapped: %w", err)))
	}
	assert.Len(t, refusalNames, len(wantVerdicts), "every named refusal is a section 10 refusal")
	assert.Empty(t, ErrorName(errors.New("other")))
	assert.Empty(t, ErrorName(ErrNilRecord), "a malformed request is not a refusal")
}

// A nonce store failure that is not a refusal is returned as is, not as a
// refusal, and is still audited, under the error verdict.
func TestReleaseKeyNonceStoreFailure(t *testing.T) {
	storeErr := errors.New("store down")
	sink := &recordingSink{}
	r, err := NewReleaser(testRegistry(t), failingNonces{storeErr}, newMemRecords(), sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	f := newFixture(t)
	req, a := f.request(t)
	rel, err := r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	assert.ErrorIs(t, err, storeErr)
	var refusal *RefusalError
	assert.False(t, errors.As(err, &refusal))
	require.Len(t, sink.events, 1, "the failed call is audited once")
	assert.Equal(t, verdictError, sink.events[0].Verdict)
	assert.Equal(t, req.Record.KeyID, sink.events[0].KeyID)
	assert.Equal(t, a.resultID, sink.events[0].ResultID)

	sink.err = errors.New("audit store down")
	_, err = r.ReleaseKey(context.Background(), req)
	assert.ErrorIs(t, err, storeErr)
	var auditErr *AuditError
	assert.True(t, errors.As(err, &auditErr), "an unrecorded failure reports both")
}

type failingNonces struct{ err error }

func (n failingNonces) Consume(string, string, string, []byte) (time.Time, error) {
	return time.Time{}, n.err
}

// A release the audit sink cannot record is withheld.
func TestReleaseKeyAuditFailureWithholdsKey(t *testing.T) {
	f := newFixture(t)
	sinkErr := errors.New("audit store down")
	f.sink.err = sinkErr
	req, _ := f.request(t)
	req.Record.Policy.MaxUsageCount = 1
	stored, err := f.records.CompareAndPut(context.Background(), testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, stored)

	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	var auditErr *AuditError
	require.True(t, errors.As(err, &auditErr))
	assert.ErrorIs(t, err, sinkErr)
	assert.Zero(t, req.Record.Usage.Uses, "a withheld release is not a use")
	assert.Zero(t, f.records.load(t, testTenant, testKeyID).Usage.Uses, "the stored use is given back")

	// The audit store is back: the one permitted use still releases.
	f.sink.err = nil
	next, _ := f.request(t)
	next.Record = req.Record
	rel, err = f.r.ReleaseKey(context.Background(), next)
	require.NoError(t, err)
	assert.NotNil(t, rel)
}

// changingSink fails to record a release after another writer changed the
// key's stored record, as a second server tagging the key meanwhile does.
type changingSink struct {
	t       *testing.T
	records *memRecords
	err     error
	// change is the other writer's change; nil tags the key.
	change func(*keypolicy.Record)
}

func (s changingSink) RecordRelease(ctx context.Context, ev AuditEvent) error {
	if ev.Verdict != VerdictReleased {
		return nil
	}
	cur := s.records.load(s.t, ev.Tenant, ev.KeyID)
	changed := cur.Clone()
	if s.change != nil {
		s.change(changed)
	} else {
		changed.Tags = map[string]string{"owner": "other"}
	}
	swapped, err := s.records.CompareAndPut(ctx, ev.Tenant, cur, changed)
	require.NoError(s.t, err)
	require.True(s.t, swapped)
	return s.err
}

// A release whose audit fails after another writer changed the record
// still gives its use back, and keeps the other writer's change.
func TestReleaseKeyAuditFailureGivesBackAChangedRecordsUse(t *testing.T) {
	f := newFixture(t)
	sinkErr := errors.New("audit store down")
	r, err := NewReleaser(testRegistry(t), f.nonces, f.records, changingSink{t: t, records: f.records, err: sinkErr},
		WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	f.r = r
	req, _ := f.request(t)
	req.Record.Policy.MaxUsageCount = 1
	stored, err := f.records.CompareAndPut(context.Background(), testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, stored)

	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	require.ErrorIs(t, err, sinkErr)
	assert.NotContains(t, err.Error(), "restore use", "the use is given back")
	got := f.records.load(t, testTenant, testKeyID)
	assert.Zero(t, got.Usage.Uses, "the stored use is given back")
	assert.Zero(t, got.OperationCounts[keypolicy.OpReleaseKey])
	assert.Equal(t, "other", got.Tags["owner"], "the other writer's change is kept")
	require.NoError(t, got.CheckMetered(testCaller, keypolicy.OpReleaseKey, false, 0, testNow), "the one permitted use is left")
}

// A usage limit set while a release awaits its audit takes its base from
// the count that holds the release's use; a failed audit gives back the
// use and lowers the base with it, so the limit's whole allowance is left.
func TestReleaseKeyAuditFailureGivesBackUnderALimitSetMeanwhile(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.records.strict = true
	sinkErr := errors.New("audit store down")
	limit := func(rec *keypolicy.Record) {
		// As the key management policy setter limits an unlimited key.
		rec.Policy.MaxUsageCount, rec.Policy.UsesBase = 1, rec.Usage.Uses
	}
	r, err := NewReleaser(testRegistry(t), f.nonces, f.records,
		changingSink{t: t, records: f.records, err: sinkErr, change: limit},
		WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	req, _ := f.request(t)
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	_, err = r.ReleaseKey(ctx, req)
	require.ErrorIs(t, err, sinkErr)
	assert.NotContains(t, err.Error(), "restore use", "the use is given back")
	got := f.records.load(t, testTenant, testKeyID)
	assert.Zero(t, got.Usage.Uses, "the stored use is given back")
	assert.Equal(t, uint64(1), got.Policy.MaxUsageCount, "the other writer's limit is kept")
	assert.Zero(t, got.Policy.UsesBase, "the limit's base no longer counts the given-back use")

	// The one use the limit allows still releases, and only once.
	for i := range 2 {
		next, _ := f.request(t)
		next.Record = f.records.load(t, testTenant, testKeyID)
		rel, err := f.r.ReleaseKey(ctx, next)
		if i == 0 {
			require.NoError(t, err, "the limit's one use releases")
			continue
		}
		assert.Nil(t, rel)
		assert.ErrorIs(t, err, ErrReleaseNotPermitted, "the limit's one use is spent")
	}
}

// A key deleted and created again under the same ID while a release
// awaits its audit is another key: the failed audit gives back no use of
// it.
func TestReleaseKeyAuditFailureLeavesAReplacementKeysUses(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.records.strict = true
	sinkErr := errors.New("audit store down")
	replace := func(rec *keypolicy.Record) {
		// The replacement key, created later, has one release of its own.
		next := testRecord()
		next.CreatedAt = testNow.Unix() + 1
		next.Usage.Uses = 1
		next.OperationCounts = map[keypolicy.Operation]uint64{keypolicy.OpReleaseKey: 1}
		*rec = *next
	}
	r, err := NewReleaser(testRegistry(t), f.nonces, f.records,
		changingSink{t: t, records: f.records, err: sinkErr, change: replace},
		WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	req, _ := f.request(t)
	req.Record.CreatedAt = testNow.Unix() - 60
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	_, err = r.ReleaseKey(ctx, req)
	require.ErrorIs(t, err, sinkErr)
	got := f.records.load(t, testTenant, testKeyID)
	assert.Equal(t, uint64(1), got.Usage.Uses, "the replacement key keeps its use")
	assert.Equal(t, uint64(1), got.OperationCounts[keypolicy.OpReleaseKey])
}

// A limited policy replaced by another while a release awaits its audit
// passes its base on (as the key management policy setter does); that base
// was taken before the use, so a failed audit gives back the use and
// leaves the base.
func TestReleaseKeyAuditFailureKeepsTheBaseOfAReplacedLimit(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.records.strict = true
	sinkErr := errors.New("audit store down")
	relimit := func(rec *keypolicy.Record) {
		rec.Policy.Version++
		rec.Policy.MaxUsageCount = 5
		rec.Policy.UpdatedAt = testNow.Unix()
	}
	r, err := NewReleaser(testRegistry(t), f.nonces, f.records,
		changingSink{t: t, records: f.records, err: sinkErr, change: relimit},
		WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	req, _ := f.request(t)
	// Two uses counted for reporting before the key was first limited.
	req.Record.Usage.Uses = 2
	req.Record.Policy.MaxUsageCount, req.Record.Policy.UsesBase = 3, 2
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	_, err = r.ReleaseKey(ctx, req)
	require.ErrorIs(t, err, sinkErr)
	assert.NotContains(t, err.Error(), "restore use", "the use is given back")
	got := f.records.load(t, testTenant, testKeyID)
	assert.Equal(t, uint64(2), got.Usage.Uses, "the stored use is given back")
	assert.Equal(t, uint64(5), got.Policy.MaxUsageCount, "the other writer's limit is kept")
	assert.Equal(t, uint64(2), got.Policy.UsesBase, "the replaced limit's base is kept")
}

// cancelingSink cancels the request's context and fails to record a
// release, as an audit that timed out.
type cancelingSink struct {
	cancel context.CancelFunc
	err    error
}

func (s cancelingSink) RecordRelease(_ context.Context, ev AuditEvent) error {
	if ev.Verdict == VerdictReleased {
		s.cancel()
	}
	return s.err
}

// ctxRecords is a record store that refuses a call on a done context.
type ctxRecords struct{ *memRecords }

func (c ctxRecords) CompareAndPut(ctx context.Context, tenant string, expected, next *keypolicy.Record) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return c.memRecords.CompareAndPut(ctx, tenant, expected, next)
}

func (c ctxRecords) Load(ctx context.Context, tenant, backend, keyID string) (*keypolicy.Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return c.memRecords.Load(ctx, tenant, backend, keyID)
}

// A release whose audit fails as its request is cancelled still gives
// back its use: the give-back does not run on the cancelled context.
func TestReleaseKeyAuditFailureGivesBackAfterCancel(t *testing.T) {
	f := newFixture(t)
	f.records.strict = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sinkErr := context.DeadlineExceeded
	r, err := NewReleaser(testRegistry(t), f.nonces, ctxRecords{f.records}, cancelingSink{cancel: cancel, err: sinkErr},
		WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	req, _ := f.request(t)
	req.Record.Policy.MaxUsageCount = 1
	swapped, err := f.records.CompareAndPut(context.Background(), testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	rel, err := r.ReleaseKey(ctx, req)
	assert.Nil(t, rel)
	require.ErrorIs(t, err, sinkErr)
	assert.NotContains(t, err.Error(), "restore use", "the use is given back")
	got := f.records.load(t, testTenant, testKeyID)
	assert.Zero(t, got.Usage.Uses, "the stored use is given back")
	require.NoError(t, got.CheckMetered(testCaller, keypolicy.OpReleaseKey, false, 0, testNow), "the one permitted use is left")
}

// outageRecords is a record store whose next fails calls fail, as a store
// in a short outage.
type outageRecords struct {
	*memRecords
	fails *atomic.Int32
}

var errStoreOutage = errors.New("record store unavailable")

func (o outageRecords) CompareAndPut(ctx context.Context, tenant string, expected, next *keypolicy.Record) (bool, error) {
	if o.fails.Add(-1) >= 0 {
		return false, errStoreOutage
	}
	return o.memRecords.CompareAndPut(ctx, tenant, expected, next)
}

func (o outageRecords) Load(ctx context.Context, tenant, backend, keyID string) (*keypolicy.Record, bool, error) {
	if o.fails.Add(-1) >= 0 {
		return nil, false, errStoreOutage
	}
	return o.memRecords.Load(ctx, tenant, backend, keyID)
}

// outageSink fails to record a release and starts a record store outage.
type outageSink struct {
	fails *atomic.Int32
	err   error
}

func (s outageSink) RecordRelease(_ context.Context, ev AuditEvent) error {
	if ev.Verdict == VerdictReleased {
		s.fails.Store(3)
	}
	return s.err
}

// A release whose audit fails while the record store is briefly down
// still gives back its use once the store is back.
func TestReleaseKeyAuditFailureGivesBackAfterAStoreOutage(t *testing.T) {
	f := newFixture(t)
	f.records.strict = true
	fails := new(atomic.Int32)
	sinkErr := errors.New("audit store down")
	r, err := NewReleaser(testRegistry(t), f.nonces, outageRecords{f.records, fails}, outageSink{fails: fails, err: sinkErr},
		WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	req, _ := f.request(t)
	req.Record.Policy.MaxUsageCount = 1
	swapped, err := f.records.CompareAndPut(context.Background(), testTenant, nil, req.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	rel, err := r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	require.ErrorIs(t, err, sinkErr)
	assert.NotContains(t, err.Error(), "restore use", "the use is given back")
	got := f.records.load(t, testTenant, testKeyID)
	assert.Zero(t, got.Usage.Uses, "the stored use is given back")
	require.NoError(t, got.CheckMetered(testCaller, keypolicy.OpReleaseKey, false, 0, testNow), "the one permitted use is left")
}

// heldSink holds a release's audit until released, then fails it, as an
// audit store that times out.
type heldSink struct {
	held    chan<- struct{}
	release <-chan struct{}
	err     error
}

func (s heldSink) RecordRelease(_ context.Context, ev AuditEvent) error {
	if ev.Verdict != VerdictReleased {
		return nil
	}
	s.held <- struct{}{}
	<-s.release
	return s.err
}

// Releases on many servers await their audits when a usage limit is set,
// so the limit's base counts every one of their uses; the audits then fail
// together, and the give-backs racing each other leave the base at the
// uses the key had before them, so the limit's whole allowance is left.
func TestReleaseKeyConcurrentAuditFailuresUnderALimitSetMeanwhile(t *testing.T) {
	const servers, allowed = 16, 2
	ctx := context.Background()
	f := newFixture(t)
	f.records.strict = true
	seed, _ := f.request(t)
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, seed.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	sinkErr := errors.New("audit store down")
	held, release := make(chan struct{}), make(chan struct{})
	errs := make(chan error, servers)
	for range servers {
		r, err := NewReleaser(testRegistry(t), f.nonces, f.records, heldSink{held: held, release: release, err: sinkErr},
			WithClock(func() time.Time { return testNow }))
		require.NoError(t, err)
		req, _ := f.request(t)
		req.Record = f.records.load(t, testTenant, testKeyID)
		go func() {
			_, err := r.ReleaseKey(ctx, req)
			errs <- err
		}()
		<-held // its use is stored, its audit is pending
	}

	// The key management policy setter limits the key, as an unlimited
	// key's limit, from the uses stored now.
	cur := f.records.load(t, testTenant, testKeyID)
	require.Equal(t, uint64(servers), cur.Usage.Uses)
	limited := cur.Clone()
	limited.Policy.Version++
	limited.Policy.MaxUsageCount, limited.Policy.UsesBase = allowed, cur.Usage.Uses
	swapped, err = f.records.CompareAndPut(ctx, testTenant, cur, limited)
	require.NoError(t, err)
	require.True(t, swapped)

	close(release)
	for range servers {
		err := <-errs
		require.ErrorIs(t, err, sinkErr)
		assert.NotContains(t, err.Error(), "restore use", "the use is given back")
	}
	got := f.records.load(t, testTenant, testKeyID)
	assert.Zero(t, got.Usage.Uses, "every stored use is given back")
	assert.Zero(t, got.OperationCounts[keypolicy.OpReleaseKey])
	assert.Zero(t, got.Policy.UsesBase, "the limit's base counts none of the given-back uses")

	// The limit's allowance releases, and only it.
	for i := range allowed + 1 {
		next, _ := f.request(t)
		next.Record = f.records.load(t, testTenant, testKeyID)
		rel, err := f.r.ReleaseKey(ctx, next)
		if i < allowed {
			require.NoError(t, err, "use %d of the limit releases", i+1)
			continue
		}
		assert.Nil(t, rel)
		assert.ErrorIs(t, err, ErrReleaseNotPermitted, "the limit's allowance is spent")
	}
}

// firstHeldSink holds the audit of the first release until release is
// closed, then fails it with err; every later audit records at once.
type firstHeldSink struct {
	first   chan struct{} // holds one token, taken by the first release
	held    chan struct{}
	release chan struct{}
	err     error
}

func (s firstHeldSink) RecordRelease(_ context.Context, ev AuditEvent) error {
	if ev.Verdict != VerdictReleased {
		return nil
	}
	select {
	case <-s.first:
	default:
		return nil
	}
	s.held <- struct{}{}
	<-s.release
	return s.err
}

// The audit of a release, and the give-back of its failure, run outside
// the lock of its key: while one release's audit is held, another release
// of the same key on the same Releaser is decided and returned, and the
// held one's failure then gives back only its own use.
func TestReleaseKeyAuditRunsOutsideTheKeyLock(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.records.strict = true
	seed, _ := f.request(t)
	swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, seed.Record)
	require.NoError(t, err)
	require.True(t, swapped)

	sinkErr := errors.New("audit store down")
	sink := firstHeldSink{first: make(chan struct{}, 1), held: make(chan struct{}), release: make(chan struct{}), err: sinkErr}
	sink.first <- struct{}{}
	r, err := NewReleaser(testRegistry(t), f.nonces, f.records, sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)

	req, _ := f.request(t)
	req.Record = f.records.load(t, testTenant, testKeyID)
	errs := make(chan error, 1)
	go func() {
		_, err := r.ReleaseKey(ctx, req)
		errs <- err
	}()
	<-sink.held // its use is stored, its audit is pending

	done := make(chan error, 1)
	other, _ := f.request(t)
	other.Record = f.records.load(t, testTenant, testKeyID)
	go func() {
		_, err := r.ReleaseKey(ctx, other)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err, "the other release is decided while the first audit is held")
	case <-time.After(10 * time.Second):
		close(sink.release)
		t.Fatal("the other release waited on the held audit")
	}
	assert.Equal(t, uint64(2), other.Record.Usage.Uses, "the caller's record is the stored one")

	close(sink.release)
	require.ErrorIs(t, <-errs, sinkErr)
	got := f.records.load(t, testTenant, testKeyID)
	assert.Equal(t, uint64(1), got.Usage.Uses, "only the failed audit's use is given back")
	assert.Equal(t, uint64(1), got.OperationCounts[keypolicy.OpReleaseKey])
}

// heldNonces and heldRecords hold the first call they get until release is
// closed, as a store that does not answer does, and serve every other.
type heldNonces struct {
	Nonces
	first   <-chan struct{}
	held    chan<- struct{}
	release <-chan struct{}
}

func (h heldNonces) Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error) {
	select {
	case <-h.first:
		close(h.held)
		<-h.release
	default:
	}
	return h.Nonces.Consume(tenant, caller, keyID, nonce)
}

type heldRecords struct {
	*memRecords
	first   <-chan struct{}
	held    chan<- struct{}
	release <-chan struct{}
}

func (h heldRecords) CompareAndPut(ctx context.Context, tenant string, expected, next *keypolicy.Record) (bool, error) {
	select {
	case <-h.first:
		close(h.held)
		<-h.release
	default:
	}
	return h.memRecords.CompareAndPut(ctx, tenant, expected, next)
}

// A nonce or record store that does not answer one release delays no other,
// not even one of the same key, which shares every lock the first takes.
// The held release decided on the record as it was before the other
// counted its use, so its own guarded write refuses it and one use is
// stored.
func TestReleaseKey_StoresRunOutsideTheKeyLock(t *testing.T) {
	for _, store := range []string{"nonces", "records"} {
		t.Run(store, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t)
			f.records.strict = true
			seed, _ := f.request(t)
			swapped, err := f.records.CompareAndPut(ctx, testTenant, nil, seed.Record)
			require.NoError(t, err)
			require.True(t, swapped)

			first, held, release := make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
			first <- struct{}{}
			var nonces Nonces = f.nonces
			var records Records = f.records
			if store == "nonces" {
				nonces = heldNonces{f.nonces, first, held, release}
			} else {
				records = heldRecords{f.records, first, held, release}
			}
			r, err := NewReleaser(testRegistry(t), nonces, records, f.sink, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)

			// Both releases share the caller's record.
			req, _ := f.request(t)
			req.Record = f.records.load(t, testTenant, testKeyID)
			other, _ := f.request(t)
			other.Record = req.Record
			errs, done := make(chan error, 1), make(chan error, 1)
			go func() {
				_, err := r.ReleaseKey(ctx, req)
				errs <- err
			}()
			<-held
			go func() {
				_, err := r.ReleaseKey(ctx, other)
				done <- err
			}()
			select {
			case err := <-done:
				require.NoError(t, err, "the other release is taken while the store holds the first")
			case <-time.After(10 * time.Second):
				close(release)
				t.Fatal("the other release waited on the held store")
			}

			close(release)
			require.ErrorIs(t, <-errs, ErrReleaseNotPermitted, "the record changed since the first release read it")
			got := f.records.load(t, testTenant, testKeyID)
			assert.Equal(t, uint64(1), got.Usage.Uses, "one release stored one use")
			assert.Equal(t, uint64(1), other.Record.Usage.Uses, "the caller's record is the stored one")
			_, err = f.nonces.Consume(testTenant, testCaller, testKeyID, req.Nonce)
			assert.ErrorIs(t, err, ErrReleaseNonceInvalid, "the refused release used its nonce up")
		})
	}
}

func TestReleaseKey_AuditNamesTheDecision(t *testing.T) {
	f := newFixture(t)
	req, _ := f.request(t)
	req.KeyVersion = 3

	_, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, f.sink.events, 1)
	ev := f.sink.events[0]
	assert.Equal(t, 1, ev.RecordVersion)
	assert.Equal(t, uint32(3), ev.KeyVersion)
	assert.Equal(t, classCVM, ev.PlatformClass)
	assert.Equal(t, refValues, ev.ReferenceValues)
	assert.Equal(t, VerdictReleased, ev.Verdict)
}

// A refusal the audit sink cannot record still refuses, and reports both.
func TestReleaseKeyRefusalAuditFailure(t *testing.T) {
	f := newFixture(t)
	sinkErr := errors.New("audit store down")
	f.sink.err = sinkErr
	req, a := f.request(t)
	a.failure = errors.New("signature")

	rel, err := f.r.ReleaseKey(context.Background(), req)
	assert.Nil(t, rel)
	var refusal *RefusalError
	assert.True(t, errors.As(err, &refusal))
	assert.ErrorIs(t, err, sinkErr)
	assert.ErrorIs(t, err, ErrEvidenceRefused)
}

func TestReleaseKeyRejectsMalformedRequests(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req, _ := f.request(t)

	r := req
	r.Record = nil
	_, err := f.r.ReleaseKey(ctx, r)
	assert.ErrorIs(t, err, ErrNilRecord)
	r = req
	r.Appraisal = nil
	_, err = f.r.ReleaseKey(ctx, r)
	assert.ErrorIs(t, err, ErrNilAppraisal)
	r = req
	r.Material = nil
	_, err = f.r.ReleaseKey(ctx, r)
	assert.ErrorIs(t, err, ErrNoMaterial)
	assert.Empty(t, f.sink.events, "a malformed request is not a release decision")
}

func TestNewReleaserRejectsNil(t *testing.T) {
	nonces := NewChallengeStore(0, nil)
	records := newMemRecords()
	_, err := NewReleaser(nil, nonces, records, &recordingSink{})
	assert.ErrorIs(t, err, ErrNilRegistry)
	_, err = NewReleaser(format.NewRegistry(), nil, records, &recordingSink{})
	assert.ErrorIs(t, err, ErrNilNonces)
	_, err = NewReleaser(format.NewRegistry(), nonces, nil, &recordingSink{})
	assert.ErrorIs(t, err, ErrNilRecords)
	_, err = NewReleaser(format.NewRegistry(), nonces, records, nil)
	assert.ErrorIs(t, err, ErrNilAuditSink)
}

// Hardware classes are the format registry's entries: a format registered
// at run time is judged by the class it was registered under, and one not
// registered is refused.
func TestReleaseKey_ClassComesFromTheFormatRegistry(t *testing.T) {
	added := EvidenceFormat("test/new-tee-report")
	reg := testRegistry(t)
	require.NoError(t, reg.Register(evidenceEntry(added, classCVM)))

	f := newFixture(t)
	r, err := NewReleaser(reg, f.nonces, f.records, f.sink, WithClock(func() time.Time { return testNow }))
	require.NoError(t, err)
	f.r = r
	req, a := f.request(t)
	a.format = added
	rel, err := f.r.ReleaseKey(context.Background(), req)
	require.NoError(t, err, "a format registered at run time under an allowed class is released to")
	require.NotNil(t, rel)

	// The fixture's own registry does not hold the format.
	g := newFixture(t)
	req, a = g.request(t)
	a.format = added
	_, err = g.r.ReleaseKey(context.Background(), req)
	assert.ErrorIs(t, err, ErrReleaseClassUnsupported)
}
