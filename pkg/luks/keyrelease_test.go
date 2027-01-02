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

package luks

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

const krFormat keyrelease.EvidenceFormat = "test/sev-snp-report"

const (
	krClass     = "confidential-vm"
	krRefValues = "volume-cvm-2026-12"
	krPolicy    = "volume-release-v1"
	krVolumeMiB = 20
	krTenant    = "acme"
	krCaller    = "spiffe://acme/node-1"
)

var krNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// krAppraisal is a Verifier result the test controls. Its report data
// binds nonce and spki, the node's recipient key.
type krAppraisal struct {
	verified bool
	spki     []byte
	nonce    []byte
}

// krLaunch is the launch digest the volume's release condition names.
var krLaunch = bytes.Repeat([]byte{0xaa}, 48)

// krLogFormat is the measurement log format the node's evidence carries,
// registered as one that starts at boot and records policy exceptions.
const krLogFormat keyrelease.LogFormat = "test/tcg-event-log"

var errKRSignature = errors.New("evidence signature does not verify")

func (a *krAppraisal) ResultID() string                  { return "ar-luks-0001" }
func (a *krAppraisal) Format() keyrelease.EvidenceFormat { return krFormat }
func (a *krAppraisal) Failure() error {
	if a.verified {
		return nil
	}
	return errKRSignature
}
func (a *krAppraisal) ReferenceValues() string               { return krRefValues }
func (a *krAppraisal) TCB() keypolicy.TCB                    { return nil }
func (a *krAppraisal) LogReplayed() bool                     { return true }
func (a *krAppraisal) LogFromBoot() bool                     { return true }
func (a *krAppraisal) LogFormat() keyrelease.LogFormat       { return krLogFormat }
func (a *krAppraisal) LaunchEntries() [][]byte               { return [][]byte{krLaunch} }
func (a *krAppraisal) PolicyExceptions() []string            { return nil }
func (a *krAppraisal) RootClass() string                     { return string(claims.RootPlatformRooted) }
func (a *krAppraisal) VTPMBoundary() string                  { return "" }
func (a *krAppraisal) HostResult() *keyrelease.HostAppraisal { return nil }
func (a *krAppraisal) KeyBinding() []byte {
	d, err := keyrelease.BindingDigest(keyrelease.Params{BindingHash: keyrelease.DefaultBindingHash}, a.nonce, a.spki)
	if err != nil {
		return nil
	}
	return d
}
func (s *krSink) RecordRelease(context.Context, keyrelease.AuditEvent) error { return nil }

type krSink struct{}

// krService is an in-process key service: attested-key-release over a set
// of key records and their material.
type krService struct {
	t        *testing.T
	releaser *keyrelease.Releaser
	nonces   *keyrelease.ChallengeStore
	records  *keypolicy.Store
	mu       sync.Mutex
	keys     map[string][]byte
	calls    []KeyReleaseRequest
}

func newKRService(t *testing.T) *krService {
	t.Helper()
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(format.Entry{
		Name: krFormat, Class: krClass,
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
		// krAppraisal is already the verified result.
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return nil, errors.New("the fixture appraises nothing")
		}),
		ReleaseTarget: true,
	}))
	require.NoError(t, reg.Register(format.Entry{
		Name: krLogFormat, Class: krClass,
		Claims: map[string]claims.Class{"security_events": claims.ClassMeasured},
		Log:    format.Log{StartsAtBoot: true, RecordsExceptions: true},
	}))
	clock := func() time.Time { return krNow }
	nonces := keyrelease.NewChallengeStore(time.Minute, clock)
	records, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	r, err := keyrelease.NewReleaser(reg, nonces, records, &krSink{}, keyrelease.WithClock(clock))
	require.NoError(t, err)
	return &krService{t: t, releaser: r, nonces: nonces, records: records, keys: map[string][]byte{}}
}

// addKey creates keyID's material and stores its policy record, which
// every release of it counts a use on.
func (s *krService) addKey(keyID string) {
	m := make([]byte, 32)
	_, err := rand.Read(m)
	require.NoError(s.t, err)
	s.keys[keyID] = m
	stored, err := s.records.CompareAndPut(context.Background(), krTenant, nil, krRecord(keyID))
	require.NoError(s.t, err)
	require.True(s.t, stored)
}

// uses returns the release uses keyID's stored record counts.
func (s *krService) uses(keyID string) uint64 {
	rec, found, err := s.records.Load(context.Background(), krTenant, "software", keyID)
	require.NoError(s.t, err)
	require.True(s.t, found)
	return rec.OperationCounts[keypolicy.OpReleaseKey]
}

func krRecord(keyID string) *keypolicy.Record {
	rec := keypolicy.Implicit(keyID, "software")
	rec.Policy = &keypolicy.Policy{
		Version: 1,
		Release: &keypolicy.ReleaseCondition{
			PlatformClasses:       []string{krClass},
			ReferenceValues:       []string{krRefValues},
			LaunchMeasurements:    [][]byte{krLaunch},
			MaxEvidenceAgeSeconds: 300,
		},
	}
	return rec
}

// releaseFor returns the node's ReleaseKey call presenting a: each call
// takes a fresh nonce, and a's evidence binds it with the node's key.
func (s *krService) releaseFor(a *krAppraisal) ReleaseFunc {
	return func(ctx context.Context, req KeyReleaseRequest) (*keyrelease.Release, error) {
		s.mu.Lock()
		s.calls = append(s.calls, req)
		m, ok := s.keys[req.KeyID]
		s.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("unknown key %q", req.KeyID)
		}
		if req.ReleasePolicy != krPolicy {
			return nil, fmt.Errorf("key %q is not under policy %q", req.KeyID, req.ReleasePolicy)
		}
		c, err := s.nonces.Issue(krTenant, krCaller, req.KeyID)
		if err != nil {
			return nil, err
		}
		ev := *a
		ev.nonce = c.Nonce
		rec, found, err := s.records.Load(ctx, krTenant, "software", req.KeyID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("no policy record for key %q", req.KeyID)
		}
		return s.releaser.ReleaseKey(ctx, keyrelease.Request{
			Record: rec, Material: bytes.Clone(m),
			Tenant: krTenant, Caller: krCaller, Nonce: c.Nonce,
			RecipientPublicKey: a.spki, Appraisal: &ev,
		})
	}
}

func (s *krService) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

type krNode struct {
	recipient *HPKERecipient
	appraisal *krAppraisal
}

func newKRNode(t *testing.T, verified bool) *krNode {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	r, err := NewHPKERecipient(priv)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	require.NoError(t, err)
	return &krNode{recipient: r, appraisal: &krAppraisal{verified: verified, spki: spki}}
}

func krKDF() luks2.KDFParams {
	return luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA256, Iterations: 600000}
}

func krVolume(t *testing.T) *luks2.Volume {
	t.Helper()
	path := filepath.Join(t.TempDir(), "volume.img")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(krVolumeMiB<<20))
	require.NoError(t, f.Close())
	v, err := luks2.Open(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func krProvider(t *testing.T, svc *krService, node *krNode, keyID string) *ReleaseProvider {
	t.Helper()
	p, err := NewReleaseProvider(keyID, krPolicy, svc.releaseFor(node.appraisal), node.recipient)
	require.NoError(t, err)
	return p
}

func krFormatVolume(t *testing.T, v *luks2.Volume, p *ReleaseProvider) luks2.Enrollment {
	t.Helper()
	enr, err := FormatWithRelease(context.Background(), v, p, VolumeParams{KDF: krKDF()}, VolumePolicy{})
	require.NoError(t, err)
	return enr
}

func TestFormatWithReleaseRecordsTokenAndParams(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)

	enr := krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	assert.Equal(t, 1, svc.callCount(), "format releases the credential once")

	h, err := v.Header(ctx)
	require.NoError(t, err)
	slots := h.Keyslots()
	require.Len(t, slots, 1, "the one-use keyslot is removed")
	assert.Equal(t, enr.Keyslot.ID, slots[0].ID)
	assert.Equal(t, luks2.KDFPBKDF2, slots[0].KDF.Type, "the KDF is recorded in the keyslot")
	segs := h.Segments()
	require.Len(t, segs, 1)
	assert.Equal(t, DefaultVolumeCipher, segs[0].Encryption, "the cipher is recorded in the segment")

	tok, ok := h.Tokens()[enr.Token]
	require.True(t, ok)
	assert.Equal(t, TokenTypeKeyRelease, tok.Type)
	assert.Equal(t, []int{enr.Keyslot.ID}, tok.Keyslots)
	assert.JSONEq(t, `"vol-key-1"`, string(tok.Members["key_id"]))
	assert.JSONEq(t, `"`+krPolicy+`"`, string(tok.Members["release_policy"]))
	assert.JSONEq(t, `"none"`, string(tok.Members["integrity"]))
	raw, err := h.MarshalJSON()
	require.NoError(t, err)
	assert.NotContains(t, string(raw), string(svc.keys["vol-key-1"]), "the header carries no credential")

	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	require.NoError(t, err)
	defer key.Destroy()
	assert.Equal(t, enr.Keyslot.ID, key.Keyslot())
	assert.Equal(t, 2, svc.callCount())
	assert.Equal(t, uint64(2), svc.uses("vol-key-1"), "each release counts a use of the stored record")
}

func TestUnlockWithReleaseRefusedEvidenceOpensNothing(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))

	refused := &krAppraisal{verified: false, spki: node.appraisal.spki}
	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(refused), node.recipient)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, ErrReleaseRefused)
	var refusal *keyrelease.RefusalError
	require.ErrorAs(t, err, &refusal)
	assert.ErrorIs(t, refusal, keyrelease.ErrEvidenceRefused)
	assert.Equal(t, "ErrEvidenceRefused", keyrelease.ErrorName(refusal))

	saved := checkKeyringAvailable
	checkKeyringAvailable = func(context.Context) error { return nil }
	t.Cleanup(func() { checkKeyringAvailable = saved })
	m, err := ActivateWithRelease(ctx, v, svc.releaseFor(refused), node.recipient, "xkms-refused")
	assert.Nil(t, m)
	assert.ErrorIs(t, err, ErrReleaseRefused, "a refused node maps nothing")
}

// A volume key whose usage limit the format's release spent opens
// nothing: the release counts its use on the stored policy record.
func TestUnlockWithReleaseSpentUsageLimitOpensNothing(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	cur, found, err := svc.records.Load(ctx, krTenant, "software", "vol-key-1")
	require.NoError(t, err)
	require.True(t, found)
	limited := cur.Clone()
	limited.Policy.Version++
	limited.Policy.MaxUsageCount = 1
	swapped, err := svc.records.CompareAndPut(ctx, krTenant, cur, limited)
	require.NoError(t, err)
	require.True(t, swapped)

	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	require.Equal(t, uint64(1), svc.uses("vol-key-1"))

	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	assert.Nil(t, key)
	require.ErrorIs(t, err, ErrReleaseRefused)
	assert.ErrorIs(t, err, keyrelease.ErrReleaseNotPermitted)
	assert.Equal(t, uint64(1), svc.uses("vol-key-1"), "a refusal counts no use")
}

func TestUnlockWithReleaseOtherNodeKeyOpensNothing(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))

	other := newKRNode(t, true)
	// The release is wrapped to node's bound key; other cannot open it.
	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), other.recipient)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, ErrInvalidRelease)
}

func TestFormatWithReleaseRefusedLeavesNoContainer(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, false)
	v := krVolume(t)

	_, err := FormatWithRelease(ctx, v, krProvider(t, svc, node, "vol-key-1"), VolumeParams{KDF: krKDF()}, VolumePolicy{})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrReleaseRefused)
	_, err = v.Header(ctx)
	assert.Error(t, err, "the one-use keyslot does not survive a refused format")
}

func TestRotateReleaseChangesKeyslotOnly(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	svc.addKey("vol-key-2")
	node := newKRNode(t, true)
	v := krVolume(t)
	first := krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))

	h, err := v.Header(ctx)
	require.NoError(t, err)
	seg := h.Segments()[0]
	data := make([]byte, 1<<20)
	_, err = rand.Read(data)
	require.NoError(t, err)
	f, err := os.OpenFile(v.Path(), os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteAt(data, seg.Offset)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	enr, err := RotateRelease(ctx, v, krProvider(t, svc, node, "vol-key-2"), krKDF())
	require.NoError(t, err)

	h2, err := v.Header(ctx)
	require.NoError(t, err)
	assert.Equal(t, h.Segments(), h2.Segments(), "the data segment is unchanged")
	slots := h2.Keyslots()
	require.Len(t, slots, 1)
	assert.Equal(t, enr.Keyslot.ID, slots[0].ID)
	assert.NotEqual(t, first.Token, -1)
	toks := h2.Tokens()
	require.Len(t, toks, 1, "the old token is removed")
	assert.JSONEq(t, `"vol-key-2"`, string(toks[enr.Token].Members["key_id"]))

	f, err = os.Open(v.Path())
	require.NoError(t, err)
	got := make([]byte, len(data))
	_, err = f.ReadAt(got, seg.Offset)
	require.NoError(t, f.Close())
	require.NoError(t, err)
	assert.True(t, bytes.Equal(data, got), "no data is re-encrypted")

	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	require.NoError(t, err)
	defer key.Destroy()
	assert.Equal(t, enr.Keyslot.ID, key.Keyslot())

	// The old credential opens nothing any more.
	old := krProvider(t, svc, node, "vol-key-1")
	old.keyslots = []int{first.Keyslot.ID}
	_, err = v.UnlockWithProvider(ctx, old)
	assert.Error(t, err)
}

func TestRotateReleaseRefusedKeepsOldCredential(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))

	// vol-key-2 is unknown to the service: the new release is refused.
	_, err := RotateRelease(ctx, v, krProvider(t, svc, node, "vol-key-2"), krKDF())
	require.ErrorIs(t, err, ErrReleaseRefused)

	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	require.NoError(t, err)
	key.Destroy()
}

func TestUnlockWithReleaseNoToken(t *testing.T) {
	ctx := context.Background()
	v := krVolume(t)
	boot, err := bootstrapCredential()
	require.NoError(t, err)
	defer func() { _ = boot.Destroy() }()
	require.NoError(t, v.Format(ctx, boot, luks2.FormatParams{KDF: krKDF()}))
	node := newKRNode(t, true)
	_, err = UnlockWithRelease(ctx, v, newKRService(t).releaseFor(node.appraisal), node.recipient)
	assert.ErrorIs(t, err, ErrNoReleaseToken)
}

func TestVolumeParamsNegotiate(t *testing.T) {
	got, err := VolumeParams{}.Negotiate(VolumePolicy{})
	require.NoError(t, err)
	assert.Equal(t, "aes-xts-plain64", got.Cipher)
	assert.Equal(t, luks2.DefaultKDFType(), got.KDF.Type)
	assert.Equal(t, IntegrityNone, got.Integrity)

	_, err = VolumeParams{}.Negotiate(VolumePolicy{Ciphers: []string{"aes-cbc-essiv:sha256"}})
	assert.ErrorIs(t, err, ErrAlgorithmNotAllowed, "a policy that excludes the cipher refuses it")
	_, err = VolumeParams{KDF: luks2.KDFParams{Type: luks2.KDFPBKDF2}}.Negotiate(VolumePolicy{KDFs: []luks2.KDFType{luks2.KDFArgon2id}})
	assert.ErrorIs(t, err, ErrAlgorithmNotAllowed)
	_, err = VolumeParams{Integrity: "hmac-sha256"}.Negotiate(VolumePolicy{})
	assert.ErrorIs(t, err, ErrAlgorithmNotAllowed, "block integrity is not this row's")
	_, err = VolumeParams{Cipher: "rot13-plain"}.Negotiate(VolumePolicy{})
	assert.ErrorIs(t, err, ErrAlgorithmNotAllowed, "a cipher the build lacks is refused")

	got, err = VolumeParams{Cipher: "aes-xts-plain64", KDF: krKDF()}.Negotiate(VolumePolicy{Ciphers: []string{"aes-xts-plain64"}, KDFs: []luks2.KDFType{luks2.KDFPBKDF2}})
	require.NoError(t, err)
	assert.Equal(t, luks2.KDFPBKDF2, got.KDF.Type)
}

func TestFormatWithReleasePolicyRefusalWritesNothing(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	_, err := FormatWithRelease(ctx, v, krProvider(t, svc, node, "vol-key-1"), VolumeParams{KDF: krKDF()}, VolumePolicy{Ciphers: []string{"serpent-xts-plain64"}})
	require.ErrorIs(t, err, ErrAlgorithmNotAllowed)
	assert.Zero(t, svc.callCount())
	_, err = v.Header(ctx)
	assert.Error(t, err)
}

func TestHPKERecipientRefusals(t *testing.T) {
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	rel, err := svc.releaseFor(node.appraisal)(context.Background(), KeyReleaseRequest{KeyID: "vol-key-1", ReleasePolicy: krPolicy})
	require.NoError(t, err)

	h, err := node.recipient.OpenRelease("vol-key-1", rel)
	require.NoError(t, err)
	ok, err := h.EqualTo(svc.keys["vol-key-1"])
	require.NoError(t, err)
	assert.True(t, ok)
	require.NoError(t, h.Destroy())

	mutate := map[string]func(r *keyrelease.Release){
		"key id": func(r *keyrelease.Release) { r.KeyID = "vol-key-2" },
		"suite":  func(r *keyrelease.Release) { r.Suite = "DHKEM-X25519/HKDF-SHA256/AES-256-GCM" },
		"info": func(r *keyrelease.Release) {
			info, err := keyrelease.Info(r.Suite, r.ResultID, "vol-key-2")
			require.NoError(t, err)
			r.Info = info
		},
		"result":    func(r *keyrelease.Release) { r.ResultID = "ar-luks-0002" },
		"no result": func(r *keyrelease.Release) { r.ResultID = "" },
		"ciphertext": func(r *keyrelease.Release) {
			r.Ciphertext = bytes.Clone(r.Ciphertext)
			r.Ciphertext[len(r.Ciphertext)-1] ^= 1
		},
	}
	for name, m := range mutate {
		t.Run(name, func(t *testing.T) {
			c := *rel
			m(&c)
			_, err := node.recipient.OpenRelease("vol-key-1", &c)
			assert.ErrorIs(t, err, ErrInvalidRelease)
		})
	}
	_, err = node.recipient.OpenRelease("vol-key-1", nil)
	assert.ErrorIs(t, err, ErrInvalidRelease)
	_, err = NewHPKERecipient(nil)
	assert.ErrorIs(t, err, ErrInvalidConfig)
}

func TestReleaseProviderPassphraseEmptyResponse(t *testing.T) {
	node := newKRNode(t, true)
	p, err := NewReleaseProvider("k", krPolicy, func(context.Context, KeyReleaseRequest) (*keyrelease.Release, error) { return nil, nil }, node.recipient)
	require.NoError(t, err)
	_, err = p.Passphrase(context.Background())
	assert.ErrorIs(t, err, ErrReleaseRefused)
}

func TestNewReleaseProviderRejectsMissingInputs(t *testing.T) {
	node := newKRNode(t, true)
	rf := func(context.Context, KeyReleaseRequest) (*keyrelease.Release, error) { return nil, errors.New("x") }
	for name, f := range map[string]func() error{
		"key id":    func() error { _, err := NewReleaseProvider("", krPolicy, rf, node.recipient); return err },
		"policy":    func() error { _, err := NewReleaseProvider("k", "", rf, node.recipient); return err },
		"release":   func() error { _, err := NewReleaseProvider("k", krPolicy, nil, node.recipient); return err },
		"recipient": func() error { _, err := NewReleaseProvider("k", krPolicy, rf, nil); return err },
	} {
		t.Run(name, func(t *testing.T) { assert.ErrorIs(t, f(), ErrInvalidConfig) })
	}
}

func TestProviderFromTokenRefusals(t *testing.T) {
	node := newKRNode(t, true)
	rf := func(context.Context, KeyReleaseRequest) (*keyrelease.Release, error) { return nil, errors.New("x") }
	p, err := NewReleaseProvider("k", krPolicy, rf, node.recipient)
	require.NoError(t, err)
	p.keyslots = []int{1}
	good := p.Token()

	back, err := ProviderFromToken(good, rf, node.recipient)
	require.NoError(t, err)
	assert.Equal(t, "k", back.KeyID())
	assert.Equal(t, krPolicy, back.ReleasePolicy())
	assert.Equal(t, []int{1}, back.Token().Keyslots)

	clone := func() luks2.Token {
		t := good
		t.Keyslots = []int{1}
		t.Members = map[string]json.RawMessage{}
		for k, v := range good.Members {
			t.Members[k] = v
		}
		return t
	}
	cases := map[string]func(*luks2.Token){
		"type":        func(t *luks2.Token) { t.Type = "systemd-tpm2" },
		"no key id":   func(t *luks2.Token) { delete(t.Members, "key_id") },
		"no policy":   func(t *luks2.Token) { delete(t.Members, "release_policy") },
		"no mode":     func(t *luks2.Token) { delete(t.Members, "integrity") },
		"empty id":    func(t *luks2.Token) { t.Members["key_id"] = json.RawMessage(`""`) },
		"numeric id":  func(t *luks2.Token) { t.Members["key_id"] = json.RawMessage(`7`) },
		"integrity":   func(t *luks2.Token) { t.Members["integrity"] = json.RawMessage(`"hmac-sha256"`) },
		"no keyslots": func(t *luks2.Token) { t.Keyslots = nil },
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			tok := clone()
			m(&tok)
			_, err := ProviderFromToken(tok, rf, node.recipient)
			assert.ErrorIs(t, err, ErrInvalidReleaseToken)
		})
	}
}
