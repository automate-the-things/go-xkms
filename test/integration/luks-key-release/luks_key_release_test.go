//go:build integration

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

// Package luksrelease_test drives SPEC row luks-key-release (#3074) end to
// end: a node formats a LUKS2 volume whose keyslot credential the key
// service releases on the node's evidence, opens it, rotates the
// credential without touching the data, and a node whose evidence is
// refused opens nothing.
package luksrelease_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	attappraisal "github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	attformat "github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/luks"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

const (
	format    keyrelease.EvidenceFormat = "test/tpm2-quote"
	class                               = "tpm"
	refValues                           = "storage-node-2026-12"
	policy                              = "storage-volume-release"
)

var now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// appraisal is the node's appraised evidence. Its report data binds the
// nonce of the call and spki, the node's recipient key.
type appraisal struct {
	verified bool
	spki     []byte
	nonce    []byte
}

// pcr7 is the launch digest the volume's release condition names.
var pcr7 = bytes.Repeat([]byte{0x07}, 32)

// logFormat is the node's measurement log format: the launch log the
// server registers, declared as starting at boot and recording policy
// exceptions.
const logFormat = attappraisal.LaunchLogFormat

func (a appraisal) ResultID() string                  { return "ar-node-1" }
func (a appraisal) Format() keyrelease.EvidenceFormat { return format }
func (a appraisal) Failure() error {
	if a.verified {
		return nil
	}
	return errors.New("quote signature does not verify")
}
func (a appraisal) ReferenceValues() string               { return refValues }
func (a appraisal) TCB() keypolicy.TCB                    { return nil }
func (a appraisal) LogReplayed() bool                     { return true }
func (a appraisal) LogFromBoot() bool                     { return true }
func (a appraisal) LogFormat() keyrelease.LogFormat       { return logFormat }
func (a appraisal) LaunchEntries() [][]byte               { return [][]byte{pcr7} }
func (a appraisal) PolicyExceptions() []string            { return nil }
func (a appraisal) RootClass() string                     { return string(claims.RootHardwareRooted) }
func (a appraisal) VTPMBoundary() string                  { return "" }
func (a appraisal) HostResult() *keyrelease.HostAppraisal { return nil }
func (a appraisal) KeyBinding() []byte {
	d, err := keyrelease.BindingDigest(keyrelease.Params{BindingHash: keyrelease.DefaultBindingHash}, a.nonce, a.spki)
	if err != nil {
		return nil
	}
	return d
}

type auditLog struct{ events []keyrelease.AuditEvent }

func (l *auditLog) RecordRelease(_ context.Context, ev keyrelease.AuditEvent) error {
	l.events = append(l.events, ev)
	return nil
}

// keyService is attested-key-release over the tenant's volume keys.
type keyService struct {
	releaser *keyrelease.Releaser
	nonces   *keyrelease.ChallengeStore
	audit    *auditLog
	records  *keypolicy.Store
	material map[string][]byte
}

func newKeyService(t *testing.T, keyIDs ...string) *keyService {
	t.Helper()
	reg := attformat.NewRegistry()
	require.NoError(t, reg.Register(attformat.Entry{
		Name: format, Class: class,
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
		// The test's appraisal is already the verified result.
		Verifier: attformat.VerifierFunc(func(context.Context, attformat.Evidence) (*attformat.Result, error) {
			return nil, errors.New("the fixture appraises nothing")
		}),
		ReleaseTarget: true,
	}))
	require.NoError(t, reg.Register(attappraisal.LaunchLogEntry()))
	audit := &auditLog{}
	clock := func() time.Time { return now }
	nonces := keyrelease.NewChallengeStore(time.Minute, clock)
	records, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	r, err := keyrelease.NewReleaser(reg, nonces, records, audit, keyrelease.WithClock(clock))
	require.NoError(t, err)
	s := &keyService{releaser: r, nonces: nonces, audit: audit, records: records, material: map[string][]byte{}}
	for _, id := range keyIDs {
		m := make([]byte, 32)
		_, err := rand.Read(m)
		require.NoError(t, err)
		s.material[id] = m
		rec := keypolicy.Implicit(id, "software")
		rec.Policy = &keypolicy.Policy{Version: 1, Release: &keypolicy.ReleaseCondition{
			PlatformClasses:       []string{class},
			ReferenceValues:       []string{refValues},
			LaunchMeasurements:    [][]byte{pcr7},
			MaxEvidenceAgeSeconds: 60,
		}}
		stored, err := records.CompareAndPut(context.Background(), "tenant-a", nil, rec)
		require.NoError(t, err)
		require.True(t, stored)
	}
	return s
}

// uses returns the release uses keyID's stored policy record counts.
func (s *keyService) uses(t *testing.T, keyID string) uint64 {
	t.Helper()
	rec, found, err := s.records.Load(context.Background(), "tenant-a", "software", keyID)
	require.NoError(t, err)
	require.True(t, found)
	return rec.OperationCounts[keypolicy.OpReleaseKey]
}

// node returns the node's ReleaseKey call: each call takes a fresh nonce,
// and a's evidence binds it with the node's key.
func (s *keyService) node(a appraisal) luks.ReleaseFunc {
	return func(ctx context.Context, req luks.KeyReleaseRequest) (*keyrelease.Release, error) {
		m, ok := s.material[req.KeyID]
		if !ok || req.ReleasePolicy != policy {
			return nil, fmt.Errorf("no key %q under policy %q", req.KeyID, req.ReleasePolicy)
		}
		rec, found, err := s.records.Load(ctx, "tenant-a", "software", req.KeyID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("no policy record for key %q", req.KeyID)
		}
		c, err := s.nonces.Issue("tenant-a", "spiffe://tenant-a/node-1", req.KeyID)
		if err != nil {
			return nil, err
		}
		a.nonce = c.Nonce
		return s.releaser.ReleaseKey(ctx, keyrelease.Request{
			Record: rec, Material: bytes.Clone(m),
			Tenant: "tenant-a", Caller: "spiffe://tenant-a/node-1", Nonce: c.Nonce,
			RecipientPublicKey: a.spki, Appraisal: a,
		})
	}
}

func newNode(t *testing.T) (*luks.HPKERecipient, []byte) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	r, err := luks.NewHPKERecipient(priv)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	require.NoError(t, err)
	return r, spki
}

func newVolume(t *testing.T) *luks2.Volume {
	t.Helper()
	path := filepath.Join(t.TempDir(), "node-volume.img")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Truncate(path, 24<<20))
	v, err := luks2.Open(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func kdf() luks2.KDFParams {
	return luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA256, Iterations: 600000}
}

func TestLUKSKeyReleaseLifecycle(t *testing.T) {
	ctx := context.Background()
	svc := newKeyService(t, "volume-v1", "volume-v2")
	recipient, pub := newNode(t)
	release := svc.node(appraisal{verified: true, spki: pub})
	v := newVolume(t)

	p, err := luks.NewReleaseProvider("volume-v1", policy, release, recipient)
	require.NoError(t, err)
	enr, err := luks.FormatWithRelease(ctx, v, p,
		luks.VolumeParams{KDF: kdf()},
		luks.VolumePolicy{Ciphers: []string{"aes-xts-plain64"}, KDFs: []luks2.KDFType{luks2.KDFPBKDF2}})
	require.NoError(t, err)

	h, err := v.Header(ctx)
	require.NoError(t, err)
	assert.Equal(t, "aes-xts-plain64", h.Segments()[0].Encryption)
	require.Len(t, h.Keyslots(), 1)
	assert.Equal(t, luks2.KDFPBKDF2, h.Keyslots()[0].KDF.Type)
	tok := h.Tokens()[enr.Token]
	assert.Equal(t, luks.TokenTypeKeyRelease, tok.Type)
	assert.JSONEq(t, `"volume-v1"`, string(tok.Members["key_id"]))
	assert.JSONEq(t, `"`+policy+`"`, string(tok.Members["release_policy"]))
	assert.JSONEq(t, `"none"`, string(tok.Members["integrity"]))

	key, err := luks.UnlockWithRelease(ctx, v, release, recipient)
	require.NoError(t, err)
	key.Destroy()

	// Rotation is a keyslot change: the data area is byte-identical.
	seg := h.Segments()[0]
	before := make([]byte, 4096)
	f, err := os.Open(v.Path())
	require.NoError(t, err)
	_, err = f.ReadAt(before, seg.Offset)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	next, err := luks.NewReleaseProvider("volume-v2", policy, release, recipient)
	require.NoError(t, err)
	_, err = luks.RotateRelease(ctx, v, next, kdf())
	require.NoError(t, err)

	h2, err := v.Header(ctx)
	require.NoError(t, err)
	assert.Equal(t, h.Segments(), h2.Segments())
	require.Len(t, h2.Tokens(), 1)
	for _, tk := range h2.Tokens() {
		assert.JSONEq(t, `"volume-v2"`, string(tk.Members["key_id"]))
	}
	after := make([]byte, len(before))
	f, err = os.Open(v.Path())
	require.NoError(t, err)
	_, err = f.ReadAt(after, seg.Offset)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	assert.Equal(t, before, after)

	key, err = luks.UnlockWithRelease(ctx, v, release, recipient)
	require.NoError(t, err)
	key.Destroy()

	// A node whose evidence is refused opens nothing, and the refusal is
	// audited.
	refused := svc.node(appraisal{verified: false, spki: pub})
	key, err = luks.UnlockWithRelease(ctx, v, refused, recipient)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, luks.ErrReleaseRefused)
	var refusal *keyrelease.RefusalError
	require.ErrorAs(t, err, &refusal)
	last := svc.audit.events[len(svc.audit.events)-1]
	assert.Equal(t, "ErrEvidenceRefused", last.Verdict)
	assert.ErrorIs(t, refusal, keyrelease.ErrEvidenceRefused)
	// Each audited release counted one use on its key's stored policy
	// record, and the refusal counted none.
	for _, id := range []string{"volume-v1", "volume-v2"} {
		var released uint64
		for _, ev := range svc.audit.events {
			if ev.KeyID == id && ev.Verdict == keyrelease.VerdictReleased {
				released++
			}
		}
		assert.GreaterOrEqual(t, released, uint64(2), id)
		assert.Equal(t, released, svc.uses(t, id), id)
	}

	// A node with another bound key cannot open a release made for this one.
	other, _ := newNode(t)
	key, err = luks.UnlockWithRelease(ctx, v, release, other)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, luks.ErrInvalidRelease)
}

func TestLUKSKeyReleasePolicyNarrowsAlgorithms(t *testing.T) {
	ctx := context.Background()
	svc := newKeyService(t, "volume-v1")
	recipient, pub := newNode(t)
	v := newVolume(t)
	p, err := luks.NewReleaseProvider("volume-v1", policy, svc.node(appraisal{verified: true, spki: pub}), recipient)
	require.NoError(t, err)

	_, err = luks.FormatWithRelease(ctx, v, p, luks.VolumeParams{KDF: kdf()}, luks.VolumePolicy{Ciphers: []string{"aes-cbc-essiv:sha256"}})
	require.ErrorIs(t, err, luks.ErrAlgorithmNotAllowed)
	assert.Empty(t, svc.audit.events, "a refused parameter calls no release")
	_, err = v.Header(ctx)
	assert.Error(t, err, "nothing is written")
}
