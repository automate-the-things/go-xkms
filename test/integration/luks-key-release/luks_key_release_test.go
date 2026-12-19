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
	"crypto/sha512"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/luks"
)

const (
	format    keyrelease.EvidenceFormat = "test/tpm2-quote"
	class                               = "tpm"
	refValues                           = "storage-node-2026-12"
	policy                              = "storage-volume-release"
)

var now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

type appraisal struct {
	verified bool
	pub      []byte
}

func (a appraisal) ResultID() string                      { return "ar-node-1" }
func (a appraisal) Format() keyrelease.EvidenceFormat     { return format }
func (a appraisal) Verified() bool                        { return a.verified }
func (a appraisal) ReferenceValues() string               { return refValues }
func (a appraisal) Measurements() map[string][]byte       { return map[string][]byte{"pcr7": {0x07}} }
func (a appraisal) PolicyExceptions() []string            { return nil }
func (a appraisal) EvidenceTime() time.Time               { return now.Add(-10 * time.Second) }
func (a appraisal) BoundKey() []byte                      { return a.pub }
func (a appraisal) KeyBinding() []byte                    { s := sha512.Sum512(a.pub); return s[:] }
func (a appraisal) RootClass() string                     { return string(claims.RootHardwareRooted) }
func (a appraisal) VTPMBoundary() string                  { return "" }
func (a appraisal) HostResult() *keyrelease.HostAppraisal { return nil }
func (a appraisal) Nonce() []byte                         { return itNonce }
func (a appraisal) BindingParams() keyrelease.Params {
	return keyrelease.Params{BindingHash: keyrelease.DefaultBindingHash, Suites: []keyrelease.Suite{keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM}}
}

// itNonce is the release nonce the node presents and its evidence binds.
var itNonce = bytes.Repeat([]byte{0x3c}, keyrelease.NonceSize)

type auditLog struct{ events []keyrelease.AuditEvent }

func (l *auditLog) RecordRelease(_ context.Context, ev keyrelease.AuditEvent) error {
	l.events = append(l.events, ev)
	return nil
}

// keyService is attested-key-release over the tenant's volume keys.
type keyService struct {
	releaser *keyrelease.Releaser
	audit    *auditLog
	material map[string][]byte
}

func newKeyService(t *testing.T, keyIDs ...string) *keyService {
	t.Helper()
	reg := keyrelease.NewRegistry()
	require.NoError(t, reg.Register(format, class, false))
	audit := &auditLog{}
	r, err := keyrelease.NewReleaser(reg, audit, keyrelease.WithClock(func() time.Time { return now }))
	require.NoError(t, err)
	s := &keyService{releaser: r, audit: audit, material: map[string][]byte{}}
	for _, id := range keyIDs {
		m := make([]byte, 32)
		_, err := rand.Read(m)
		require.NoError(t, err)
		s.material[id] = m
	}
	return s
}

func (s *keyService) node(a keyrelease.Appraisal) luks.ReleaseFunc {
	return func(ctx context.Context, req luks.KeyReleaseRequest) (*keyrelease.Release, error) {
		m, ok := s.material[req.KeyID]
		if !ok || req.ReleasePolicy != policy {
			return nil, fmt.Errorf("no key %q under policy %q", req.KeyID, req.ReleasePolicy)
		}
		rec := keypolicy.Implicit(req.KeyID, "software")
		rec.Policy = &keypolicy.Policy{Version: 1, Release: &keypolicy.ReleaseCondition{
			PlatformClasses:       []string{class},
			ReferenceValues:       []string{refValues},
			LaunchMeasurements:    []keypolicy.LaunchMeasurement{{Name: "pcr7", Digest: []byte{0x07}}},
			MaxEvidenceAgeSeconds: 60,
		}}
		return s.releaser.ReleaseKey(ctx, keyrelease.Request{Nonce: itNonce, NonceIssuedAt: now.Add(-20 * time.Second), Record: rec, Material: bytes.Clone(m), Appraisal: a})
	}
}

func newNode(t *testing.T) (*luks.HPKERecipient, []byte) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	r, err := luks.NewHPKERecipient(priv)
	require.NoError(t, err)
	return r, priv.PublicKey().Bytes()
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
	svc := newKeyService(t, "tenant-a/volume/v1", "tenant-a/volume/v2")
	recipient, pub := newNode(t)
	release := svc.node(appraisal{verified: true, pub: pub})
	v := newVolume(t)

	p, err := luks.NewReleaseProvider("tenant-a/volume/v1", policy, release, recipient)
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
	assert.JSONEq(t, `"tenant-a/volume/v1"`, string(tok.Members["key_id"]))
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

	next, err := luks.NewReleaseProvider("tenant-a/volume/v2", policy, release, recipient)
	require.NoError(t, err)
	_, err = luks.RotateRelease(ctx, v, next, kdf())
	require.NoError(t, err)

	h2, err := v.Header(ctx)
	require.NoError(t, err)
	assert.Equal(t, h.Segments(), h2.Segments())
	require.Len(t, h2.Tokens(), 1)
	for _, tk := range h2.Tokens() {
		assert.JSONEq(t, `"tenant-a/volume/v2"`, string(tk.Members["key_id"]))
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
	refused := svc.node(appraisal{verified: false, pub: pub})
	key, err = luks.UnlockWithRelease(ctx, v, refused, recipient)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, luks.ErrReleaseRefused)
	var refusal *keyrelease.RefusalError
	require.ErrorAs(t, err, &refusal)
	last := svc.audit.events[len(svc.audit.events)-1]
	assert.False(t, last.Released)
	assert.Equal(t, keyrelease.ReasonNotVerified, last.Reason)

	// A node with another bound key cannot open a release made for this one.
	other, _ := newNode(t)
	key, err = luks.UnlockWithRelease(ctx, v, release, other)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, luks.ErrInvalidRelease)
}

func TestLUKSKeyReleasePolicyNarrowsAlgorithms(t *testing.T) {
	ctx := context.Background()
	svc := newKeyService(t, "tenant-a/volume/v1")
	recipient, pub := newNode(t)
	v := newVolume(t)
	p, err := luks.NewReleaseProvider("tenant-a/volume/v1", policy, svc.node(appraisal{verified: true, pub: pub}), recipient)
	require.NoError(t, err)

	_, err = luks.FormatWithRelease(ctx, v, p, luks.VolumeParams{KDF: kdf()}, luks.VolumePolicy{Ciphers: []string{"aes-cbc-essiv:sha256"}})
	require.ErrorIs(t, err, luks.ErrAlgorithmNotAllowed)
	assert.Empty(t, svc.audit.events, "a refused parameter calls no release")
	_, err = v.Header(ctx)
	assert.Error(t, err, "nothing is written")
}
