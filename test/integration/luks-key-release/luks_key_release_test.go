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
// refused opens nothing. A node also enrolls the credential on a volume a
// passphrase already opens and maps it through dm-crypt, which needs root.
package luksrelease_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/loop"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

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

// volumeKeyBytes is the length of an aes-xts-plain64 volume key. The
// released credential is 32 bytes, so the length tells the two apart.
const volumeKeyBytes = 64

// cryptTableKey returns the key field of the live dm-crypt table of name,
// as the kernel reports it: a keyring reference, or the key in hex. A
// caller must not print it, and no failure message here does.
func cryptTableKey(t *testing.T, name string) string {
	t.Helper()
	ctl, err := os.OpenFile("/dev/mapper/control", os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { _ = ctl.Close() }()

	const headerSize = int(unsafe.Sizeof(unix.DmIoctl{}))
	const specSize = int(unsafe.Sizeof(unix.DmTargetSpec{}))
	buf := make([]byte, 16<<10)
	req := (*unix.DmIoctl)(unsafe.Pointer(&buf[0]))
	req.Version = [3]uint32{4, 0, 0}
	req.Data_size = uint32(len(buf))
	req.Data_start = uint32(headerSize)
	req.Flags = unix.DM_STATUS_TABLE_FLAG
	copy(req.Name[:], name)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, ctl.Fd(), unix.DM_TABLE_STATUS, uintptr(unsafe.Pointer(&buf[0])))
	require.Zero(t, errno, "read the device-mapper table of %s", name)
	require.Zero(t, req.Flags&unix.DM_BUFFER_FULL_FLAG)
	require.Equal(t, uint32(1), req.Target_count)

	params, _, ok := bytes.Cut(buf[int(req.Data_start)+specSize:], []byte{0})
	require.True(t, ok)
	fields := strings.Fields(string(params)) // cipher, key, IV offset, device, offset
	require.GreaterOrEqual(t, len(fields), 5)
	return fields[1]
}

// withFile opens path, hands it to fn and closes it before it returns, so
// that a failed read or write leaves no file open on a device under test.
func withFile(path string, flag int, fn func(*os.File) error) error {
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return err
	}
	return errors.Join(fn(f), f.Close())
}

// TestLUKSKeyReleaseEnrollAndActivate enrolls the released credential on a
// volume a passphrase already opens, maps the volume with it and moves data
// through the mapping. A refused release maps nothing. dm-crypt takes the volume key from the kernel
// keyring, never the released credential, and the entry is gone once the
// volume is mapped. Without root the volume is enrolled and unlocked, and
// the activation must be refused.
func TestLUKSKeyReleaseEnrollAndActivate(t *testing.T) {
	ctx := context.Background()
	svc := newKeyService(t, "volume-v1")
	recipient, pub := newNode(t)
	release := svc.node(appraisal{verified: true, spki: pub})
	file := newVolume(t)

	pass, err := enclave.NewMemory([]byte("existing volume passphrase"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = pass.Destroy() })
	require.NoError(t, file.Format(ctx, pass, luks2.FormatParams{
		Cipher: luks.DefaultVolumeCipher, KeySize: volumeKeyBytes * 8, KDF: kdf(),
	}))
	key, err := file.Unlock(ctx, pass)
	require.NoError(t, err)
	p, err := luks.NewReleaseProvider("volume-v1", policy, release, recipient)
	require.NoError(t, err)
	enr, err := luks.Enroll(ctx, file, key, p, kdf())
	key.Destroy()
	require.NoError(t, err)
	key, err = luks.UnlockWithRelease(ctx, file, release, recipient)
	require.NoError(t, err)
	assert.Equal(t, enr.Keyslot.ID, key.Keyslot())
	key.Destroy()

	suffix := make([]byte, 8)
	_, err = rand.Read(suffix)
	require.NoError(t, err)
	name := fmt.Sprintf("xkms-it-release-%d-%x", os.Getpid(), suffix)
	if os.Geteuid() != 0 {
		m, err := luks.ActivateWithRelease(ctx, file, release, recipient, name)
		require.Error(t, err, "device mapper needs root")
		assert.Nil(t, m)
		t.Log("not root: the mapping, the data and the keyring were not checked")
		return
	}

	dev, err := loop.Attach(ctx, file.Path())
	require.NoError(t, err)
	t.Cleanup(func() {
		if _, err := dev.Detach(ctx); err != nil {
			t.Errorf("detach the loop device: %v", err)
		}
	})
	v, err := luks2.Open(ctx, dev.Path())
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := v.Close(); err != nil {
			t.Errorf("close the volume: %v", err)
		}
	})
	// mapped is set only while a mapping this test made may be active. The
	// name is random, so the cleanup never removes one that another process
	// made.
	mapped := false
	t.Cleanup(func() {
		if !mapped {
			return
		}
		if err := dmcrypt.Deactivate(ctx, name); err != nil {
			t.Errorf("deactivate the mapping: %v", err)
		}
	})

	// A node whose evidence is refused maps nothing. Only ErrNotActive says
	// that device-mapper has no such mapping: after any other answer one may
	// be live, and the cleanup tries to remove it.
	refused := svc.node(appraisal{verified: false, spki: pub})
	denied, err := luks.ActivateWithRelease(ctx, v, refused, recipient, name)
	_, lookupErr := dmcrypt.Lookup(ctx, name)
	mapped = !errors.Is(lookupErr, dmcrypt.ErrNotActive)
	assert.ErrorIs(t, err, luks.ErrReleaseRefused)
	assert.ErrorIs(t, err, keyrelease.ErrEvidenceRefused)
	assert.Nil(t, denied)
	require.ErrorIs(t, lookupErr, dmcrypt.ErrNotActive, "a refused release leaves no mapping")

	m, err := luks.ActivateWithRelease(ctx, v, release, recipient, name)
	require.NoError(t, err)
	mapped = true

	// The mapping's key is a reference to a logon key of the volume key's
	// length, under the digest of the mapping's UUID. The field is compared
	// here and not by assert.Equal, which would print a key it holds.
	digest := sha256.Sum256([]byte(m.UUID))
	description := "luks2:" + hex.EncodeToString(digest[:])
	byReference := cryptTableKey(t, name) == fmt.Sprintf(":%d:logon:%s", volumeKeyBytes, description)
	assert.True(t, byReference, "the dm-crypt table does not name the volume key by its keyring reference (field not shown: it may hold the key)")
	_, err = unix.KeyctlSearch(unix.KEY_SPEC_SESSION_KEYRING, "logon", description, 0)
	assert.ErrorIs(t, err, unix.ENOKEY, "the volume key does not stay in the keyring")

	data := make([]byte, 1<<20)
	_, err = rand.Read(data)
	require.NoError(t, err)
	require.NoError(t, withFile(m.Path(), os.O_RDWR, func(f *os.File) error {
		if _, err := f.WriteAt(data, 0); err != nil {
			return err
		}
		return f.Sync()
	}))
	require.NoError(t, dmcrypt.Deactivate(ctx, name))
	mapped = false

	// The device under the mapping holds ciphertext.
	h, err := v.Header(ctx)
	require.NoError(t, err)
	raw := make([]byte, len(data))
	require.NoError(t, withFile(dev.Path(), os.O_RDONLY, func(f *os.File) error {
		_, err := f.ReadAt(raw, h.Segments()[0].Offset)
		return err
	}))
	assert.False(t, bytes.Equal(data, raw), "the data is encrypted at rest")

	// A second activation reads the data back from the device.
	m, err = luks.ActivateWithRelease(ctx, v, release, recipient, name)
	require.NoError(t, err)
	mapped = true
	got := make([]byte, len(data))
	require.NoError(t, withFile(m.Path(), os.O_RDONLY, func(f *os.File) error {
		_, err := f.ReadAt(got, 0)
		return err
	}))
	assert.True(t, bytes.Equal(data, got), "the data reads back through the mapping")
	require.NoError(t, dmcrypt.Deactivate(ctx, name))
	mapped = false
}
