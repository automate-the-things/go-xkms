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
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	pkgluks "github.com/jeremyhahn/go-xkms/pkg/luks"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestNewManager_UsesProductionExecutor proves the sdk re-export wires a
// real Manager to the production, go-luks2 backed Executor: an Unlock
// against a container that does not exist on disk returns ErrVolumeNotFound
// (from the production Executor), not a generic failure.
func TestNewManager_UsesProductionExecutor(t *testing.T) {
	cfg := &VolumeConfig{
		LUKSPath:   "/nonexistent/vault.luks",
		MountPoint: "/nonexistent/mnt",
		MapperName: "xkms-sdk-test",
	}
	mgr, err := NewManager(cfg, NewLibExecutor())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	err = mgr.Unlock(context.Background(), "passphrase")
	if !errors.Is(err, ErrOperationFailed) {
		t.Fatalf("Unlock() err = %v, want wrapped ErrOperationFailed", err)
	}
	if !errors.Is(err, ErrVolumeNotFound) {
		t.Fatalf("Unlock() err = %v, want wrapped ErrVolumeNotFound", err)
	}
}

// TestNewTPMSealer_InvalidSealParent proves the sdk re-export surfaces the
// same typed SealParentInvalidError pkg/luks returns.
func TestNewTPMSealer_InvalidSealParent(t *testing.T) {
	_, err := NewTPMSealer(nil, TPMSealerConfig{})
	if !errors.Is(err, ErrTPMNoTransport) {
		t.Fatalf("NewTPMSealer(nil, ...) err = %v, want ErrTPMNoTransport", err)
	}
}

// TestEncodeDecodeTPMSealBlobs_RoundTrip proves the sdk re-export of the
// token blob codec round-trips.
func TestEncodeDecodeTPMSealBlobs_RoundTrip(t *testing.T) {
	pub := []byte{1, 2, 3}
	priv := []byte{4, 5}
	encoded := EncodeTPMSealBlobs(pub, priv)
	gotPub, gotPriv, err := DecodeTPMSealBlobs(encoded)
	if err != nil {
		t.Fatalf("DecodeTPMSealBlobs: %v", err)
	}
	if string(gotPub) != string(pub) || string(gotPriv) != string(priv) {
		t.Fatalf("round trip mismatch: got (%x, %x), want (%x, %x)", gotPub, gotPriv, pub, priv)
	}
}

// TestParseSealParent_Default proves the sdk re-export resolves an empty
// config string to SealParentPSRK, the documented default.
func TestParseSealParent_Default(t *testing.T) {
	parent, err := ParseSealParent("")
	if err != nil {
		t.Fatalf("ParseSealParent(\"\"): %v", err)
	}
	if parent != SealParentPSRK {
		t.Fatalf("ParseSealParent(\"\") = %v, want SealParentPSRK", parent)
	}
}

// TestParseSealParent_Invalid proves the sdk re-export surfaces the typed
// SealParentInvalidError for an unrecognised value.
func TestParseSealParent_Invalid(t *testing.T) {
	_, err := ParseSealParent("bogus")
	var target *SealParentInvalidError
	if !errors.As(err, &target) {
		t.Fatalf("ParseSealParent(\"bogus\") err = %v, want *SealParentInvalidError", err)
	}
}

const (
	krFormat    keyrelease.EvidenceFormat = "test/sev-snp-report"
	krLogFormat keyrelease.LogFormat      = "test/tcg-event-log"
	krClass                               = "confidential-vm"
	krRefValues                           = "volume-cvm-2026-12"
	krPolicy                              = "volume-release-v1"
	krKeyID                               = "vol-key-1"
	krTenant                              = "acme"
	krCaller                              = "spiffe://acme/node-1"
)

var (
	krNow    = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	krLaunch = bytes.Repeat([]byte{0xaa}, 48)
)

// krAppraisal is a Verifier result the test controls. Its report data
// binds nonce and spki, the node's recipient key.
type krAppraisal struct {
	verified bool
	spki     []byte
	nonce    []byte
}

func (a *krAppraisal) ResultID() string                  { return "ar-luks-0001" }
func (a *krAppraisal) Format() keyrelease.EvidenceFormat { return krFormat }
func (a *krAppraisal) Failure() error {
	if a.verified {
		return nil
	}
	return errors.New("evidence signature does not verify")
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

type krSink struct{}

func (krSink) RecordRelease(context.Context, keyrelease.AuditEvent) error { return nil }

// krService is an in-process key service that releases krKeyID.
type krService struct {
	releaser *keyrelease.Releaser
	nonces   *keyrelease.ChallengeStore
	records  *keypolicy.Store
	material []byte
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
	releaser, err := keyrelease.NewReleaser(reg, nonces, records, krSink{}, keyrelease.WithClock(clock))
	require.NoError(t, err)

	material := make([]byte, 32)
	_, err = rand.Read(material)
	require.NoError(t, err)
	rec := keypolicy.Implicit(krKeyID, "software")
	rec.Policy = &keypolicy.Policy{Version: 1, Release: &keypolicy.ReleaseCondition{
		PlatformClasses:       []string{krClass},
		ReferenceValues:       []string{krRefValues},
		LaunchMeasurements:    [][]byte{krLaunch},
		MaxEvidenceAgeSeconds: 300,
	}}
	stored, err := records.CompareAndPut(context.Background(), krTenant, nil, rec)
	require.NoError(t, err)
	require.True(t, stored)
	return &krService{releaser: releaser, nonces: nonces, records: records, material: material}
}

// releaseFor returns the ReleaseKey call of a node that presents a: each
// call takes a fresh nonce, and the evidence binds it with the node's key.
func (s *krService) releaseFor(a krAppraisal) ReleaseFunc {
	return func(ctx context.Context, req KeyReleaseRequest) (*Release, error) {
		if req.KeyID != krKeyID || req.ReleasePolicy != krPolicy {
			return nil, fmt.Errorf("no key %q under policy %q", req.KeyID, req.ReleasePolicy)
		}
		c, err := s.nonces.Issue(krTenant, krCaller, req.KeyID)
		if err != nil {
			return nil, err
		}
		rec, found, err := s.records.Load(ctx, krTenant, "software", req.KeyID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("no policy record for key %q", req.KeyID)
		}
		ev := a
		ev.nonce = c.Nonce
		return s.releaser.ReleaseKey(ctx, keyrelease.Request{
			Record: rec, Material: bytes.Clone(s.material),
			Tenant: krTenant, Caller: krCaller, Nonce: c.Nonce,
			RecipientPublicKey: a.spki, Appraisal: &ev,
		})
	}
}

// newKRNode returns a node's recipient and the public key its evidence
// binds.
func newKRNode(t *testing.T) (*HPKERecipient, []byte) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	r, err := NewHPKERecipient(priv)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	require.NoError(t, err)
	return r, spki
}

func krVolume(t *testing.T) *luks2.Volume {
	t.Helper()
	path := filepath.Join(t.TempDir(), "volume.img")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Truncate(path, 20<<20))
	v, err := luks2.Open(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func krKDF() luks2.KDFParams {
	return luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA256, Iterations: 600000}
}

// TestKeyRelease_FormatAndUnlock proves an SDK user can format a volume
// with a released credential and open it with this package's names only, and
// that a node whose evidence is refused opens nothing.
func TestKeyRelease_FormatAndUnlock(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	recipient, spki := newKRNode(t)
	release := svc.releaseFor(krAppraisal{verified: true, spki: spki})
	v := krVolume(t)

	_, err := UnlockWithRelease(ctx, v, release, recipient)
	require.Error(t, err, "an unformatted volume does not open")

	p, err := NewReleaseProvider(krKeyID, krPolicy, release, recipient)
	require.NoError(t, err)
	enr, err := FormatWithRelease(ctx, v, p, VolumeParams{KDF: krKDF()}, VolumePolicy{Ciphers: []string{DefaultVolumeCipher}})
	require.NoError(t, err)

	h, err := v.Header(ctx)
	require.NoError(t, err)
	tok := h.Tokens()[enr.Token]
	assert.Equal(t, TokenTypeKeyRelease, tok.Type)
	fromToken, err := ProviderFromToken(tok, release, recipient)
	require.NoError(t, err)
	assert.Equal(t, krKeyID, fromToken.KeyID())
	assert.Equal(t, krPolicy, fromToken.ReleasePolicy())

	key, err := UnlockWithRelease(ctx, v, release, recipient)
	require.NoError(t, err)
	assert.Equal(t, enr.Keyslot.ID, key.Keyslot())
	key.Destroy()

	refused := svc.releaseFor(krAppraisal{verified: false, spki: spki})
	key, err = UnlockWithRelease(ctx, v, refused, recipient)
	assert.Nil(t, key, "a refused release opens nothing")
	require.ErrorIs(t, err, ErrReleaseRefused)
	var refusal *RefusalError
	require.ErrorAs(t, err, &refusal)
	assert.ErrorIs(t, refusal, keyrelease.ErrEvidenceRefused)
}

// TestKeyRelease_IntegrityModes proves the integrity modes are those of
// pkg/luks and that an SDK user can create, enroll and open a released-key
// volume with each. The volume is a regular file, whose tags go-luks2 cannot
// write: with a mode other than IntegrityNone it writes the header and then
// fails, so the volume that is opened starts from such a header.
func TestKeyRelease_IntegrityModes(t *testing.T) {
	for _, tt := range []struct{ name, sdk, pkg string }{
		{"none", IntegrityNone, pkgluks.IntegrityNone},
		{"hmac-sha256", IntegrityHMACSHA256, pkgluks.IntegrityHMACSHA256},
		{"hmac-sha512", IntegrityHMACSHA512, pkgluks.IntegrityHMACSHA512},
		{"aead", IntegrityAEAD, pkgluks.IntegrityAEAD},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.pkg, tt.sdk)

			ctx := context.Background()
			svc := newKRService(t)
			recipient, spki := newKRNode(t)
			release := svc.releaseFor(krAppraisal{verified: true, spki: spki})
			p, err := NewReleaseProvider(krKeyID, krPolicy, release, recipient)
			require.NoError(t, err)

			v := krVolume(t)
			_, err = FormatWithRelease(ctx, v, p, VolumeParams{KDF: krKDF(), Integrity: tt.sdk}, VolumePolicy{})
			if tt.sdk == IntegrityAEAD && fips140.Enabled() {
				require.ErrorIs(t, err, ErrAlgorithmNotAllowed)
				return
			}
			if tt.sdk == IntegrityNone {
				require.NoError(t, err)
			} else {
				require.Error(t, err, "a regular file has no data area to authenticate")
				require.NotErrorIs(t, err, ErrAlgorithmNotAllowed)
			}
			_, err = v.Header(ctx)
			require.NoError(t, err, "the mode is accepted and the header written")

			params, err := VolumeParams{KDF: krKDF(), Integrity: tt.sdk}.Negotiate(VolumePolicy{})
			require.NoError(t, err)
			require.Equal(t, tt.sdk, params.Integrity)
			mode := params.Integrity
			if mode == IntegrityNone {
				mode = "" // go-luks2's name for it
			}
			pass, err := enclave.NewMemory([]byte("existing volume passphrase"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = pass.Destroy() })
			v = krVolume(t)
			err = v.Format(ctx, pass, luks2.FormatParams{Cipher: params.Cipher, KeySize: params.KeySize, KDF: params.KDF, Integrity: mode})
			if tt.sdk == IntegrityNone {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			key, err := v.Unlock(ctx, pass)
			require.NoError(t, err)
			enr, err := Enroll(ctx, v, key, p, krKDF())
			key.Destroy()
			require.NoError(t, err)
			h, err := v.Header(ctx)
			require.NoError(t, err)
			assert.JSONEq(t, `"`+tt.sdk+`"`, string(h.Tokens()[enr.Token].Members["integrity"]))
			key, err = UnlockWithRelease(ctx, v, release, recipient)
			require.NoError(t, err)
			assert.Equal(t, enr.Keyslot.ID, key.Keyslot())
			key.Destroy()
		})
	}
}
