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

package xkms

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/imagekey"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// imageKeyAppraisal is a verified appraisal of a tpm-quote that binds pub.
type imageKeyAppraisal struct{ pub []byte }

func (a *imageKeyAppraisal) ResultID() string                  { return "result-1" }
func (a *imageKeyAppraisal) Format() keyrelease.EvidenceFormat { return "tpm-quote" }
func (a *imageKeyAppraisal) Verified() bool                    { return true }
func (a *imageKeyAppraisal) ReferenceValues() string           { return "release-1" }
func (a *imageKeyAppraisal) Measurements() map[string][]byte   { return nil }
func (a *imageKeyAppraisal) PolicyExceptions() []string        { return nil }
func (a *imageKeyAppraisal) EvidenceTime() time.Time           { return time.Now().Add(-time.Second) }
func (a *imageKeyAppraisal) BoundKey() []byte                  { return a.pub }
func (a *imageKeyAppraisal) KeyBinding() []byte                { s := sha512.Sum512(a.pub); return s[:] }

type imageKeyAudit struct{ events []keyrelease.AuditEvent }

func (a *imageKeyAudit) RecordRelease(_ context.Context, ev keyrelease.AuditEvent) error {
	a.events = append(a.events, ev)
	return nil
}

func imageKeyCondition() *keypolicy.ReleaseCondition {
	return &keypolicy.ReleaseCondition{
		PlatformClasses:       []string{"tpm"},
		ReferenceValues:       []string{"release-1"},
		MaxEvidenceAgeSeconds: 300,
	}
}

type imageKeyFixture struct {
	svc    *XKMSService
	images *imagekey.Service
	audit  *imageKeyAudit
	priv   *ecdh.PrivateKey
	good   *imageKeyAppraisal
	tenant context.Context
}

// newImageKeyFixture is a service with a key policy store, tenant-a's image
// key "app" in the software backend, and an imagekey.Service over it.
func newImageKeyFixture(t *testing.T) *imageKeyFixture {
	t.Helper()
	svc := setupDeriveService(t)
	store, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	ctx := tenantCtx("tenant-a")
	require.NoError(t, svc.CreateImageKey(ctx, "software", "app", imageKeyCondition()))

	reg := keyrelease.NewRegistry()
	require.NoError(t, reg.Register("tpm-quote", "tpm"))
	au := &imageKeyAudit{}
	rel, err := keyrelease.NewReleaser(reg, au)
	require.NoError(t, err)
	images, err := imagekey.NewService(svc.ImageKeys("software"), rel)
	require.NoError(t, err)
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &imageKeyFixture{
		svc: svc, images: images, audit: au, priv: priv,
		good: &imageKeyAppraisal{pub: priv.PublicKey().Bytes()}, tenant: ctx,
	}
}

var imageLayerOpts = []byte(`{"cipher":"AES_256_CTR_HMAC_SHA256","symkey":"bGF5ZXIta2V5LW9mLTMyLWJ5dGVzLWV4YWN0bHkhIQ=="}`)

func imageWrapInput(key string) *imagekey.ProtocolInput {
	return &imagekey.ProtocolInput{
		Operation: imagekey.OpKeyWrap,
		KeyWrapParams: imagekey.KeyWrapParams{
			Ec:       &imagekey.EncryptConfig{Parameters: map[string][][]byte{imagekey.DefaultProvider: {[]byte(key)}}},
			Optsdata: imageLayerOpts,
		},
	}
}

func imageUnwrapInput(ann []byte) *imagekey.ProtocolInput {
	return &imagekey.ProtocolInput{Operation: imagekey.OpKeyUnwrap, KeyUnwrapParams: imagekey.KeyUnwrapParams{Annotation: ann}}
}

func (f *imageKeyFixture) wrap(t *testing.T) []byte {
	t.Helper()
	out, err := f.images.KeyWrap(f.tenant, "tenant-a", imageWrapInput("app"))
	require.NoError(t, err)
	return out.KeyWrapResults.Annotation
}

func (f *imageKeyFixture) release(t *testing.T, ann []byte) []byte {
	t.Helper()
	rel, err := f.images.KeyUnwrap(f.tenant, "tenant-a", imageUnwrapInput(ann), f.good)
	require.NoError(t, err)
	out, err := imagekey.OpenRelease(f.priv, rel)
	require.NoError(t, err)
	return out.KeyUnwrapResults.OptsData
}

func annotationVersion(t *testing.T, ann []byte) int {
	t.Helper()
	var a struct {
		KeyVersion int    `json:"kv"`
		Algorithm  string `json:"alg"`
	}
	require.NoError(t, json.Unmarshal(ann, &a))
	require.Equal(t, string(types.WrapAES256KWP), a.Algorithm)
	return a.KeyVersion
}

// TestImageKeys_WrapAndReleaseOnTheBackend wraps a layer key under an image
// key held in the go-xkms key backend and releases it to an appraised node:
// the image key is a non-exportable AES-256 backend key, and neither the
// annotation nor the release carries the layer key in clear.
func TestImageKeys_WrapAndReleaseOnTheBackend(t *testing.T) {
	f := newImageKeyFixture(t)
	k, cur, err := f.svc.resolveImageKey(f.tenant, "software", "tenant-a", "image-key-app")
	require.NoError(t, err)
	require.False(t, cur.attrs.Exportable, "the image key is exportable")
	require.Equal(t, "tenant-a", k.tenant)

	ann := f.wrap(t)
	require.False(t, bytes.Contains(ann, imageLayerOpts), "annotation holds the layer key in clear")
	require.Equal(t, 1, annotationVersion(t, ann))
	require.Equal(t, imageLayerOpts, f.release(t, ann))
	require.Len(t, f.audit.events, 1)
	require.True(t, f.audit.events[0].Released)
}

// TestImageKeys_RotateRewrapsWithoutTheLayer rotates the backend image key:
// the old annotation still releases, and a rewrap moves it to the new
// version with the same layer key, so no layer is re-encrypted.
func TestImageKeys_RotateRewrapsWithoutTheLayer(t *testing.T) {
	f := newImageKeyFixture(t)
	old := f.wrap(t)
	v, err := f.svc.RotateImageKey(f.tenant, "software", "app")
	require.NoError(t, err)
	require.Equal(t, uint32(2), v)

	require.Equal(t, imageLayerOpts, f.release(t, old), "rotation stranded a layer key")
	moved, err := f.images.Rewrap(f.tenant, "tenant-a", old)
	require.NoError(t, err)
	require.Equal(t, 2, annotationVersion(t, moved))
	require.NotEqual(t, old, moved)
	require.Equal(t, imageLayerOpts, f.release(t, moved))
	require.Equal(t, 2, annotationVersion(t, f.wrap(t)), "a new wrap uses the current version")
}

// TestImageKeys_OtherTenantRefused: a caller of another tenant, or with no
// tenant, can neither use, rotate nor create tenant-a's image key, whatever
// tenant it names.
func TestImageKeys_OtherTenantRefused(t *testing.T) {
	f := newImageKeyFixture(t)
	ann := f.wrap(t)
	other := tenantCtx("tenant-b")

	_, err := f.images.KeyWrap(other, "tenant-a", imageWrapInput("app"))
	require.ErrorIs(t, err, ErrImageKeyTenant)
	_, err = f.images.KeyWrap(other, "tenant-b", imageWrapInput("app"))
	require.ErrorIs(t, err, imagekey.ErrImageKeyNotFound, "tenant-b reached tenant-a's key")
	_, err = f.images.KeyWrap(context.Background(), "tenant-a", imageWrapInput("app"))
	require.ErrorIs(t, err, ErrImageKeyTenant, "a caller with no tenant used a tenant's key")
	_, err = f.images.KeyUnwrap(other, "tenant-a", imageUnwrapInput(ann), f.good)
	require.ErrorIs(t, err, ErrImageKeyTenant)
	_, err = f.images.Rewrap(other, "tenant-a", ann)
	require.ErrorIs(t, err, ErrImageKeyTenant)

	_, err = f.svc.RotateImageKey(other, "software", "app")
	require.ErrorIs(t, err, imagekey.ErrImageKeyNotFound)
	_, err = f.svc.RotateImageKey(context.Background(), "software", "app")
	require.ErrorIs(t, err, ErrImageKeyTenant)
	require.ErrorIs(t, f.svc.CreateImageKey(context.Background(), "software", "sys", imageKeyCondition()), ErrImageKeyTenant)

	// Nothing above released or rotated anything.
	require.Empty(t, f.audit.events)
	_, cur, err := f.svc.resolveImageKey(f.tenant, "software", "tenant-a", "image-key-app")
	require.NoError(t, err)
	require.Equal(t, uint32(1), cur.number)
}

// TestImageKeys_CreateRefusals: an image key is created only with a valid
// release condition, a valid name and a policy store to hold the condition.
func TestImageKeys_CreateRefusals(t *testing.T) {
	f := newImageKeyFixture(t)
	require.ErrorIs(t, f.svc.CreateImageKey(f.tenant, "software", "nocond", nil), imagekey.ErrNoReleaseCondition)
	require.Error(t, f.svc.CreateImageKey(f.tenant, "software", "empty", &keypolicy.ReleaseCondition{}))
	require.ErrorIs(t, f.svc.CreateImageKey(f.tenant, "software", "Bad--Name", imageKeyCondition()), imagekey.ErrNoImageKey)
	require.Error(t, f.svc.CreateImageKey(f.tenant, "software", "app", imageKeyCondition()), "a second image key under one name")

	f.svc.SetKeyPolicyStore(nil)
	require.Error(t, f.svc.CreateImageKey(f.tenant, "software", "nostore", imageKeyCondition()))
	_, err := f.svc.resolveKeyInTenant(f.tenant, "software", "tenant-a", "image-key-nostore")
	require.ErrorIs(t, err, ErrKeyNotFound, "a key was created whose release condition could not be stored")
}

// TestImageKeys_UnwrapRefusals: a key under an image key ID without a
// release condition never releases a layer key, a key that is not AES-256
// is never used as an image key, and a corrupt or unknown version refuses.
func TestImageKeys_UnwrapRefusals(t *testing.T) {
	f := newImageKeyFixture(t)
	ann := f.wrap(t)

	// A tenant key made under an image key ID by the generic path: it
	// wraps, but has no release condition, so nothing unwraps under it.
	_, err := f.svc.GenerateKey(f.tenant, &transport.GenerateKeyRequest{KeyID: "image-key-raw", Backend: "software", KeyType: "secret", Algorithm: "aes-256-gcm"})
	require.NoError(t, err)
	out, err := f.images.KeyWrap(f.tenant, "tenant-a", imageWrapInput("raw"))
	require.NoError(t, err)
	_, err = f.images.KeyUnwrap(f.tenant, "tenant-a", imageUnwrapInput(out.KeyWrapResults.Annotation), f.good)
	require.ErrorIs(t, err, imagekey.ErrNoReleaseCondition)

	_, err = f.svc.GenerateKey(f.tenant, &transport.GenerateKeyRequest{KeyID: "image-key-small", Backend: "software", KeyType: "secret", Algorithm: "aes-128-gcm"})
	require.NoError(t, err)
	_, err = f.images.KeyWrap(f.tenant, "tenant-a", imageWrapInput("small"))
	require.ErrorIs(t, err, ErrImageKeyKind)

	keys := f.svc.ImageKeys("software")
	_, err = keys.Unwrap(f.tenant, "tenant-a", "app", 7, types.WrapAES256KWP, []byte("x"))
	require.Error(t, err)
	_, err = keys.Unwrap(f.tenant, "tenant-a", "app", 0, types.WrapAES256KWP, []byte("x"))
	require.Error(t, err)
	_, err = keys.Unwrap(f.tenant, "tenant-a", "app", 1, types.WrapAESGCM, []byte("x"))
	require.ErrorIs(t, err, imagekey.ErrAlgorithmNotImplemented)
	_, _, err = keys.Wrap(f.tenant, "tenant-a", "app", types.WrapAESKW, imageLayerOpts)
	require.ErrorIs(t, err, imagekey.ErrAlgorithmNotImplemented)

	var a map[string]any
	require.NoError(t, json.Unmarshal(ann, &a))
	a["wk"] = []byte("not-a-wrapped-key-of-any-length")
	corrupt, err := json.Marshal(a)
	require.NoError(t, err)
	_, err = f.images.KeyUnwrap(f.tenant, "tenant-a", imageUnwrapInput(corrupt), f.good)
	require.Error(t, err)
	require.Empty(t, f.audit.events, "a refused unwrap reached the release")
}

// TestImageKeys_PolicyAdmission: the key's policy admits every use, so a
// policy that does not allow wrapping refuses a wrap under the image key.
func TestImageKeys_PolicyAdmission(t *testing.T) {
	f := newImageKeyFixture(t)
	_, err := f.svc.SetKeyPolicy(f.tenant, &transport.SetKeyPolicyRequest{
		Backend: "software", KeyID: "image-key-app",
		Policy: &transport.KeyPolicy{AllowedOperations: []transport.KeyUsage{"encrypt"}},
	})
	require.NoError(t, err)
	_, err = f.images.KeyWrap(f.tenant, "tenant-a", imageWrapInput("app"))
	require.Error(t, err)
}
