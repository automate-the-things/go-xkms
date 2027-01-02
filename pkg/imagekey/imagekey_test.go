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

package imagekey

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
)

type fakeAppraisal struct {
	verified bool
	pub      []byte
	at       time.Time
}

func (a *fakeAppraisal) ResultID() string                     { return "result-1" }
func (a *fakeAppraisal) Format() keyrelease.EvidenceFormat    { return "tpm-quote" }
func (a *fakeAppraisal) Verified() bool                       { return a.verified }
func (a *fakeAppraisal) ReferenceValues() string              { return "release-1" }
func (a *fakeAppraisal) Measurements() map[string][]byte      { return nil }
func (a *fakeAppraisal) PolicyExceptions() []string           { return nil }
func (a *fakeAppraisal) EvidenceTime() time.Time              { return a.at }
func (a *fakeAppraisal) BoundKey() []byte                     { return a.pub }
func (a *fakeAppraisal) KeyBinding() []byte                   { s := sha512.Sum512(a.pub); return s[:] }
func (a *fakeAppraisal) withVerified(v bool) *fakeAppraisal   { c := *a; c.verified = v; return &c }
func (a *fakeAppraisal) withTime(at time.Time) *fakeAppraisal { c := *a; c.at = at; return &c }
func (a *fakeAppraisal) withKey(pub []byte) *fakeAppraisal    { c := *a; c.pub = pub; return &c }

type audit struct{ events []keyrelease.AuditEvent }

func (a *audit) RecordRelease(_ context.Context, ev keyrelease.AuditEvent) error {
	a.events = append(a.events, ev)
	return nil
}

type fixture struct {
	store *MemoryStore
	svc   *Service
	audit *audit
	priv  *ecdh.PrivateKey
	good  *fakeAppraisal
}

func condition() *keypolicy.ReleaseCondition {
	return &keypolicy.ReleaseCondition{
		PlatformClasses:       []string{"tpm"},
		ReferenceValues:       []string{"release-1"},
		MaxEvidenceAgeSeconds: 300,
	}
}

func newFixture(t *testing.T, opts ...Option) *fixture {
	t.Helper()
	reg := keyrelease.NewRegistry()
	if err := reg.Register("tpm-quote", "tpm"); err != nil {
		t.Fatal(err)
	}
	au := &audit{}
	rel, err := keyrelease.NewReleaser(reg, au)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	if err := store.Create("tenant-a", "app", condition()); err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store, rel, opts...)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		store: store, svc: svc, audit: au, priv: priv,
		good: &fakeAppraisal{verified: true, pub: priv.PublicKey().Bytes(), at: time.Now()},
	}
}

func wrapInput(key string, opts []byte, offer ...string) *ProtocolInput {
	p := map[string][][]byte{DefaultProvider: {[]byte(key)}}
	for _, o := range offer {
		p[DefaultProvider+AlgorithmParameterSuffix] = append(p[DefaultProvider+AlgorithmParameterSuffix], []byte(o))
	}
	return &ProtocolInput{Operation: OpKeyWrap, KeyWrapParams: KeyWrapParams{Ec: &EncryptConfig{Parameters: p}, Optsdata: opts}}
}

func unwrapInput(ann []byte) *ProtocolInput {
	return &ProtocolInput{Operation: OpKeyUnwrap, KeyUnwrapParams: KeyUnwrapParams{Annotation: ann}}
}

var layerOpts = []byte(`{"cipher":"AES_256_CTR_HMAC_SHA256","symkey":"c2VjcmV0LWxheWVyLWtleS0zMi1ieXRlcy1sb25nISE="}`)

func (f *fixture) wrap(t *testing.T) []byte {
	t.Helper()
	out, err := f.svc.KeyWrap(context.Background(), "tenant-a", wrapInput("app", layerOpts))
	if err != nil {
		t.Fatal(err)
	}
	return out.KeyWrapResults.Annotation
}

// TestWrapUnwrapIsAKeyRelease wraps a layer key with the default
// AES_256_KWP, checks the annotation holds no layer key in clear, and
// unwraps it as a release the caller opens with its bound key.
func TestWrapUnwrapIsAKeyRelease(t *testing.T) {
	f := newFixture(t)
	ann := f.wrap(t)
	if bytes.Contains(ann, layerOpts) || bytes.Contains(ann, []byte("c2VjcmV0")) {
		t.Fatal("annotation holds the layer key in clear")
	}
	var a annotation
	if err := json.Unmarshal(ann, &a); err != nil {
		t.Fatal(err)
	}
	if a.Algorithm != "AES_256_KWP" || a.KeyVersion != 1 || a.Tenant != "tenant-a" {
		t.Fatalf("annotation = %+v", a)
	}
	rel, err := f.svc.KeyUnwrap(context.Background(), "tenant-a", unwrapInput(ann), f.good)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rel.Ciphertext, layerOpts) {
		t.Fatal("release carries the layer key in clear")
	}
	out, err := OpenRelease(f.priv, rel)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.KeyUnwrapResults.OptsData, layerOpts) {
		t.Fatalf("opened %q", out.KeyUnwrapResults.OptsData)
	}
	if len(f.audit.events) != 1 || !f.audit.events[0].Released || f.audit.events[0].KeyID != KeyID("tenant-a", "app") {
		t.Fatalf("audit = %+v", f.audit.events)
	}
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := OpenRelease(other, rel); err == nil {
		t.Fatal("a key the evidence did not bind opened the release")
	}
}

// TestUnwrapRefusals drives each refusal of an unwrap: none returns a
// release, and an appraisal refusal is a typed keyrelease refusal.
func TestUnwrapRefusals(t *testing.T) {
	f := newFixture(t)
	ann := f.wrap(t)
	ctx := context.Background()
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	refusal := func(r keyrelease.Reason) func(error) bool {
		return func(err error) bool {
			var re *keyrelease.RefusalError
			return errors.As(err, &re) && re.Reason == r
		}
	}
	is := func(target error) func(error) bool { return func(err error) bool { return errors.Is(err, target) } }
	tampered := bytes.Replace(ann, []byte(`"kv":1`), []byte(`"kv":2`), 1)
	var a annotation
	_ = json.Unmarshal(ann, &a)
	a.Wrapped[len(a.Wrapped)-1] ^= 1
	corrupt, _ := json.Marshal(a)
	for name, c := range map[string]struct {
		tenant    string
		in        *ProtocolInput
		appraisal keyrelease.Appraisal
		want      func(error) bool
	}{
		"not verified":     {"tenant-a", unwrapInput(ann), f.good.withVerified(false), refusal(keyrelease.ReasonNotVerified)},
		"stale evidence":   {"tenant-a", unwrapInput(ann), f.good.withTime(time.Now().Add(-time.Hour)), refusal(keyrelease.ReasonEvidenceStale)},
		"unbound key":      {"tenant-a", unwrapInput(ann), f.good.withKey([]byte{4, 1}), refusal(keyrelease.ReasonKeyBinding)},
		"no appraisal":     {"tenant-a", unwrapInput(ann), nil, is(ErrNoAppraisal)},
		"other tenant":     {"tenant-b", unwrapInput(ann), f.good, is(ErrTenantMismatch)},
		"no tenant":        {"", unwrapInput(ann), f.good, is(ErrNoTenant)},
		"wrong operation":  {"tenant-a", wrapInput("app", layerOpts), f.good, is(ErrUnknownOperation)},
		"malformed":        {"tenant-a", unwrapInput([]byte("{")), f.good, is(ErrMalformedAnnotation)},
		"empty annotation": {"tenant-a", unwrapInput(nil), f.good, is(ErrMalformedAnnotation)},
		"unknown version":  {"tenant-a", unwrapInput(tampered), f.good, is(ErrImageKeyNotFound)},
		"corrupt wrap":     {"tenant-a", unwrapInput(corrupt), f.good, is(ErrUnwrapFailed)},
		"other bound key":  {"tenant-a", unwrapInput(ann), f.good.withKey(other.PublicKey().Bytes()), nil},
	} {
		t.Run(name, func(t *testing.T) {
			rel, err := f.svc.KeyUnwrap(ctx, c.tenant, c.in, c.appraisal)
			if c.want == nil {
				// A release sealed to another bound key opens only with that key.
				if err != nil {
					t.Fatal(err)
				}
				if _, err := OpenRelease(f.priv, rel); err == nil {
					t.Fatal("release sealed to another key opened with ours")
				}
				return
			}
			if rel != nil || !c.want(err) {
				t.Fatalf("got %v, %v", rel, err)
			}
		})
	}
}

// TestOtherTenantCannotUseImageKey: tenant-b can neither wrap under nor
// unwrap from tenant-a's image key, even with an annotation forged to
// name it.
func TestOtherTenantCannotUseImageKey(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.svc.KeyWrap(ctx, "tenant-b", wrapInput("app", layerOpts)); !errors.Is(err, ErrImageKeyNotFound) {
		t.Fatalf("wrap by another tenant: %v", err)
	}
	var a annotation
	_ = json.Unmarshal(f.wrap(t), &a)
	a.Tenant = "tenant-b"
	forged, _ := json.Marshal(a)
	if rel, err := f.svc.KeyUnwrap(ctx, "tenant-b", unwrapInput(forged), f.good); rel != nil || !errors.Is(err, ErrImageKeyNotFound) {
		t.Fatalf("unwrap by another tenant: %v, %v", rel, err)
	}
	if _, err := f.svc.Rewrap(ctx, "tenant-b", forged); !errors.Is(err, ErrImageKeyNotFound) {
		t.Fatalf("rewrap by another tenant: %v", err)
	}
}

// TestRotateRewrapsWithoutLayer: after a rotation, Rewrap moves the layer
// key to the new version; both annotations unwrap to the same layer key,
// so the encrypted layer is unchanged.
func TestRotateRewrapsWithoutLayer(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := f.wrap(t)
	v, err := f.store.Rotate("tenant-a", "app")
	if err != nil || v != 2 {
		t.Fatalf("rotate = %d, %v", v, err)
	}
	fresh, err := f.svc.Rewrap(ctx, "tenant-a", old)
	if err != nil {
		t.Fatal(err)
	}
	var a annotation
	_ = json.Unmarshal(fresh, &a)
	if a.KeyVersion != 2 {
		t.Fatalf("rewrapped under v%d", a.KeyVersion)
	}
	for _, ann := range [][]byte{old, fresh} {
		rel, err := f.svc.KeyUnwrap(ctx, "tenant-a", unwrapInput(ann), f.good)
		if err != nil {
			t.Fatal(err)
		}
		out, err := OpenRelease(f.priv, rel)
		if err != nil || !bytes.Equal(out.KeyUnwrapResults.OptsData, layerOpts) {
			t.Fatalf("unwrap after rotation: %v", err)
		}
	}
	if _, err := f.store.Rotate("tenant-a", "missing"); !errors.Is(err, ErrImageKeyNotFound) {
		t.Fatalf("rotate of a missing key: %v", err)
	}
}

// TestNegotiation: an offer is matched against the allowed and implemented
// set; an offer of nothing allowed is refused, and an annotation whose
// algorithm the policy no longer allows is not unwrapped.
func TestNegotiation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	out, err := f.svc.KeyWrap(ctx, "tenant-a", wrapInput("app", layerOpts, "AES_GCM", "AES_256_KWP"))
	if err != nil {
		t.Fatal(err)
	}
	var a annotation
	_ = json.Unmarshal(out.KeyWrapResults.Annotation, &a)
	if a.Algorithm != "AES_256_KWP" {
		t.Fatalf("chose %q", a.Algorithm)
	}
	if _, err := f.svc.KeyWrap(ctx, "tenant-a", wrapInput("app", layerOpts, "AES_KW", "NOT_AN_ALG")); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
		t.Fatalf("offer of nothing allowed: %v", err)
	}
	// Allowed but not implemented here is still refused.
	g := newFixture(t, WithAllowed(cryptoagility.NewSet("AES_GCM")))
	if _, err := g.svc.KeyWrap(ctx, "tenant-a", wrapInput("app", layerOpts, "AES_GCM")); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
		t.Fatalf("allowed but unimplemented: %v", err)
	}
	// A policy that retires AES_256_KWP refuses its annotations.
	ann := f.wrap(t)
	g.svc.keys = f.store
	if rel, err := g.svc.KeyUnwrap(ctx, "tenant-a", unwrapInput(ann), f.good); rel != nil || !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
		t.Fatalf("unwrap under a retired algorithm: %v, %v", rel, err)
	}
}

// TestWrapRefusals drives each keywrap refusal.
func TestWrapRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	noEc := &ProtocolInput{Operation: OpKeyWrap, KeyWrapParams: KeyWrapParams{Optsdata: layerOpts}}
	for name, c := range map[string]struct {
		tenant string
		in     *ProtocolInput
		want   error
	}{
		"nil input":     {"tenant-a", nil, ErrUnknownOperation},
		"unwrap op":     {"tenant-a", unwrapInput(nil), ErrUnknownOperation},
		"no tenant":     {"", wrapInput("app", layerOpts), ErrNoTenant},
		"no layer key":  {"tenant-a", wrapInput("app", nil), ErrNoLayerKey},
		"no key name":   {"tenant-a", wrapInput("", layerOpts), ErrNoImageKey},
		"no parameters": {"tenant-a", noEc, ErrNoImageKey},
		"unknown key":   {"tenant-a", wrapInput("other", layerOpts), ErrImageKeyNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := f.svc.KeyWrap(ctx, c.tenant, c.in); out != nil || !errors.Is(err, c.want) {
				t.Fatalf("got %v, %v; want %v", out, err, c.want)
			}
		})
	}
	if err := f.store.SetStatus("tenant-a", "app", keypolicy.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.KeyWrap(ctx, "tenant-a", wrapInput("app", layerOpts)); !errors.Is(err, ErrImageKeyDisabled) {
		t.Fatalf("wrap under a disabled key: %v", err)
	}
}

// TestCreateRequiresReleaseCondition: an image key nothing could ever
// unwrap from, or a duplicate, is refused.
func TestCreateRequiresReleaseCondition(t *testing.T) {
	s := NewMemoryStore()
	if err := s.Create("tenant-a", "app", nil); !errors.Is(err, ErrNoReleaseCondition) {
		t.Fatalf("nil condition: %v", err)
	}
	if err := s.Create("tenant-a", "app", &keypolicy.ReleaseCondition{}); err == nil {
		t.Fatal("empty condition accepted")
	}
	if err := s.Create("", "app", condition()); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("no tenant: %v", err)
	}
	if err := s.Create("tenant-a", "a/b", condition()); !errors.Is(err, ErrNoImageKey) {
		t.Fatalf("bad name: %v", err)
	}
	if err := s.Create("tenant-a", "app", condition()); err != nil {
		t.Fatal(err)
	}
	if err := s.Create("tenant-a", "app", condition()); !errors.Is(err, ErrImageKeyExists) {
		t.Fatalf("duplicate: %v", err)
	}
}

// TestLayerFormat: the encrypted-layer media type and the annotation key
// are ocicrypt's.
func TestLayerFormat(t *testing.T) {
	mt := "application/vnd.oci.image.layer.v1.tar+gzip"
	if got := EncryptedMediaType(mt); got != mt+"+encrypted" {
		t.Fatalf("media type %q", got)
	}
	if got := EncryptedMediaType(mt + "+encrypted"); got != mt+"+encrypted" {
		t.Fatalf("re-encrypted media type %q", got)
	}
	in := map[string]string{"x": "y"}
	out := AnnotateLayer(in, "xkms", []byte("ann"))
	if out["org.opencontainers.image.enc.keys.provider.xkms"] != "YW5u" || out["x"] != "y" || len(in) != 1 {
		t.Fatalf("annotations %v", out)
	}
	if b, err := LayerAnnotation(out, "xkms"); err != nil || string(b) != "ann" {
		t.Fatalf("read back %q, %v", b, err)
	}
	if _, err := LayerAnnotation(in, "xkms"); !errors.Is(err, ErrMalformedAnnotation) {
		t.Fatalf("missing annotation: %v", err)
	}
	if _, err := LayerAnnotation(map[string]string{AnnotationPrefix + "xkms": "!!"}, "xkms"); !errors.Is(err, ErrMalformedAnnotation) {
		t.Fatalf("bad base64: %v", err)
	}
}
