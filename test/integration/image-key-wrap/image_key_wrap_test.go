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

//go:build integration

// Package imagekeywrap is the integration test of SPEC row image-key-wrap
// (#3064): an image layer is encrypted, its layer key wrapped through the
// ocicrypt key-provider JSON protocol, the image key rotated and the layer
// key rewrapped, and the layer decrypted after a key release, with the
// encrypted layer bytes never changing.
package imagekeywrap

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/imagekey"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
)

type appraisal struct {
	verified bool
	pub      []byte
}

func (a appraisal) ResultID() string                  { return "result-int" }
func (a appraisal) Format() keyrelease.EvidenceFormat { return "sev-snp-report" }
func (a appraisal) Verified() bool                    { return a.verified }
func (a appraisal) ReferenceValues() string           { return "image-release-7" }
func (a appraisal) Measurements() map[string][]byte   { return nil }
func (a appraisal) PolicyExceptions() []string        { return nil }
func (a appraisal) EvidenceTime() time.Time           { return time.Now().Add(-time.Second) }
func (a appraisal) BoundKey() []byte                  { return a.pub }
func (a appraisal) KeyBinding() []byte                { s := sha512.Sum512(a.pub); return s[:] }

type auditLog struct{ n, released int }

func (l *auditLog) RecordRelease(_ context.Context, ev keyrelease.AuditEvent) error {
	l.n++
	if ev.Released {
		l.released++
	}
	return nil
}

type layerOpts struct {
	Cipher string `json:"cipher"`
	SymKey []byte `json:"symkey"`
	IV     []byte `json:"iv"`
}

// serve passes one key-provider call through its JSON wire form, as the
// ocicrypt key-provider binary protocol carries it.
func serve(t *testing.T, in *imagekey.ProtocolInput) *imagekey.ProtocolInput {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var got imagekey.ProtocolInput
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return &got
}

func ctr(t *testing.T, key, iv, data []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(data))
	cipher.NewCTR(block, iv).XORKeyStream(out, data)
	return out
}

func TestImageKeyWrapEndToEnd(t *testing.T) {
	ctx := context.Background()
	reg := keyrelease.NewRegistry()
	if err := reg.Register("sev-snp-report", "sev-snp"); err != nil {
		t.Fatal(err)
	}
	audit := &auditLog{}
	releaser, err := keyrelease.NewReleaser(reg, audit)
	if err != nil {
		t.Fatal(err)
	}
	store := imagekey.NewMemoryStore()
	if err := store.Create("tenant-a", "web", &keypolicy.ReleaseCondition{
		PlatformClasses: []string{"sev-snp"}, ReferenceValues: []string{"image-release-7"}, MaxEvidenceAgeSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}
	svc, err := imagekey.NewService(store, releaser)
	if err != nil {
		t.Fatal(err)
	}

	// The image builder encrypts a layer with a fresh layer key.
	layer := bytes.Repeat([]byte("layer tar bytes "), 256)
	opts := layerOpts{Cipher: "AES_256_CTR_HMAC_SHA256", SymKey: make([]byte, 32), IV: make([]byte, 16)}
	_, _ = rand.Read(opts.SymKey)
	_, _ = rand.Read(opts.IV)
	encrypted := ctr(t, opts.SymKey, opts.IV, layer)
	optsData, _ := json.Marshal(opts)

	wrapOut, err := svc.KeyWrap(ctx, "tenant-a", serve(t, &imagekey.ProtocolInput{
		Operation: imagekey.OpKeyWrap,
		KeyWrapParams: imagekey.KeyWrapParams{
			Ec:       &imagekey.EncryptConfig{Parameters: map[string][][]byte{svc.Provider(): {[]byte("web")}}},
			Optsdata: optsData,
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	mediaType := imagekey.EncryptedMediaType("application/vnd.oci.image.layer.v1.tar+gzip")
	annotations := imagekey.AnnotateLayer(nil, svc.Provider(), wrapOut.KeyWrapResults.Annotation)
	for _, v := range annotations {
		if bytes.Contains([]byte(v), opts.SymKey) {
			t.Fatal("the layer annotation holds the layer key in clear")
		}
	}
	if mediaType != "application/vnd.oci.image.layer.v1.tar+gzip+encrypted" {
		t.Fatalf("media type %q", mediaType)
	}

	// Rotate the image key and rewrap: only the annotation changes.
	if _, err := store.Rotate("tenant-a", "web"); err != nil {
		t.Fatal(err)
	}
	oldAnn, err := imagekey.LayerAnnotation(annotations, svc.Provider())
	if err != nil {
		t.Fatal(err)
	}
	newAnn, err := svc.Rewrap(ctx, "tenant-a", oldAnn)
	if err != nil {
		t.Fatal(err)
	}
	annotations = imagekey.AnnotateLayer(annotations, svc.Provider(), newAnn)
	encryptedBefore := bytes.Clone(encrypted)

	// A node whose evidence fails appraisal gets nothing.
	node, _ := ecdh.P256().GenerateKey(rand.Reader)
	ann, _ := imagekey.LayerAnnotation(annotations, svc.Provider())
	unwrapIn := serve(t, &imagekey.ProtocolInput{Operation: imagekey.OpKeyUnwrap, KeyUnwrapParams: imagekey.KeyUnwrapParams{Annotation: ann}})
	var refusal *keyrelease.RefusalError
	if rel, err := svc.KeyUnwrap(ctx, "tenant-a", unwrapIn, appraisal{verified: false, pub: node.PublicKey().Bytes()}); rel != nil || !errors.As(err, &refusal) {
		t.Fatalf("refused node: %v, %v", rel, err)
	}
	// Another tenant gets nothing.
	if rel, err := svc.KeyUnwrap(ctx, "tenant-b", unwrapIn, appraisal{verified: true, pub: node.PublicKey().Bytes()}); rel != nil || err == nil {
		t.Fatalf("other tenant: %v, %v", rel, err)
	}

	// An appraised node is released the layer key and decrypts the
	// unchanged layer.
	rel, err := svc.KeyUnwrap(ctx, "tenant-a", unwrapIn, appraisal{verified: true, pub: node.PublicKey().Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	out, err := imagekey.OpenRelease(node, rel)
	if err != nil {
		t.Fatal(err)
	}
	var got layerOpts
	if err := json.Unmarshal(out.KeyUnwrapResults.OptsData, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encrypted, encryptedBefore) || !bytes.Equal(ctr(t, got.SymKey, got.IV, encrypted), layer) {
		t.Fatal("the released layer key does not decrypt the unchanged layer")
	}
	if audit.n != 2 || audit.released != 1 {
		t.Fatalf("audit records %d, released %d; want 2, 1", audit.n, audit.released)
	}
}
