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

//go:build kubernetes

package kmsplugin

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"k8s.io/kms/pkg/service"
)

// The plugin is the service the upstream KMS v2 gRPC server serves.
var _ service.Service = (*Service)(nil)

func TestNew_ConfigRefusals(t *testing.T) {
	ks := newKeyService(t)
	for name, cfg := range map[string]Config{
		"no client":         {Backend: backendName, EncryptKey: "cluster-kek"},
		"no backend":        {Client: ks.client, EncryptKey: "cluster-kek"},
		"no encrypt key":    {Client: ks.client, Backend: backendName},
		"bad encrypt key":   {Client: ks.client, Backend: backendName, EncryptKey: "bad name"},
		"bad decrypt key":   {Client: ks.client, Backend: backendName, EncryptKey: "cluster-kek", DecryptKeys: []string{"a/b"}},
		"empty decrypt key": {Client: ks.client, Backend: backendName, EncryptKey: "cluster-kek", DecryptKeys: []string{""}},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrConfig) {
			t.Fatalf("%s: New = %v, want ErrConfig", name, err)
		}
	}
}

// Every request the service sends names the configured backend: go-xkms
// refuses a key request without one over REST and gRPC, while the embedded
// service these tests run against would pick a default and hide the omission.
func TestService_EveryRequestNamesTheBackend(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	rec := newRecorder(ks.client)
	p, err := New(Config{Client: rec, Backend: backendName, EncryptKey: "cluster-kek"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	st, err := p.Status(ctx)
	if err != nil || st.Healthz != Healthy {
		t.Fatalf("Status = %+v, %v; want healthy", st, err)
	}
	enc, err := p.Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID}); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	for _, method := range []string{"GetKey", "ListKeyVersions", "Encrypt", "Decrypt"} {
		named := rec.backends[method]
		if len(named) == 0 {
			t.Errorf("the service sent no %s request", method)
		}
		for _, backend := range named {
			if backend != backendName {
				t.Errorf("%s named backend %q, want %q", method, backend, backendName)
			}
		}
	}
}

// Encrypt, rotate, decrypt in process: the key_id Encrypt returns is the
// one Status reports, before and after a rotation, and the seed sealed
// before the rotation still opens.
func TestEncrypt_KeyIDEqualsStatus(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	p := ks.plugin(t, "cluster-kek")
	ctx := context.Background()

	check := func(want string) *service.EncryptResponse {
		t.Helper()
		st, err := p.Status(ctx)
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if st.Healthz != Healthy || st.Version != APIVersion {
			t.Fatalf("Status = %+v, want healthy %s", st, APIVersion)
		}
		enc, err := p.Encrypt(ctx, "uid", seed())
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if enc.KeyID != want || st.KeyID != want {
			t.Fatalf("Encrypt key_id %q, Status key_id %q, want both %q", enc.KeyID, st.KeyID, want)
		}
		return enc
	}

	before := check("cluster-kek/1")
	if v := ks.rotate(t, "cluster-kek"); v != 2 {
		t.Fatalf("rotation made version %d, want 2", v)
	}
	after := check("cluster-kek/2")

	for _, enc := range []*service.EncryptResponse{before, after} {
		got, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID})
		if err != nil {
			t.Fatalf("Decrypt %s: %v", enc.KeyID, err)
		}
		if !bytes.Equal(got, seed()) {
			t.Fatalf("Decrypt %s = %x, want the seed", enc.KeyID, got)
		}
	}
}

// Changing the algorithm is a move to a new key: the old key decrypts
// only while the configuration lists it.
func TestDecrypt_UnlistedKeyRefused(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "old-kek", "aes256-gcm")
	ks.newKey(t, "new-kek", "chacha20-poly1305")
	ctx := context.Background()

	old, err := ks.plugin(t, "old-kek").Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt under old-kek: %v", err)
	}
	req := &service.DecryptRequest{Ciphertext: old.Ciphertext, KeyID: old.KeyID}

	listed := ks.plugin(t, "new-kek", "old-kek")
	got, err := listed.Decrypt(ctx, "uid", req)
	if err != nil || !bytes.Equal(got, seed()) {
		t.Fatalf("Decrypt with old-kek listed = %x, %v; want the seed", got, err)
	}
	st, err := listed.Status(ctx)
	if err != nil || st.KeyID != "new-kek/1" {
		t.Fatalf("Status = %+v, %v; want key_id new-kek/1", st, err)
	}

	unlisted := ks.plugin(t, "new-kek")
	if got, err := unlisted.Decrypt(ctx, "uid", req); !errors.Is(err, ErrKeyNotListed) {
		t.Fatalf("Decrypt with old-kek unlisted = %x, %v; want ErrKeyNotListed", got, err)
	}
	// A key the service holds but the configuration never named.
	ks.newKey(t, "stray-kek", "aes256-gcm")
	stray, err := ks.plugin(t, "stray-kek").Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt under stray-kek: %v", err)
	}
	if _, err := listed.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: stray.Ciphertext, KeyID: stray.KeyID}); !errors.Is(err, ErrKeyNotListed) {
		t.Fatalf("Decrypt under stray-kek = %v, want ErrKeyNotListed", err)
	}
}

func TestLimits(t *testing.T) {
	longest := strings.Repeat("k", MaxKeyNameLength)
	ks := newKeyService(t)
	ks.newKey(t, longest, "xchacha20-poly1305")
	ks.rotate(t, longest)
	p := ks.plugin(t, longest)
	ctx := context.Background()

	enc, err := p.Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if n := len(enc.Ciphertext); n == 0 || n >= MaxCiphertextSize {
		t.Fatalf("ciphertext is %d bytes, want 1 to %d", n, MaxCiphertextSize-1)
	}
	if n := len(enc.KeyID); n == 0 || n >= MaxKeyIDSize {
		t.Fatalf("key_id is %d bytes, want 1 to %d", n, MaxKeyIDSize-1)
	}
	if enc.Annotations != nil {
		t.Fatalf("Encrypt sent annotations %v; it sends none", enc.Annotations)
	}
	st, err := p.Status(ctx)
	if err != nil || len(st.KeyID) >= MaxKeyIDSize || st.KeyID != enc.KeyID {
		t.Fatalf("Status = %+v, %v; want key_id %q", st, err, enc.KeyID)
	}

	// The longest key_id there can be is under the limit.
	if n := len(keyID{name: longest, version: math.MaxUint32}.String()); n >= MaxKeyIDSize {
		t.Fatalf("longest key_id is %d bytes, want under %d", n, MaxKeyIDSize)
	}

	// A plaintext whose ciphertext would reach 1 kB is refused, not sent to
	// an API server that would refuse it.
	if _, err := p.Encrypt(ctx, "uid", make([]byte, MaxCiphertextSize)); !errors.Is(err, ErrLimit) {
		t.Fatalf("Encrypt of %d bytes = %v, want ErrLimit", MaxCiphertextSize, err)
	}
	if _, err := p.Encrypt(ctx, "uid", nil); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("Encrypt of nothing = %v, want ErrEmptyPlaintext", err)
	}
	if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: make([]byte, MaxCiphertextSize), KeyID: enc.KeyID}); !errors.Is(err, ErrLimit) {
		t.Fatalf("Decrypt of %d bytes = %v, want ErrLimit", MaxCiphertextSize, err)
	}
}

func TestStatus_Unhealthy(t *testing.T) {
	ctx := context.Background()
	unhealthy := func(t *testing.T, p *Service) {
		t.Helper()
		st, err := p.Status(ctx)
		if err != nil {
			t.Fatalf("Status returned an error, want an unhealthy status: %v", err)
		}
		if st.Healthz == Healthy || st.Healthz == "" {
			t.Fatalf("Status = %+v, want unhealthy", st)
		}
		if st.Version != APIVersion {
			t.Fatalf("Status version %q, want %q", st.Version, APIVersion)
		}
	}

	t.Run("key not found", func(t *testing.T) {
		ks := newKeyService(t)
		unhealthy(t, ks.plugin(t, "missing-kek"))
	})

	t.Run("not an AEAD", func(t *testing.T) {
		ks := newKeyService(t)
		_, err := ks.client.GenerateKey(ctx, &transport.GenerateKeyRequest{
			KeyID: "signing-key", KeyType: "ecdsa", Algorithm: "ecdsa", Curve: "P-256",
		})
		if err != nil {
			t.Fatalf("generate signing key: %v", err)
		}
		unhealthy(t, ks.plugin(t, "signing-key"))
	})

	t.Run("current version not enabled", func(t *testing.T) {
		ks := newKeyService(t)
		ks.newKey(t, "cluster-kek", "aes256-gcm")
		ks.rotate(t, "cluster-kek")
		// The service and the record both refuse to disable a current
		// version, so the stored record is changed by hand.
		rec, found, err := ks.versions.Load(ctx, "", "software", "cluster-kek")
		if err != nil || !found {
			t.Fatalf("load version record: found=%v, %v", found, err)
		}
		for i := range rec.Versions {
			if rec.Versions[i].Number == rec.Current {
				rec.Versions[i].State = keyversion.StateDisabled
			}
		}
		if err := ks.versions.Put(ctx, "", rec); err != nil {
			t.Fatalf("Put: %v", err)
		}
		unhealthy(t, ks.plugin(t, "cluster-kek"))
	})

	t.Run("go-xkms unreachable", func(t *testing.T) {
		ks := newKeyService(t)
		ks.newKey(t, "cluster-kek", "aes256-gcm")
		p := ks.plugin(t, "cluster-kek")
		if st, err := p.Status(ctx); err != nil || st.Healthz != Healthy {
			t.Fatalf("Status before the service stops = %+v, %v; want healthy", st, err)
		}
		resetService()
		unhealthy(t, p)
		if _, err := p.Encrypt(ctx, "uid", seed()); err == nil {
			t.Fatal("Encrypt succeeded with the key service gone")
		}
	})
}
