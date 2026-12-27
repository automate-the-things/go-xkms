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
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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
	p := pluginOver(t, rec, "cluster-kek")
	ctx := tenantContext()

	st, err := p.Status(ctx)
	if err != nil || st.Healthz != Healthy {
		t.Fatalf("Status = %+v, %v; want healthy", st, err)
	}
	// Status seals and opens a value of its own; the calls below are those
	// of the KMS verbs.
	delete(rec.backends, "Encrypt")
	delete(rec.backends, "Decrypt")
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
	ctx := tenantContext()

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
	ctx := tenantContext()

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
	ctx := tenantContext()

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
	ctx := tenantContext()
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
		rec, found, err := ks.versions.Load(ctx, tenantName, "software", "cluster-kek")
		if err != nil || !found {
			t.Fatalf("load version record: found=%v, %v", found, err)
		}
		for i := range rec.Versions {
			if rec.Versions[i].Number == rec.Current {
				rec.Versions[i].State = keyversion.StateDisabled
			}
		}
		if err := ks.versions.Put(ctx, tenantName, rec); err != nil {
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

// pluginOver builds the service over a client that stands between it and the
// real key service.
func pluginOver(t *testing.T, client Client, encryptKey string, decryptKeys ...string) *Service {
	t.Helper()
	p, err := New(Config{Client: client, Backend: backendName, EncryptKey: encryptKey, DecryptKeys: decryptKeys})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

// requireHealthy fails the test unless Status is healthy with this key_id.
func requireHealthy(t *testing.T, p *Service, keyID string) {
	t.Helper()
	st, err := p.Status(tenantContext())
	if err != nil || st.Healthz != Healthy || st.KeyID != keyID {
		t.Fatalf("Status = %+v, %v; want healthy with key_id %s", st, err, keyID)
	}
}

// requireUnhealthy fails the test unless Status is unhealthy for want, and
// gives no key_id.
func requireUnhealthy(t *testing.T, p *Service, want error) {
	t.Helper()
	st, err := p.Status(tenantContext())
	if err != nil {
		t.Fatalf("Status returned an error, want an unhealthy status: %v", err)
	}
	if st.Version != APIVersion || st.KeyID != "" || !strings.Contains(st.Healthz, want.Error()) {
		t.Fatalf("Status = %+v, want unhealthy: %v", st, want)
	}
}

// Disabling a key leaves its current version enabled, and go-xkms refuses
// to encrypt under it all the same.
func TestStatus_DisabledKeyIsUnhealthy(t *testing.T) {
	ks := newKeyService(t)
	ctx := tenantContext()
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	p := ks.plugin(t, "cluster-kek")
	requireHealthy(t, p, "cluster-kek/1")

	setStatus := func(status transport.KeyStatus) {
		t.Helper()
		if _, err := ks.client.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{Backend: backendName, KeyID: "cluster-kek", Status: status}); err != nil {
			t.Fatalf("set status %s: %v", status, err)
		}
	}
	setStatus(transport.KeyStatusDisabled)
	versions, err := ks.client.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: backendName, KeyID: "cluster-kek"})
	if err != nil || len(versions.Versions) != 1 || versions.Versions[0].State != transport.KeyVersionEnabled {
		t.Fatalf("versions of the disabled key = %+v, %v; want version 1 enabled", versions, err)
	}
	requireUnhealthy(t, p, ErrKeyNotEnabled)
	if _, err := p.Encrypt(ctx, "uid", seed()); err == nil {
		t.Fatal("Encrypt succeeded under a disabled key")
	}

	setStatus(transport.KeyStatusEnabled)
	requireHealthy(t, p, "cluster-kek/1")
}

// Status follows the policy go-xkms applies to Encrypt, the operator's and
// the tenant's, also when it changes under a running plugin.
func TestStatus_AlgorithmOutsideThePolicyIsUnhealthy(t *testing.T) {
	for _, scope := range []string{transport.CryptoPolicyScopeOperator, transport.CryptoPolicyScopeTenant} {
		t.Run(scope, func(t *testing.T) {
			ks := newKeyService(t)
			ks.newKey(t, "aes-kek", "aes256-gcm")
			ks.newKey(t, "chacha-kek", "chacha20-poly1305")
			aes, chacha := ks.plugin(t, "aes-kek"), ks.plugin(t, "chacha-kek")
			requireHealthy(t, aes, "aes-kek/1")
			requireHealthy(t, chacha, "chacha-kek/1")

			allowStoredSecret(t, scope, string(types.AEADAES256GCM))

			requireHealthy(t, aes, "aes-kek/1")
			requireUnhealthy(t, chacha, ErrAlgorithmNotAllowed)
			if _, err := aes.Encrypt(tenantContext(), "uid", seed()); err != nil {
				t.Fatalf("Encrypt under the allowed algorithm: %v", err)
			}
			if _, err := chacha.Encrypt(tenantContext(), "uid", seed()); err == nil {
				t.Fatal("Encrypt succeeded under an algorithm outside the policy")
			}
		})
	}
}

// An answer that does not say what the tenant may use is not permission.
func TestStatus_NoAllowedSetIsUnhealthy(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	for name, allowed := range map[string]*types.AllowedAlgorithms{
		"no set":            nil,
		"no stored secret":  {Tenant: tenantName, Uses: []types.AllowedUse{{Use: "transport", Allowed: []string{string(types.AEADAES256GCM)}}}},
		"set without a use": {Tenant: tenantName},
	} {
		t.Run(name, func(t *testing.T) {
			requireUnhealthy(t, pluginOver(t, otherAllowed{Client: ks.client, allowed: allowed}, "cluster-kek"), ErrNoAllowedSet)
		})
	}
	t.Run("go-xkms without a policy store", func(t *testing.T) {
		p := ks.plugin(t, "cluster-kek")
		requireHealthy(t, p, "cluster-kek/1")
		xkmsService(t).SetCryptoPolicyStore(nil)
		requireUnhealthy(t, p, ErrNoAllowedSet)
	})
}

// A key whose backend returns one opaque blob is reported by Status, before
// the API server stores anything under it, and is tried once per version.
func TestStatus_KeyThatCannotSealIsUnhealthy(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	rec := newRecorder(opaqueBlob{ks.client})
	p := pluginOver(t, rec, "cluster-kek")

	requireUnhealthy(t, p, ErrCannotSeal)
	tries := len(rec.backends["Encrypt"])
	if tries == 0 {
		t.Fatal("Status sealed nothing under a new key version")
	}
	requireUnhealthy(t, p, ErrCannotSeal)
	if n := len(rec.backends["Encrypt"]); n != tries {
		t.Fatalf("the second Status under one version sent %d more Encrypt requests, want none", n-tries)
	}
	ks.rotate(t, "cluster-kek")
	requireUnhealthy(t, p, ErrCannotSeal)
	if n := len(rec.backends["Encrypt"]); n == tries {
		t.Fatal("Status sealed nothing under the version a rotation made")
	}
}

// Status seals and opens one value per key version, and a call that failed
// is no answer about the key: the next Status tries again.
func TestStatus_ProbesEachVersionOnce(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	outage := errors.New("connection refused")
	flaky := &failingEncrypt{Client: ks.client, err: outage}
	rec := newRecorder(flaky)
	p := pluginOver(t, rec, "cluster-kek")

	requireUnhealthy(t, p, outage)
	flaky.err = nil
	requireHealthy(t, p, "cluster-kek/1")
	if n := len(rec.backends["Decrypt"]); n != 1 {
		t.Fatalf("the first healthy Status opened %d values, want 1", n)
	}
	sealed := len(rec.backends["Encrypt"])
	requireHealthy(t, p, "cluster-kek/1")
	if n := len(rec.backends["Encrypt"]); n != sealed {
		t.Fatalf("a later Status under one version sent %d Encrypt requests, want none", n-sealed)
	}
	ks.rotate(t, "cluster-kek")
	requireHealthy(t, p, "cluster-kek/2")
	if n := len(rec.backends["Decrypt"]); n != 2 {
		t.Fatalf("%d values opened after a rotation, want 2", n)
	}
}

// The plugin never asks go-xkms to decrypt under a listed key of another
// kind.
func TestDecrypt_NonAEADKeyRefused(t *testing.T) {
	ks := newKeyService(t)
	ctx := tenantContext()
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	if _, err := ks.client.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "rsa-key", KeyType: "encryption", Algorithm: "rsa", KeySize: 2048,
	}); err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	rec := newRecorder(ks.client)
	p := pluginOver(t, rec, "cluster-kek", "rsa-key")
	enc, err := p.Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: "rsa-key/1"}); !errors.Is(err, ErrNotAEAD) {
		t.Fatalf("Decrypt under an RSA key = %v, want ErrNotAEAD", err)
	}
	if n := len(rec.backends["Decrypt"]); n != 0 {
		t.Fatalf("the plugin sent %d Decrypt requests under an RSA key, want none", n)
	}
	if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID}); err != nil {
		t.Fatalf("Decrypt under the AEAD key: %v", err)
	}
}
