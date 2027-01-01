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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"k8s.io/kms/pkg/service"
)

// The plugin is the service the upstream KMS v2 gRPC server serves.
var _ service.Service = (*Service)(nil)

// newGovernedKeyService is newKeyService with the crypto-policy and
// key-policy stores xkmsd wires, without which go-xkms gives no caller an
// allowed set and no key can be disabled.
func newGovernedKeyService(t *testing.T) (*keyService, *policystore.Store) {
	t.Helper()
	ks := newKeyService(t)
	svc, err := xkms.Get()
	if err != nil {
		t.Fatalf("xkms.Get: %v", err)
	}
	policies, err := policystore.New(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("crypto-policy store: %v", err)
	}
	svc.SetCryptoPolicyStore(policies)
	keys, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("key-policy store: %v", err)
	}
	svc.SetKeyPolicyStore(keys)
	return ks, policies
}

// callerIn is the context of an authenticated caller of tenant, as the
// client certificate gives the plugin over gRPC.
func callerIn(tenant string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{Subject: "kms-plugin", TenantID: tenant})
}

// caller is callerIn the tenant keyService.newKey creates its keys in.
func caller() context.Context { return callerIn(qrdbsdk.SystemTenantID) }

// storedSecretPolicy allows only the named algorithms for stored secrets.
func storedSecretPolicy(allowed ...types.AEADAlgorithm) *cryptoagility.Policy {
	names := make([]cryptoagility.Name, 0, len(allowed))
	for _, a := range allowed {
		names = append(names, cryptoagility.Name(a))
	}
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseStoredSecret, Allowed: names}}}
}

// wantUnhealthy checks that Status is unhealthy for a reason that holds
// every one of the given words, and names no key_id.
func wantUnhealthy(t *testing.T, ctx context.Context, p *Service, words ...string) {
	t.Helper()
	st, err := p.Status(ctx)
	if err != nil {
		t.Fatalf("Status returned an error, want an unhealthy status: %v", err)
	}
	if st.Healthz == Healthy || st.KeyID != "" {
		t.Fatalf("Status = %+v, want unhealthy without a key_id", st)
	}
	for _, w := range words {
		if !strings.Contains(st.Healthz, w) {
			t.Fatalf("Status healthz %q does not say %q", st.Healthz, w)
		}
	}
}

// wantHealthy checks that Status is healthy with the key_id want.
func wantHealthy(t *testing.T, ctx context.Context, p *Service, want string) {
	t.Helper()
	st, err := p.Status(ctx)
	if err != nil || st.Healthz != Healthy || st.KeyID != want {
		t.Fatalf("Status = %+v, %v; want healthy with key_id %q", st, err, want)
	}
}

// pluginOver builds the service for one key over the given client.
func pluginOver(t *testing.T, client Client, encryptKey string) *Service {
	t.Helper()
	p, err := New(Config{Client: client, Backend: backendName, EncryptKey: encryptKey})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

// alteredClient is the real client with the answer of one verb altered on
// its way to the plugin; a nil hook alters nothing.
type alteredClient struct {
	Client
	beforeEncrypt func() error
	encrypted     func(*transport.EncryptResponse)
	beforeDecrypt func(version uint32) error
	decrypted     func(*transport.DecryptResponse)
	discovered    func(*transport.AlgorithmsResponse)
	beforeList    func() error
	listed        func(*transport.ListKeyVersionsResponse)
}

func (c *alteredClient) Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	if c.beforeEncrypt != nil {
		if err := c.beforeEncrypt(); err != nil {
			return nil, err
		}
	}
	resp, err := c.Client.Encrypt(ctx, req)
	if err == nil && c.encrypted != nil {
		c.encrypted(resp)
	}
	return resp, err
}

func (c *alteredClient) Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	if c.beforeDecrypt != nil {
		if err := c.beforeDecrypt(req.KeyVersion); err != nil {
			return nil, err
		}
	}
	resp, err := c.Client.Decrypt(ctx, req)
	if err == nil && c.decrypted != nil {
		c.decrypted(resp)
	}
	return resp, err
}

func (c *alteredClient) Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error) {
	resp, err := c.Client.Algorithms(ctx)
	if err == nil && c.discovered != nil {
		c.discovered(resp)
	}
	return resp, err
}

func (c *alteredClient) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	if c.beforeList != nil {
		if err := c.beforeList(); err != nil {
			return nil, err
		}
	}
	resp, err := c.Client.ListKeyVersions(ctx, req)
	if err == nil && c.listed != nil {
		c.listed(resp)
	}
	return resp, err
}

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
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	rec := newRecorder(ks.client)
	p, err := New(Config{Client: rec, Backend: backendName, EncryptKey: "cluster-kek"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := caller()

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
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	p := ks.plugin(t, "cluster-kek")
	ctx := caller()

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
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "old-kek", "aes256-gcm")
	ks.newKey(t, "new-kek", "chacha20-poly1305")
	ctx := caller()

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
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, longest, "xchacha20-poly1305")
	ks.rotate(t, longest)
	p := ks.plugin(t, longest)
	ctx := caller()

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
	ctx := caller()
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
		ks, _ := newGovernedKeyService(t)
		unhealthy(t, ks.plugin(t, "missing-kek"))
	})

	t.Run("not an AEAD", func(t *testing.T) {
		ks, _ := newGovernedKeyService(t)
		_, err := ks.client.GenerateKey(ctx, &transport.GenerateKeyRequest{
			KeyID: "signing-key", KeyType: "ecdsa", Algorithm: "ecdsa", Curve: "P-256",
		})
		if err != nil {
			t.Fatalf("generate signing key: %v", err)
		}
		unhealthy(t, ks.plugin(t, "signing-key"))
	})

	t.Run("current version not enabled", func(t *testing.T) {
		ks, _ := newGovernedKeyService(t)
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
		ks, _ := newGovernedKeyService(t)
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

// A disabled key refuses every Encrypt although its current version is
// still enabled, so the version's state alone says nothing.
func TestStatus_DisabledKeyIsUnhealthy(t *testing.T) {
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	p := ks.plugin(t, "cluster-kek")
	ctx := caller()
	wantHealthy(t, ctx, p, "cluster-kek/1")

	setStatus := func(status transport.KeyStatus) {
		t.Helper()
		if _, err := ks.client.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
			Backend: backendName, KeyID: "cluster-kek", Status: status,
		}); err != nil {
			t.Fatalf("set the key %s: %v", status, err)
		}
	}
	setStatus(transport.KeyStatusDisabled)
	versions, err := ks.client.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: backendName, KeyID: "cluster-kek"})
	if err != nil || len(versions.Versions) != 1 || versions.Versions[0].State != transport.KeyVersionEnabled {
		t.Fatalf("versions of the disabled key = %+v, %v; want its one version enabled", versions, err)
	}
	if _, err := p.Encrypt(ctx, "uid", seed()); err == nil {
		t.Fatal("Encrypt succeeded under a disabled key")
	}
	wantUnhealthy(t, ctx, p, "cluster-kek", "disabled", "enable it")

	setStatus(transport.KeyStatusEnabled)
	wantHealthy(t, ctx, p, "cluster-kek/1")

	// An answer that carries no status of the key proves nothing.
	silent := pluginOver(t, &alteredClient{Client: ks.client, listed: func(r *transport.ListKeyVersionsResponse) { r.KeyStatus = "" }}, "cluster-kek")
	wantUnhealthy(t, ctx, silent, "no status", "cluster-kek")
}

func TestStatus_AlgorithmOutsideThePolicyIsUnhealthy(t *testing.T) {
	const tenant = "tenant-a"
	for name, put := range map[string]func(*policystore.Store, *cryptoagility.Policy) error{
		"operator policy": func(s *policystore.Store, p *cryptoagility.Policy) error {
			_, err := s.PutOperator(context.Background(), 0, p)
			return err
		},
		"tenant policy": func(s *policystore.Store, p *cryptoagility.Policy) error {
			_, err := s.PutTenant(context.Background(), tenant, 0, p)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ks, policies := newGovernedKeyService(t)
			ctx := callerIn(tenant)
			for key, algorithm := range map[string]string{"aes-kek": "aes256-gcm", "chacha-kek": "chacha20-poly1305"} {
				if _, err := ks.client.GenerateKey(ctx, &transport.GenerateKeyRequest{
					Backend: backendName, KeyID: key, KeyType: "symmetric", Algorithm: algorithm, KeySize: 256,
				}); err != nil {
					t.Fatalf("generate %s: %v", key, err)
				}
			}
			// The policy comes after the keys: it refuses to create one
			// outside it. Wiring the store again drops the policies the
			// service read before.
			if err := put(policies, storedSecretPolicy(types.AEADChaCha20Poly1305)); err != nil {
				t.Fatalf("store the policy: %v", err)
			}
			svc, err := xkms.Get()
			if err != nil {
				t.Fatalf("xkms.Get: %v", err)
			}
			svc.SetCryptoPolicyStore(policies)

			rec := newRecorder(ks.client)
			p := pluginOver(t, rec, "aes-kek")
			wantUnhealthy(t, ctx, p, "aes-kek", string(types.AEADAES256GCM), "policy", string(types.AEADChaCha20Poly1305))
			if n := len(rec.backends["Encrypt"]); n != 0 {
				t.Fatalf("Status sealed %d times under an algorithm the policy refuses", n)
			}
			if _, err := p.Encrypt(ctx, "uid", seed()); err == nil {
				t.Fatal("Encrypt succeeded under an algorithm the policy refuses")
			}
			wantHealthy(t, ctx, pluginOver(t, ks.client, "chacha-kek"), "chacha-kek/1")
		})
	}
}

func TestStatus_NoAllowedSetIsUnhealthy(t *testing.T) {
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	wantHealthy(t, caller(), ks.plugin(t, "cluster-kek"), "cluster-kek/1")

	t.Run("caller without an identity", func(t *testing.T) {
		wantUnhealthy(t, context.Background(), ks.plugin(t, "cluster-kek"), "no allowed algorithms", "certificate")
	})
	t.Run("set without stored-secret", func(t *testing.T) {
		client := &alteredClient{Client: ks.client, discovered: func(r *transport.AlgorithmsResponse) {
			uses := make([]types.AllowedUse, 0, len(r.Allowed.Uses))
			for _, u := range r.Allowed.Uses {
				if u.Use != string(cryptoagility.UseStoredSecret) {
					uses = append(uses, u)
				}
			}
			r.Allowed.Uses = uses
		}}
		wantUnhealthy(t, caller(), pluginOver(t, client, "cluster-kek"), "no allowed algorithms", "stored-secret")
	})
	t.Run("no policy store", func(t *testing.T) {
		bare := newKeyService(t)
		bare.newKey(t, "cluster-kek", "aes256-gcm")
		wantUnhealthy(t, caller(), bare.plugin(t, "cluster-kek"), "no allowed algorithms", "policy store")
	})
}

// The first Status under a key version seals and opens one random value, so
// a key that cannot fill the ciphertext format is reported before the API
// server stores anything under it.
func TestStatus_KeyThatCannotSealIsUnhealthy(t *testing.T) {
	ctx := caller()
	setup := func(t *testing.T) *keyService {
		t.Helper()
		ks, _ := newGovernedKeyService(t)
		ks.newKey(t, "cluster-kek", "aes256-gcm")
		return ks
	}

	t.Run("no nonce and tag of its own", func(t *testing.T) {
		p := pluginOver(t, &alteredClient{Client: setup(t).client, encrypted: func(r *transport.EncryptResponse) {
			r.Ciphertext = bytes.Join([][]byte{r.Nonce, r.Ciphertext, r.Tag}, nil)
			r.Nonce, r.Tag = nil, nil
		}}, "cluster-kek")
		for range 2 {
			wantUnhealthy(t, ctx, p, "cluster-kek", "cannot seal")
		}
	})

	t.Run("opens to other bytes", func(t *testing.T) {
		p := pluginOver(t, &alteredClient{Client: setup(t).client, decrypted: func(r *transport.DecryptResponse) {
			r.Plaintext = seed()
		}}, "cluster-kek")
		wantUnhealthy(t, ctx, p, "other bytes")
	})

	t.Run("does not open", func(t *testing.T) {
		p := pluginOver(t, &alteredClient{Client: setup(t).client, encrypted: func(r *transport.EncryptResponse) {
			r.Tag[0] ^= 1
		}}, "cluster-kek")
		wantUnhealthy(t, ctx, p, "cluster-kek", "cannot open what it sealed")
	})

	t.Run("disabled before its turn to seal", func(t *testing.T) {
		reads, seals := 0, 0
		p := pluginOver(t, &alteredClient{
			Client:        setup(t).client,
			beforeEncrypt: func() error { seals++; return nil },
			listed: func(r *transport.ListKeyVersionsResponse) {
				if reads++; reads == 2 {
					r.KeyStatus = string(transport.KeyStatusDisabled)
				}
			},
		}, "cluster-kek")
		wantUnhealthy(t, ctx, p, "cluster-kek", "not enabled")
		if reads != 2 || seals != 0 {
			t.Fatalf("Status read the version %d times and sealed %d times, want 2 and 0", reads, seals)
		}
		wantHealthy(t, ctx, p, "cluster-kek/1")
	})

	t.Run("a passing fault is not remembered", func(t *testing.T) {
		fault := errors.New("connection reset")
		p := pluginOver(t, &alteredClient{Client: setup(t).client, beforeEncrypt: func() error { return fault }}, "cluster-kek")
		wantUnhealthy(t, ctx, p, "connection reset")
		fault = nil
		wantHealthy(t, ctx, p, "cluster-kek/1")
	})

	t.Run("one proof per version", func(t *testing.T) {
		ks := setup(t)
		rec := newRecorder(ks.client)
		p := pluginOver(t, rec, "cluster-kek")
		proofs := func(want int) {
			t.Helper()
			if e, d := len(rec.backends["Encrypt"]), len(rec.backends["Decrypt"]); e != want || d != want {
				t.Fatalf("Status sealed %d and opened %d times, want %d", e, d, want)
			}
		}
		for range 3 {
			wantHealthy(t, ctx, p, "cluster-kek/1")
		}
		proofs(1)
		ks.rotate(t, "cluster-kek")
		for range 3 {
			wantHealthy(t, ctx, p, "cluster-kek/2")
		}
		proofs(2)
	})

	t.Run("rotated during the proof", func(t *testing.T) {
		ks := setup(t)
		rotated := false
		p := pluginOver(t, &alteredClient{Client: ks.client, beforeEncrypt: func() error {
			if !rotated {
				rotated = true
				ks.rotate(t, "cluster-kek")
			}
			return nil
		}}, "cluster-kek")
		wantHealthy(t, ctx, p, "cluster-kek/2")
	})

	t.Run("another version than the current one seals", func(t *testing.T) {
		ks := setup(t)
		ks.rotate(t, "cluster-kek")
		seals := 0
		p := pluginOver(t, &alteredClient{
			Client:        ks.client,
			beforeEncrypt: func() error { seals++; return nil },
			listed:        func(r *transport.ListKeyVersionsResponse) { r.CurrentVersion = 1 },
		}, "cluster-kek")
		wantUnhealthy(t, ctx, p, "cluster-kek/1 was current", "cluster-kek/2 sealed")
		if seals != currentAttempts {
			t.Fatalf("one Status sealed %d times, want %d", seals, currentAttempts)
		}
	})
}

// A version that is replaced and disabled between its seal and its open
// cannot open the proof. That says nothing about the version that replaced
// it, so the same Status goes on to prove that one.
func TestStatus_SealerReplacedBeforeItOpens(t *testing.T) {
	ctx := caller()
	replace := func(t *testing.T, ks *keyService, version uint32) {
		t.Helper()
		ks.rotate(t, "cluster-kek")
		if _, err := ks.client.DisableKeyVersion(ctx, &transport.KeyVersionRequest{
			Backend: backendName, KeyID: "cluster-kek", Version: version,
		}); err != nil {
			t.Fatalf("disable version %d: %v", version, err)
		}
	}

	t.Run("the current version is proven", func(t *testing.T) {
		ks, _ := newGovernedKeyService(t)
		ks.newKey(t, "cluster-kek", "aes256-gcm")
		seals := 0
		var opened []uint32
		p := pluginOver(t, &alteredClient{
			Client: ks.client,
			beforeEncrypt: func() error {
				if seals++; seals == 1 {
					ks.rotate(t, "cluster-kek")
				}
				return nil
			},
			beforeDecrypt: func(version uint32) error {
				if opened = append(opened, version); len(opened) == 1 {
					replace(t, ks, version)
				}
				return nil
			},
		}, "cluster-kek")
		wantHealthy(t, ctx, p, "cluster-kek/3")
		if seals != 2 || !slices.Equal(opened, []uint32{2, 3}) {
			t.Fatalf("Status sealed %d times and opened under versions %v, want 2 and [2 3]", seals, opened)
		}
	})

	t.Run("replaced on every attempt", func(t *testing.T) {
		ks, _ := newGovernedKeyService(t)
		ks.newKey(t, "cluster-kek", "aes256-gcm")
		fault, opens := errors.New("connection reset"), 0
		p := pluginOver(t, &alteredClient{Client: ks.client, beforeDecrypt: func(version uint32) error {
			opens++
			replace(t, ks, version)
			return fault
		}}, "cluster-kek")
		wantUnhealthy(t, ctx, p, "rotated during the check", "cluster-kek/2 sealed", "cluster-kek/3 is current", "cannot open what it sealed", "connection reset")
		if opens != currentAttempts {
			t.Fatalf("one Status opened %d times, want %d", opens, currentAttempts)
		}
	})

	t.Run("the version cannot be read again", func(t *testing.T) {
		ks, _ := newGovernedKeyService(t)
		ks.newKey(t, "cluster-kek", "aes256-gcm")
		opens := 0
		p := pluginOver(t, &alteredClient{
			Client: ks.client,
			beforeDecrypt: func(version uint32) error {
				opens++
				replace(t, ks, version)
				return errors.New("connection reset")
			},
			listed: func(r *transport.ListKeyVersionsResponse) {
				if opens > 0 {
					r.KeyStatus = string(transport.KeyStatusDisabled)
				}
			},
		}, "cluster-kek")
		_, err := p.usable(ctx)
		if err == nil || errors.Is(err, errRotated) || !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("usable = %v, want the failed open as the answer", err)
		}
		if opens != 1 {
			t.Fatalf("one Status opened %d times, want 1", opens)
		}
	})
}

// heldProof is a plugin whose key was just rotated to version 2 and whose
// first Status under that version is held in its Encrypt.
type heldProof struct {
	p *Service
	// rotate rotates the key and returns the new version.
	rotate func() uint32
	// first is the answer of the held Status.
	first <-chan *service.StatusResponse
	// release lets the held Encrypt go on.
	release func()
	// encrypts counts the Encrypt calls that reached go-xkms' client since
	// the rotation; again gets a mark for each one after the first.
	encrypts atomic.Int32
	again    chan struct{}
	// listed gets a mark each time a Status has read the current version:
	// before the proof, and again as its last step before it seals, which for
	// a Status that waits is when the proof it waited for has ended. The two
	// marks of the held Status are taken.
	listed chan struct{}
	// slow holds the next version read that ends, once, after go-xkms has
	// answered it.
	slow chan slowRead
	// opened gets the key version of each Decrypt since the rotation.
	opened chan uint32
	// openFault fails the next Decrypt, once, with the error it holds.
	openFault chan error
}

// slowRead is one held version read: reached is closed when it is held, and
// it goes on once until is closed.
type slowRead struct{ reached, until chan struct{} }

// holdNextRead holds the next version read that ends. It returns a channel
// that is closed when that read is held, and the func that lets it go on.
func (h *heldProof) holdNextRead(t *testing.T) (reached <-chan struct{}, release func()) {
	t.Helper()
	r := slowRead{reached: make(chan struct{}), until: make(chan struct{})}
	release = sync.OnceFunc(func() { close(r.until) })
	t.Cleanup(release)
	h.slow <- r
	return r.reached, release
}

// heldCalls is more than the calls any test makes on a heldProof.
const heldCalls = 64

// holdProof starts a heldProof. The held Encrypt fails with fault, unless
// that is nil, once it is released.
func holdProof(t *testing.T, fault error) *heldProof {
	t.Helper()
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	client := &alteredClient{Client: ks.client}
	h := &heldProof{
		p:         pluginOver(t, client, "cluster-kek"),
		again:     make(chan struct{}, heldCalls),
		listed:    make(chan struct{}, heldCalls),
		slow:      make(chan slowRead, 1),
		opened:    make(chan uint32, heldCalls),
		openFault: make(chan error, 1),
	}
	wantHealthy(t, caller(), h.p, "cluster-kek/1")
	ks.rotate(t, "cluster-kek")

	held, released := make(chan struct{}), make(chan struct{})
	h.release = sync.OnceFunc(func() { close(released) })
	t.Cleanup(h.release)
	client.beforeEncrypt = func() error {
		if h.encrypts.Add(1) > 1 {
			h.again <- struct{}{}
			return nil
		}
		close(held)
		<-released
		return fault
	}
	client.beforeDecrypt = func(version uint32) error {
		h.opened <- version
		select {
		case err := <-h.openFault:
			return err
		default:
			return nil
		}
	}
	client.listed = func(*transport.ListKeyVersionsResponse) {
		h.listed <- struct{}{}
		select {
		case r := <-h.slow:
			close(r.reached)
			<-r.until
		default:
		}
	}
	h.rotate = func() uint32 { return ks.rotate(t, "cluster-kek") }
	h.first = h.status(caller())
	receive(t, held, "the first Encrypt")
	receive(t, h.listed, "the first version read")
	receive(t, h.listed, "the version read before the seal")
	return h
}

// status calls Status in the background and returns where its answer comes.
func (h *heldProof) status(ctx context.Context) <-chan *service.StatusResponse {
	answer := make(chan *service.StatusResponse, 1)
	go func() {
		st, err := h.p.Status(ctx)
		if err != nil {
			st = &service.StatusResponse{Healthz: "Status returned an error: " + err.Error()}
		}
		answer <- st
	}()
	return answer
}

// wantNoOtherEncrypt checks that no call but the held one seals: a Status
// that does not wait for the held proof does so at once.
func (h *heldProof) wantNoOtherEncrypt(t *testing.T) {
	t.Helper()
	select {
	case <-h.again:
		t.Fatal("a second Encrypt reached go-xkms while the first proof ran")
	case <-time.After(50 * time.Millisecond):
	}
}

// wantEncrypts checks how many Encrypt calls reached go-xkms' client.
func (h *heldProof) wantEncrypts(t *testing.T, want int32) {
	t.Helper()
	if n := h.encrypts.Load(); n != want {
		t.Fatalf("%d Encrypt calls reached go-xkms, want %d", n, want)
	}
}

// wantOpened checks under which key versions Decrypt was called since the
// rotation or the last wantOpened, in order.
func (h *heldProof) wantOpened(t *testing.T, want ...uint32) {
	t.Helper()
	var got []uint32
	for len(h.opened) > 0 {
		got = append(got, <-h.opened)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Decrypt was called under key versions %v, want %v", got, want)
	}
}

// receive returns the next value of c, or fails the test when none comes.
func receive[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not come", what)
		panic("unreachable")
	}
}

// wantProven checks that an answer is healthy under version 2.
func wantProven(t *testing.T, st *service.StatusResponse) {
	t.Helper()
	if st.Healthz != Healthy || st.KeyID != "cluster-kek/2" {
		t.Fatalf("Status = %+v, want healthy with key_id cluster-kek/2", st)
	}
}

// Status calls that overlap after a rotation prove the new version once.
func TestStatus_OverlappingCallsProveOnce(t *testing.T) {
	h := holdProof(t, nil)
	var waiters []<-chan *service.StatusResponse
	for range 8 {
		waiters = append(waiters, h.status(caller()))
	}
	for range waiters {
		receive(t, h.listed, "a waiter's version read")
	}
	h.wantNoOtherEncrypt(t)
	h.release()
	wantProven(t, receive(t, h.first, "the first answer"))
	for _, w := range waiters {
		wantProven(t, receive(t, w, "a waiter's answer"))
	}
	h.wantEncrypts(t, 1)
}

// A rotation that overtakes the held proof leaves every waiting Status with
// the version it read before. The held Encrypt seals under version 3 and is
// the proof of it, so one Encrypt answers all of them.
func TestStatus_WaitersUseTheProofOfARotatedVersion(t *testing.T) {
	h := holdProof(t, nil)
	answers := []<-chan *service.StatusResponse{h.first}
	for range 8 {
		answers = append(answers, h.status(caller()))
	}
	for range answers[1:] {
		receive(t, h.listed, "a waiter's version read")
	}
	h.wantNoOtherEncrypt(t)
	if v := h.rotate(); v != 3 {
		t.Fatalf("rotation made version %d, want 3", v)
	}
	h.release()
	for _, a := range answers {
		if st := receive(t, a, "an answer"); st.Healthz != Healthy || st.KeyID != "cluster-kek/3" {
			t.Errorf("Status = %+v, want healthy with key_id cluster-kek/3", st)
		}
	}
	h.wantEncrypts(t, 1)
	h.wantOpened(t, 3)
	wantHealthy(t, caller(), h.p, "cluster-kek/3")
	h.wantEncrypts(t, 1)
	h.wantOpened(t)
}

// A rotated version that sealed the held proof and cannot open it stays
// unproven while it is current: that Status is unhealthy, and the next one
// proves the version with a seal and an open of its own.
func TestStatus_RotatedVersionThatCannotOpenStaysUnproven(t *testing.T) {
	h := holdProof(t, nil)
	if v := h.rotate(); v != 3 {
		t.Fatalf("rotation made version %d, want 3", v)
	}
	h.openFault <- errors.New("connection reset")
	h.release()
	st := receive(t, h.first, "the first answer")
	if !strings.Contains(st.Healthz, "cannot open what it sealed") || !strings.Contains(st.Healthz, "connection reset") || st.KeyID != "" {
		t.Fatalf("Status = %+v, want unhealthy with the failed Decrypt", st)
	}
	h.wantEncrypts(t, 1)
	h.wantOpened(t, 3)
	wantHealthy(t, caller(), h.p, "cluster-kek/3")
	h.wantEncrypts(t, 2)
	h.wantOpened(t, 3)
	wantHealthy(t, caller(), h.p, "cluster-kek/3")
	h.wantEncrypts(t, 2)
}

// A Status whose context ends while another proves the version answers with
// that context's error and leaves the running proof alone.
func TestStatus_WaiterStopsWithItsContext(t *testing.T) {
	h := holdProof(t, nil)
	ctx, cancel := context.WithCancel(caller())
	defer cancel()
	waiter := h.status(ctx)
	receive(t, h.listed, "the waiter's version read")
	h.wantNoOtherEncrypt(t)
	cancel()
	st := receive(t, waiter, "the waiter's answer")
	if !strings.Contains(st.Healthz, context.Canceled.Error()) || st.KeyID != "" {
		t.Fatalf("Status = %+v, want unhealthy with %q", st, context.Canceled)
	}
	if _, err := h.p.prove(ctx, keyID{name: "cluster-kek", version: 2}, h.p.ended.Load()); !errors.Is(err, context.Canceled) {
		t.Fatalf("prove = %v, want the context's error", err)
	}

	h.release()
	wantProven(t, receive(t, h.first, "the first answer"))
	wantHealthy(t, caller(), h.p, "cluster-kek/2")
	h.wantEncrypts(t, 1)
}

// A failed proof does not count for the Status that waited for it: that one
// proves the version itself, and its success is remembered.
func TestStatus_WaiterProvesAfterAFailedProof(t *testing.T) {
	h := holdProof(t, errors.New("connection reset"))
	waiter := h.status(caller())
	receive(t, h.listed, "the waiter's version read")
	h.wantNoOtherEncrypt(t)
	h.release()
	if st := receive(t, h.first, "the first answer"); !strings.Contains(st.Healthz, "connection reset") || st.KeyID != "" {
		t.Fatalf("Status = %+v, want unhealthy with the failed Encrypt", st)
	}
	wantProven(t, receive(t, waiter, "the waiter's answer"))
	h.wantEncrypts(t, 2)
	wantHealthy(t, caller(), h.p, "cluster-kek/2")
	h.wantEncrypts(t, 2)
}

// When a proof ends, the calls that waited for it read the current version at
// the same time: one read that hangs does not hold up another call, whether
// the proof succeeded or the other call has to prove the version itself.
func TestStatus_SlowVersionReadHoldsUpNoOtherWaiter(t *testing.T) {
	for name, tc := range map[string]struct {
		fault    error
		encrypts int32
	}{
		"after a proof":        {nil, 1},
		"after a failed proof": {errors.New("connection reset"), 2},
	} {
		t.Run(name, func(t *testing.T) {
			h := holdProof(t, tc.fault)
			ctx, cancel := context.WithTimeout(caller(), 5*time.Second)
			defer cancel()
			one, other := h.status(ctx), h.status(ctx)
			receive(t, h.listed, "a waiter's version read")
			receive(t, h.listed, "the other waiter's version read")
			h.wantNoOtherEncrypt(t)

			reached, release := h.holdNextRead(t)
			h.release()
			receive(t, h.first, "the first answer")
			receive(t, reached, "the slow version read")
			var slow <-chan *service.StatusResponse
			select {
			case st := <-one:
				wantProven(t, st)
				slow = other
			case st := <-other:
				wantProven(t, st)
				slow = one
			case <-ctx.Done():
				t.Fatal("a slow version read of one waiter held up the other until its deadline")
			}
			select {
			case st := <-slow:
				t.Fatalf("the waiter with the slow version read answered %+v before that read ended", st)
			default:
			}
			release()
			wantProven(t, receive(t, slow, "the slow waiter's answer"))
			h.wantEncrypts(t, tc.encrypts)
		})
	}
}

// A version read that a rotation and a proof overtake is an old one, although
// the version it names is the proven one. The call that made it reads again.
// It uses the other proof when that succeeded, and proves the new version
// itself when that failed; it never answers with the replaced version.
func TestStatus_OvertakenVersionReadProvesNothing(t *testing.T) {
	// Each func returns the answer of a Status whose version read is held
	// after go-xkms answered it with version 2, which is proven by then.
	reads := map[string]func(*testing.T, *heldProof) (<-chan *service.StatusResponse, func()){
		"the first read of a call": func(t *testing.T, h *heldProof) (<-chan *service.StatusResponse, func()) {
			h.release()
			wantProven(t, receive(t, h.first, "the first answer"))
			reached, release := h.holdNextRead(t)
			answer := h.status(caller())
			receive(t, reached, "the version read")
			return answer, release
		},
		"the read after a wait": func(t *testing.T, h *heldProof) (<-chan *service.StatusResponse, func()) {
			waiter := h.status(caller())
			receive(t, h.listed, "the waiter's version read")
			h.wantNoOtherEncrypt(t)
			reached, release := h.holdNextRead(t)
			h.release()
			wantProven(t, receive(t, h.first, "the first answer"))
			receive(t, reached, "the waiter's second version read")
			return waiter, release
		},
	}
	wantRotated := func(t *testing.T, st *service.StatusResponse) {
		t.Helper()
		if st.Healthz != Healthy || st.KeyID != "cluster-kek/3" {
			t.Fatalf("Status = %+v, want healthy with key_id cluster-kek/3", st)
		}
	}
	for name, hold := range reads {
		t.Run(name+", newer proof succeeds", func(t *testing.T) {
			h := holdProof(t, nil)
			answer, release := hold(t, h)
			h.rotate()
			wantRotated(t, receive(t, h.status(caller()), "the answer after the rotation"))
			h.wantEncrypts(t, 2)
			release()
			wantRotated(t, receive(t, answer, "the overtaken answer"))
			h.wantEncrypts(t, 2)
			h.wantOpened(t, 2, 3)
		})
		t.Run(name+", newer proof fails", func(t *testing.T) {
			h := holdProof(t, nil)
			answer, release := hold(t, h)
			h.rotate()
			h.openFault <- errors.New("connection reset")
			if st := receive(t, h.status(caller()), "the answer after the rotation"); !strings.Contains(st.Healthz, "connection reset") || st.KeyID != "" {
				t.Fatalf("Status = %+v, want unhealthy with the failed Decrypt", st)
			}
			h.wantEncrypts(t, 2)
			release()
			wantRotated(t, receive(t, answer, "the overtaken answer"))
			h.wantEncrypts(t, 3)
			h.wantOpened(t, 2, 3, 3)
		})
	}
}

// A call that read the proven version just before a rotation waits for the
// proof of the new version that runs now, and does not answer with the old.
func TestStatus_ProvenVersionWaitsForARunningProof(t *testing.T) {
	h := holdProof(t, nil)
	type result struct {
		id  keyID
		err error
	}
	answer := make(chan result, 1)
	go func() {
		id, err := h.p.prove(caller(), keyID{name: "cluster-kek", version: 1}, h.p.ended.Load())
		answer <- result{id, err}
	}()
	select {
	case got := <-answer:
		t.Fatalf("prove = %v, %v while the proof of version 2 ran, want it to wait", got.id, got.err)
	case <-time.After(50 * time.Millisecond):
	}
	h.release()
	wantProven(t, receive(t, h.first, "the first answer"))
	if got := receive(t, answer, "the answer of prove"); got.err != nil || got.id.version != 2 {
		t.Fatalf("prove = %v, %v; want cluster-kek/2", got.id, got.err)
	}
	h.wantEncrypts(t, 1)
}

// rotatingClient is a key that is rotated each time it seals, after the seal:
// whatever version a proof proves is a replaced one by then.
type rotatingClient struct {
	Client
	current atomic.Uint32
}

// sealedByCaller is the context key of a *uint32, which gets the version that
// last sealed for the call that context belongs to.
type sealedByCaller struct{}

func (c *rotatingClient) ListKeyVersions(context.Context, *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	cur := c.current.Load()
	return &transport.ListKeyVersionsResponse{
		CurrentVersion: cur,
		Versions:       []transport.KeyVersionInfo{{Version: cur, State: transport.KeyVersionEnabled}},
		KeyStatus:      string(transport.KeyStatusEnabled),
	}, nil
}

func (c *rotatingClient) Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	version := c.current.Add(1) - 1
	*ctx.Value(sealedByCaller{}).(*uint32) = version
	return &transport.EncryptResponse{
		Ciphertext: req.Plaintext,
		Nonce:      make([]byte, nonceSize),
		Tag:        make([]byte, tagSize),
		KeyVersion: version,
	}, nil
}

func (c *rotatingClient) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	return &transport.DecryptResponse{Plaintext: req.Ciphertext, KeyVersion: req.KeyVersion}, nil
}

// A version that another call proved only after it was replaced is never the
// answer of a call, also when that proof ran between two looks of the call at
// the plugin's state. The key is replaced during every proof here, so the only
// version a call may answer with is the one it sealed under itself.
//
// No call of the client lies between those looks, so nothing can hold a call
// there: many calls overlap instead, and the garbage collector stops them at
// arbitrary points. So the test finds the fault by chance, far more often with
// the race detector than without, but it never reports one that is not there.
func TestStatus_VersionProvenAfterItsReplacementIsNoAnswer(t *testing.T) {
	const callers, callsEach = 64, 2000
	client := &rotatingClient{}
	client.current.Store(1)
	p := pluginOver(t, client, "cluster-kek")

	var calls, collector sync.WaitGroup
	stop := make(chan struct{})
	collector.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				runtime.GC()
			}
		}
	})
	for range callers {
		calls.Go(func() {
			for range callsEach {
				var sealed uint32
				id, err := p.currentProven(context.WithValue(context.Background(), sealedByCaller{}, &sealed))
				if err != nil {
					t.Errorf("currentProven: %v", err)
					return
				}
				if id.version != sealed {
					t.Errorf("a call answered with %s, which another call proved after it was replaced; its own seal was under version %d", id, sealed)
					return
				}
			}
		})
	}
	calls.Wait()
	close(stop)
	collector.Wait()
}

// deafClient is a client whose version reads do not notice that their context
// has ended, so that only the plugin's own check can stop a call.
type deafClient struct{ Client }

func (c deafClient) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	return c.Client.ListKeyVersions(context.WithoutCancel(ctx), req)
}

// Failing proofs of other calls that overtake every version read of a Status
// keep it reading only until its context ends, and it spends no key use.
func TestStatus_FailingProofsKeepNoCallBeyondItsContext(t *testing.T) {
	const cancelAt = 5
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	ctx, cancel := context.WithCancel(caller())
	defer cancel()
	var p *Service
	reads, seals, inOther := 0, 0, false
	p = pluginOver(t, &alteredClient{
		Client:        deafClient{ks.client},
		beforeEncrypt: func() error { seals++; return errors.New("connection reset") },
		listed: func(*transport.ListKeyVersionsResponse) {
			if inOther || reads > cancelAt {
				return
			}
			if reads++; reads == cancelAt {
				cancel()
			}
			inOther = true
			wantUnhealthy(t, caller(), p, "connection reset")
			inOther = false
		},
	}, "cluster-kek")
	if _, err := p.usable(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("usable = %v, want the context's error", err)
	}
	if reads != cancelAt || seals != cancelAt {
		t.Fatalf("the Status read the version %d times beside %d seals of the other calls, want %d of each", reads, seals, cancelAt)
	}
}

// When the attempt after an overtaken proof fails as well, the answer holds
// the failed open of the first attempt beside the later error.
func TestStatus_LaterFailureKeepsTheFailedOpen(t *testing.T) {
	ctx := caller()
	first, later := errors.New("open refused"), errors.New("connection reset")
	for _, step := range []string{"version read", "seal", "open"} {
		t.Run(step, func(t *testing.T) {
			ks, _ := newGovernedKeyService(t)
			ks.newKey(t, "cluster-kek", "aes256-gcm")
			opens, readsAfter := 0, 0
			failAt := func(at string) error {
				if opens > 0 && at == step {
					return later
				}
				return nil
			}
			p := pluginOver(t, &alteredClient{
				Client: ks.client,
				beforeList: func() error {
					// The first read after the open confirms the rotation.
					if opens > 0 {
						if readsAfter++; readsAfter > 1 {
							return failAt("version read")
						}
					}
					return nil
				},
				beforeEncrypt: func() error { return failAt("seal") },
				beforeDecrypt: func(uint32) error {
					if err := failAt("open"); err != nil {
						return err
					}
					opens++
					ks.rotate(t, "cluster-kek")
					return first
				},
			}, "cluster-kek")
			_, err := p.usable(ctx)
			if !errors.Is(err, first) || !errors.Is(err, later) {
				t.Fatalf("usable = %v, want both %q and %q", err, first, later)
			}
		})
	}
}

// A listed key that is not an AEAD key opens nothing, and go-xkms is never
// asked to decrypt under it.
func TestDecrypt_NonAEADKeyRefused(t *testing.T) {
	ks, _ := newGovernedKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	ctx := caller()
	if _, err := ks.client.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "signing-key", KeyType: "ecdsa", Algorithm: "ecdsa", Curve: "P-256",
	}); err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	rec := newRecorder(ks.client)
	p, err := New(Config{Client: rec, Backend: backendName, EncryptKey: "cluster-kek", DecryptKeys: []string{"signing-key"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	enc, err := p.Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: "signing-key/1"})
	if !errors.Is(err, ErrNotAEAD) {
		t.Fatalf("Decrypt under a signing key = %x, %v; want ErrNotAEAD", got, err)
	}
	if n := len(rec.backends["Decrypt"]); n != 0 {
		t.Fatalf("go-xkms was asked to decrypt %d times under a signing key", n)
	}
}
