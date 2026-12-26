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

package tokensigner_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// The API server's accepted token algorithms. The tokens are verified by
// go-jose, a JWT library that shares no code with this repository's signer.
var apiServerAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.ES384, jose.ES512}

// newKeyService is a real in-process key service over a software backend,
// reached through the embedded transport, with a key-version store so Sign
// reports the version that signed.
func newKeyService(t *testing.T) transport.Client {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	svc, err := xkms.NewService(&xkms.ServiceConfig{Backends: map[string]xkms.Backend{"software": backend}, KeyUseAudit: audittest.Discard{}})
	if err != nil {
		t.Fatal(err)
	}
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatal(err)
	}
	svc.SetKeyVersionStore(versions)
	client, err := embedded.New(svc)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func generateKey(t *testing.T, client transport.Client, req *transport.GenerateKeyRequest) {
	t.Helper()
	req.Backend = "software"
	if _, err := client.GenerateKey(context.Background(), req); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
}

func generateECDSA(t *testing.T, client transport.Client, keyID, curve string) {
	t.Helper()
	generateKey(t, client, &transport.GenerateKeyRequest{KeyID: keyID, KeyType: "ECDSA", Algorithm: "ECDSA", Curve: curve})
}

func rotateKey(t *testing.T, client transport.Client, keyID string) {
	t.Helper()
	if _, err := client.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: keyID}); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
}

func newSigner(t *testing.T, client tokensigner.Client, keyID string) *tokensigner.Service {
	t.Helper()
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: keyID, MaxTokenLifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

// claims is a service-account token payload as the API server sends it:
// base64url without padding.
func claims(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"iss": "https://kubernetes.default.svc.cluster.local",
		"sub": "system:serviceaccount:default:builder",
		"aud": []string{"https://kubernetes.default.svc.cluster.local"},
		"iat": 1765929600,
		"exp": 1765933200,
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// signToken signs payload through the service and assembles the JWT.
func signToken(t *testing.T, svc *tokensigner.Service, payload string) string {
	t.Helper()
	resp, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: payload})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return resp.GetHeader() + "." + payload + "." + resp.GetSignature()
}

// verifyWithFetchedKeys verifies token with go-jose against the key FetchKeys
// publishes under the token's key identifier, and returns that identifier.
func verifyWithFetchedKeys(t *testing.T, svc *tokensigner.Service, token, payload string) string {
	t.Helper()
	jws, err := jose.ParseSignedCompact(token, apiServerAlgorithms)
	if err != nil {
		t.Fatalf("go-jose cannot parse the token: %v", err)
	}
	kid := jws.Signatures[0].Header.KeyID
	keys, err := svc.FetchKeys(context.Background(), &externaljwtv1.FetchKeysRequest{})
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	for _, k := range keys.GetKeys() {
		if k.GetKeyId() != kid {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(k.GetKey())
		if err != nil {
			t.Fatalf("fetched key %s is not PKIX: %v", kid, err)
		}
		got, err := jws.Verify(pub)
		if err != nil {
			t.Fatalf("go-jose refuses the token signed by %s: %v", kid, err)
		}
		want, _ := base64.RawURLEncoding.DecodeString(payload)
		if string(got) != string(want) {
			t.Fatalf("verified payload %q, want %q", got, want)
		}
		return kid
	}
	t.Fatalf("FetchKeys publishes no key %q", kid)
	return ""
}

func fetchedKeyIDs(t *testing.T, svc *tokensigner.Service) []string {
	t.Helper()
	keys, err := svc.FetchKeys(context.Background(), &externaljwtv1.FetchKeysRequest{})
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	ids := make([]string, 0, len(keys.GetKeys()))
	for _, k := range keys.GetKeys() {
		ids = append(ids, k.GetKeyId())
	}
	sort.Strings(ids)
	return ids
}

func TestSign_VerifiesWithFetchedKey(t *testing.T) {
	for _, tc := range []struct {
		alg string
		req transport.GenerateKeyRequest
	}{
		{alg: "ES256", req: transport.GenerateKeyRequest{KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-256"}},
		{alg: "ES384", req: transport.GenerateKeyRequest{KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-384"}},
		{alg: "ES512", req: transport.GenerateKeyRequest{KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-521"}},
		{alg: "RS256", req: transport.GenerateKeyRequest{KeyType: "signing", Algorithm: "rsa", KeySize: 2048}},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			client := newKeyService(t)
			req := tc.req
			req.KeyID = "sa-signer"
			generateKey(t, client, &req)
			svc := newSigner(t, client, "sa-signer")

			payload := claims(t)
			token := signToken(t, svc, payload)
			if kid := verifyWithFetchedKeys(t, svc, token, payload); kid != "sa-signer/1" {
				t.Fatalf("kid %q, want sa-signer/1", kid)
			}
			jws, _ := jose.ParseSignedCompact(token, apiServerAlgorithms)
			if got := jws.Signatures[0].Header.Algorithm; got != tc.alg {
				t.Fatalf("alg %q, want %s", got, tc.alg)
			}
		})
	}
}

// rotatingClient rotates the key inside Sign, after the signer has read the
// current version for the header and before the service signs.
type rotatingClient struct {
	transport.Client
	t         *testing.T
	rotations atomic.Int32
	signs     atomic.Int32
}

func (c *rotatingClient) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	c.signs.Add(1)
	if c.rotations.Add(-1) >= 0 {
		rotateKey(c.t, c.Client, req.KeyID)
	}
	return c.Client.Sign(ctx, req)
}

func TestSign_RotationBetweenHeaderAndSignature(t *testing.T) {
	t.Run("one rotation: the header names the version that signed", func(t *testing.T) {
		client := &rotatingClient{Client: newKeyService(t), t: t}
		generateECDSA(t, client.Client, "sa-signer", "P-256")
		svc := newSigner(t, client, "sa-signer")
		client.signs.Store(0) // New signs once to prove the key signs

		client.rotations.Store(1)
		payload := claims(t)
		token := signToken(t, svc, payload)
		if kid := verifyWithFetchedKeys(t, svc, token, payload); kid != "sa-signer/2" {
			t.Fatalf("kid %q, want sa-signer/2: the version the rotation made current signed", kid)
		}
		if got := client.signs.Load(); got != 2 {
			t.Fatalf("%d signatures, want 2: one refused for naming the old version, one kept", got)
		}
	})

	t.Run("rotation on every attempt fails after three", func(t *testing.T) {
		client := &rotatingClient{Client: newKeyService(t), t: t}
		generateECDSA(t, client.Client, "sa-signer", "P-256")
		svc := newSigner(t, client, "sa-signer")
		client.signs.Store(0)

		client.rotations.Store(100)
		_, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: claims(t)})
		if !errors.Is(err, tokensigner.ErrKeyRotating) {
			t.Fatalf("Sign error %v, want ErrKeyRotating", err)
		}
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("code %v, want Unavailable", status.Code(err))
		}
		if got := client.signs.Load(); got != 3 {
			t.Fatalf("%d attempts, want 3", got)
		}
	})
}

func TestSign_HeaderFields(t *testing.T) {
	client := newKeyService(t)
	generateECDSA(t, client, "sa-signer", "P-384")
	svc := newSigner(t, client, "sa-signer")

	resp, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: claims(t)})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if strings.ContainsAny(resp.GetHeader(), "=+/") || strings.ContainsAny(resp.GetSignature(), "=+/") {
		t.Fatalf("header and signature must be base64url without padding: %q %q", resp.GetHeader(), resp.GetSignature())
	}
	raw, err := base64.RawURLEncoding.DecodeString(resp.GetHeader())
	if err != nil {
		t.Fatalf("header is not base64url: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("header is not JSON: %v", err)
	}
	want := map[string]any{"alg": "ES384", "kid": "sa-signer/1", "typ": "JWT"}
	if len(header) != len(want) {
		t.Fatalf("header %v carries fields beyond alg, kid and typ", header)
	}
	for k, v := range want {
		if header[k] != v {
			t.Fatalf("header %s = %v, want %v", k, header[k], v)
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(resp.GetSignature())
	if err != nil || len(sig) != 96 {
		t.Fatalf("ES384 signature is %d bytes (err %v), want the 96-byte r||s form", len(sig), err)
	}
}

// TestSign_InvalidClaimsRefused covers claims that are no compact JWS
// segment, including line breaks the base64url decoder would skip (#3375):
// each is refused before the backend signs.
func TestSign_InvalidClaimsRefused(t *testing.T) {
	inner := newKeyService(t)
	generateECDSA(t, inner, "sa-signer", "P-256")
	client := &rotatingClient{Client: inner, t: t}
	svc := newSigner(t, client, "sa-signer")
	client.signs.Store(0) // New signs once to prove the key signs
	payload := claims(t)
	for _, bad := range []string{
		"", "not base64!", payload + "=", "a.b",
		"\n", "\r\n", "\n\n\n\n",
		payload[:8] + "\n" + payload[8:], payload[:8] + "\r" + payload[8:], payload + "\n", " " + payload,
	} {
		_, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: bad})
		if !errors.Is(err, tokensigner.ErrClaimsInvalid) || status.Code(err) != codes.InvalidArgument {
			t.Fatalf("claims %q: error %v (code %v), want ErrClaimsInvalid InvalidArgument", bad, err, status.Code(err))
		}
	}
	if got := client.signs.Load(); got != 0 {
		t.Fatalf("%d backend signatures for invalid claims, want none", got)
	}
}

// TestSign_AlgorithmPolicyDenies pins that the operator and tenant
// cryptographic agility policies for service-account tokens apply before
// every signature (#3375): a denied algorithm signs nothing on the backend,
// and an allowed one signs.
func TestSign_AlgorithmPolicyDenies(t *testing.T) {
	name := func(alg string) cryptoagility.Name {
		n, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, alg)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	policy := func(up cryptoagility.UsePolicy) *cryptoagility.Policy {
		up.Use = cryptoagility.UseServiceAccountToken
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	}
	rsaKey := transport.GenerateKeyRequest{KeyType: "signing", Algorithm: "rsa", KeySize: 2048}
	rsa4096Key := transport.GenerateKeyRequest{KeyType: "signing", Algorithm: "rsa", KeySize: 4096}
	ecKey := transport.GenerateKeyRequest{KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-256"}
	for _, tc := range []struct {
		name             string
		key              transport.GenerateKeyRequest
		operator, tenant *cryptoagility.Policy
		denied           bool
	}{
		{name: "tenant retires SHA256-RSA", key: rsaKey,
			tenant: policy(cryptoagility.UsePolicy{Retired: []cryptoagility.Retirement{{Name: name("RS256")}}}), denied: true},
		{name: "operator allows only ECDSA", key: rsaKey,
			operator: policy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{name("ES256")}}), denied: true},
		{name: "tenant retires ES256, operator allows it", key: ecKey,
			operator: policy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{name("ES256")}}),
			tenant:   policy(cryptoagility.UsePolicy{Retired: []cryptoagility.Retirement{{Name: name("ES256")}}}), denied: true},
		{name: "allowed", key: ecKey,
			operator: policy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{name("ES256")}})},
		{name: "2048-bit RSA key under a 3072-bit minimum modulus", key: rsaKey,
			operator: policy(cryptoagility.UsePolicy{MinRSAModulus: 3072}), denied: true},
		{name: "4096-bit RSA key under a 3072-bit minimum modulus", key: rsa4096Key,
			operator: policy(cryptoagility.UsePolicy{MinRSAModulus: 3072})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := newKeyService(t)
			req := tc.key
			req.KeyID = "sa-signer"
			generateKey(t, inner, &req)
			client := &rotatingClient{Client: inner, t: t}
			svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
				Client: client, Backend: "software", KeyID: "sa-signer", MaxTokenLifetime: time.Hour,
				OperatorPolicy: tc.operator, TenantPolicy: tc.tenant,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: claims(t)})
			if !tc.denied {
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				return
			}
			if !errors.Is(err, tokensigner.ErrAlgorithmNotAllowed) || status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("Sign error %v (code %v), want ErrAlgorithmNotAllowed FailedPrecondition", err, status.Code(err))
			}
			// The shared sentinel stays matchable beside the signer's own.
			if !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
				t.Fatalf("Sign error %v does not wrap cryptoagility.ErrNoAllowedAlgorithm", err)
			}
			if got := client.signs.Load(); got != 0 {
				t.Fatalf("%d backend signatures under a denying policy, want none", got)
			}
		})
	}
}

func TestFetchKeys_DisabledVersionGone(t *testing.T) {
	ctx := context.Background()
	client := newKeyService(t)
	generateECDSA(t, client, "sa-signer", "P-256")
	svc := newSigner(t, client, "sa-signer")
	payload := claims(t)
	oldToken := signToken(t, svc, payload)

	rotateKey(t, client, "sa-signer")
	if got := fetchedKeyIDs(t, svc); strings.Join(got, ",") != "sa-signer/1,sa-signer/2" {
		t.Fatalf("after rotation FetchKeys %v, want both versions", got)
	}
	verifyWithFetchedKeys(t, svc, oldToken, payload)

	if _, err := client.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "sa-signer", Version: 1}); err != nil {
		t.Fatalf("DisableKeyVersion: %v", err)
	}
	resp, err := svc.FetchKeys(ctx, &externaljwtv1.FetchKeysRequest{})
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	if len(resp.GetKeys()) != 1 || resp.GetKeys()[0].GetKeyId() != "sa-signer/2" {
		t.Fatalf("FetchKeys %v, want only sa-signer/2 once version 1 is disabled", fetchedKeyIDs(t, svc))
	}
	if resp.GetKeys()[0].GetExcludeFromOidcDiscovery() {
		t.Fatal("a signing key must stay in OIDC discovery")
	}
	if got, want := resp.GetRefreshHintSeconds(), int64(tokensigner.RefreshHint/time.Second); got != want || got <= 0 {
		t.Fatalf("refresh hint %d s, want the fixed %d s", got, want)
	}
	if resp.GetDataTimestamp() == nil || resp.GetDataTimestamp().AsTime().IsZero() {
		t.Fatal("FetchKeys must report when it read the keys")
	}
	newToken := signToken(t, svc, payload)
	if kid := verifyWithFetchedKeys(t, svc, newToken, payload); kid != "sa-signer/2" {
		t.Fatalf("kid %q, want sa-signer/2", kid)
	}
}

// A disabled key is paused, not revoked: FetchKeys keeps publishing its
// enabled versions, so tokens already issued still verify, while Sign
// refuses to sign with it.
func TestFetchKeys_DisabledKeyKeepsEnabledVersions(t *testing.T) {
	ctx := context.Background()
	inner := newKeyService(t)
	generateECDSA(t, inner, "sa-signer", "P-256")
	rotateKey(t, inner, "sa-signer")
	status := string(transport.KeyStatusEnabled)
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		resp.KeyStatus = status
	}}
	svc := newSigner(t, client, "sa-signer")
	payload := claims(t)
	token := signToken(t, svc, payload)

	status = string(transport.KeyStatusDisabled)
	if got := fetchedKeyIDs(t, svc); strings.Join(got, ",") != "sa-signer/1,sa-signer/2" {
		t.Fatalf("with the key disabled FetchKeys %v, want both enabled versions", got)
	}
	verifyWithFetchedKeys(t, svc, token, payload)
	if _, err := svc.Sign(ctx, &externaljwtv1.SignJWTRequest{Claims: payload}); err == nil {
		t.Fatal("Sign with the key disabled succeeded, want a refusal")
	}

	for _, revoked := range []transport.KeyStatus{transport.KeyStatusCompromised, transport.KeyStatusPendingDeletion, transport.KeyStatusDeleted} {
		status = string(revoked)
		if got := fetchedKeyIDs(t, svc); len(got) != 0 {
			t.Fatalf("with the key %s FetchKeys %v, want none", revoked, got)
		}
	}
}

// TestFetchKeys_KeyParametersAgainstMinimums: FetchKeys publishes a
// version only while its own key parameters meet the policies' minimums:
// an RSA key below the minimum modulus or strength is withheld and one
// above is published, and an ECDSA key is held to a minimum strength by
// its curve, not by the algorithm name alone.
func TestFetchKeys_KeyParametersAgainstMinimums(t *testing.T) {
	policy := func(up cryptoagility.UsePolicy) *cryptoagility.Policy {
		up.Use = cryptoagility.UseServiceAccountToken
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	}
	rsa2048 := transport.GenerateKeyRequest{KeyType: "signing", Algorithm: "rsa", KeySize: 2048}
	rsa4096 := transport.GenerateKeyRequest{KeyType: "signing", Algorithm: "rsa", KeySize: 4096}
	p256 := transport.GenerateKeyRequest{KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-256"}
	p384 := transport.GenerateKeyRequest{KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-384"}
	for _, tc := range []struct {
		name             string
		key              transport.GenerateKeyRequest
		operator, tenant *cryptoagility.Policy
		published        bool
	}{
		{name: "2048-bit RSA key under a 3072-bit minimum modulus", key: rsa2048,
			operator: policy(cryptoagility.UsePolicy{MinRSAModulus: 3072})},
		{name: "4096-bit RSA key under a 3072-bit minimum modulus", key: rsa4096,
			operator: policy(cryptoagility.UsePolicy{MinRSAModulus: 3072}), published: true},
		{name: "2048-bit RSA key under a 128-bit minimum strength", key: rsa2048,
			tenant: policy(cryptoagility.UsePolicy{MinStrength: 128})},
		{name: "4096-bit RSA key under a 128-bit minimum strength", key: rsa4096,
			tenant: policy(cryptoagility.UsePolicy{MinStrength: 128}), published: true},
		{name: "P-256 key under a 192-bit minimum strength", key: p256,
			operator: policy(cryptoagility.UsePolicy{MinStrength: 192})},
		{name: "P-384 key under a 192-bit minimum strength", key: p384,
			operator: policy(cryptoagility.UsePolicy{MinStrength: 192}), published: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := newKeyService(t)
			req := tc.key
			req.KeyID = "sa-signer"
			generateKey(t, inner, &req)
			svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
				Client: inner, Backend: "software", KeyID: "sa-signer", MaxTokenLifetime: time.Hour,
				OperatorPolicy: tc.operator, TenantPolicy: tc.tenant,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			got := fetchedKeyIDs(t, svc)
			if tc.published && strings.Join(got, ",") != "sa-signer/1" {
				t.Fatalf("FetchKeys %v, want sa-signer/1 published", got)
			}
			if !tc.published && len(got) != 0 {
				t.Fatalf("FetchKeys %v, want the version withheld", got)
			}
		})
	}
}

func TestMetadata_LifetimeBounds(t *testing.T) {
	client := newKeyService(t)
	generateECDSA(t, client, "sa-signer", "P-256")
	for _, tc := range []struct {
		lifetime time.Duration
		ok       bool
	}{
		{lifetime: 0},
		{lifetime: -time.Hour},
		{lifetime: 10*time.Minute - time.Second},
		{lifetime: 10 * time.Minute, ok: true},
		{lifetime: 24 * time.Hour, ok: true},
		// The API server's one-year cap applies to the expiration it
		// computes for an extended token, not to the metadata: a maximum
		// above a year is announced as configured.
		{lifetime: 365 * 24 * time.Hour, ok: true},
		{lifetime: 366 * 24 * time.Hour, ok: true},
		{lifetime: 2 * 365 * 24 * time.Hour, ok: true},
		{lifetime: 10*time.Minute + 500*time.Millisecond},
	} {
		svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
			Client: client, Backend: "software", KeyID: "sa-signer", MaxTokenLifetime: tc.lifetime,
		})
		if !tc.ok {
			if !errors.Is(err, tokensigner.ErrMaxTokenLifetime) {
				t.Fatalf("lifetime %v: error %v, want ErrMaxTokenLifetime", tc.lifetime, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("lifetime %v: %v", tc.lifetime, err)
		}
		meta, err := svc.Metadata(context.Background(), &externaljwtv1.MetadataRequest{})
		if err != nil {
			t.Fatalf("Metadata: %v", err)
		}
		if got, want := meta.GetMaxTokenExpirationSeconds(), int64(tc.lifetime/time.Second); got != want {
			t.Fatalf("max token expiration %d s, want %d", got, want)
		}
	}
}

func TestNew_UnsupportedAlgorithmRefused(t *testing.T) {
	ctx := context.Background()
	client := newKeyService(t)
	generateKey(t, client, &transport.GenerateKeyRequest{KeyID: "ed", KeyType: "signing", Algorithm: "ed25519"})
	_, err := tokensigner.New(ctx, &tokensigner.Config{Client: client, Backend: "software", KeyID: "ed", MaxTokenLifetime: time.Hour})
	if !errors.Is(err, tokensigner.ErrAlgorithmUnsupported) {
		t.Fatalf("Ed25519 key: error %v, want ErrAlgorithmUnsupported", err)
	}

	for name, cfg := range map[string]*tokensigner.Config{
		"nil config": nil,
		"no client":  {KeyID: "ed", MaxTokenLifetime: time.Hour},
		"no key":     {Client: client, MaxTokenLifetime: time.Hour},
	} {
		if _, err := tokensigner.New(ctx, cfg); err == nil {
			t.Fatalf("%s: New accepted it", name)
		}
	}
	if _, err := tokensigner.New(ctx, &tokensigner.Config{Client: client, Backend: "software", KeyID: "absent", MaxTokenLifetime: time.Hour}); err == nil {
		t.Fatal("New accepted a key the service does not hold")
	}
}

// pssLister reports every version of the key as bound to RSA-PSS, as a cloud
// KMS RSASSA_PSS key's listing does.
type pssLister struct {
	transport.Client
}

func (p pssLister) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := p.Client.ListKeyVersions(ctx, req)
	if err != nil {
		return nil, err
	}
	for i := range resp.Versions {
		resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
	}
	return resp, nil
}

// TestNew_RSAPSSKeyRefused is the #3260 regression: an RSA key bound to PSS
// signs PS256, which the API server does not accept, so the signer refuses
// it at startup instead of publishing it as RS256.
func TestNew_RSAPSSKeyRefused(t *testing.T) {
	ctx := context.Background()
	client := newKeyService(t)
	generateKey(t, client, &transport.GenerateKeyRequest{KeyID: "pss", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	_, err := tokensigner.New(ctx, &tokensigner.Config{Client: pssLister{client}, Backend: "software", KeyID: "pss", MaxTokenLifetime: time.Hour})
	if !errors.Is(err, tokensigner.ErrAlgorithmUnsupported) {
		t.Fatalf("RSA-PSS key: error %v, want ErrAlgorithmUnsupported", err)
	}
}

// editLister edits each version listing with edit, when set.
type editLister struct {
	transport.Client
	edit func(*transport.ListKeyVersionsResponse)
}

func (e *editLister) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := e.Client.ListKeyVersions(ctx, req)
	if err == nil && e.edit != nil {
		e.edit(resp)
	}
	return resp, err
}

// TestNew_HistoricalPSSVersionAccepted pins that the signing restriction
// applies to the current version only (#3375): an older enabled RSA version
// bound to PSS signs no token, so the signer starts, signs RS256 with the
// current version and publishes both public keys.
func TestNew_HistoricalPSSVersionAccepted(t *testing.T) {
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	rotateKey(t, inner, "rsa")
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
			}
		}
	}}
	svc := newSigner(t, client, "rsa")
	payload := claims(t)
	token := signToken(t, svc, payload)
	if kid := verifyWithFetchedKeys(t, svc, token, payload); kid != "rsa/2" {
		t.Fatalf("kid %q, want rsa/2", kid)
	}
	if got := fetchedKeyIDs(t, svc); strings.Join(got, ",") != "rsa/1,rsa/2" {
		t.Fatalf("FetchKeys %v, want both versions", got)
	}
}

// TestFetchKeys_UnsupportedKeyTypeRefused pins that FetchKeys checks the
// public-key type of every version on every read, after startup too (#3375):
// a version whose key the API server cannot verify with fails the read.
func TestFetchKeys_UnsupportedKeyTypeRefused(t *testing.T) {
	inner := newKeyService(t)
	generateECDSA(t, inner, "sa-signer", "P-256")
	rotateKey(t, inner, "sa-signer")
	client := &editLister{Client: inner}
	svc := newSigner(t, client, "sa-signer")
	if got := fetchedKeyIDs(t, svc); len(got) != 2 {
		t.Fatalf("FetchKeys %v, want two versions", got)
	}

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	client.edit = func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].PublicKeyPEM = edPEM
			}
		}
	}
	_, err = svc.FetchKeys(context.Background(), &externaljwtv1.FetchKeysRequest{})
	if !errors.Is(err, tokensigner.ErrAlgorithmUnsupported) || status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("FetchKeys with an Ed25519 version: error %v (code %v), want ErrAlgorithmUnsupported FailedPrecondition", err, status.Code(err))
	}
}
