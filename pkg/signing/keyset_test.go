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

package signing_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newKeySetService is a real in-process key service over a software
// backend, reached through the embedded transport: the verbs the key set
// reads are the ones every caller uses.
func newKeySetService(t *testing.T) transport.Client {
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
	svc, err := xkms.NewService(&xkms.ServiceConfig{Backends: map[string]xkms.Backend{"software": backend}})
	if err != nil {
		t.Fatal(err)
	}
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatal(err)
	}
	svc.SetKeyVersionStore(versions)
	policies, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatal(err)
	}
	svc.SetKeyPolicyStore(policies)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})
	client, err := embedded.New(svc)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func generateKey(t *testing.T, client transport.Client, keyID, curve string) {
	t.Helper()
	_, err := client.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		KeyID: keyID, Backend: "software", KeyType: "ECDSA", Algorithm: "ECDSA", Curve: curve,
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
}

func rotateKey(t *testing.T, client transport.Client, keyID string) {
	t.Helper()
	if _, err := client.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: keyID}); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
}

func keyIDs(set *signing.PublicKeySet) []string {
	ids := make([]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		ids = append(ids, k.KeyID)
	}
	return ids
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestKeySet_EnabledVersionsOnly(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	generateKey(t, client, "sa-signer", "P-256")
	rotateKey(t, client, "sa-signer")
	rotateKey(t, client, "sa-signer")

	set, err := signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet: %v", err)
	}
	if got, want := keyIDs(set), []string{"sa-signer/1", "sa-signer/2", "sa-signer/3"}; !equalStrings(got, want) {
		t.Fatalf("key set %v, want %v", got, want)
	}

	if _, err := client.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "sa-signer", Version: 2}); err != nil {
		t.Fatalf("DisableKeyVersion: %v", err)
	}
	set, err = signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet after disable: %v", err)
	}
	if got, want := keyIDs(set), []string{"sa-signer/1", "sa-signer/3"}; !equalStrings(got, want) {
		t.Fatalf("a disabled version must leave the set: got %v, want %v", got, want)
	}

	if _, err := client.EnableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "sa-signer", Version: 2}); err != nil {
		t.Fatalf("EnableKeyVersion: %v", err)
	}
	set, err = signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet after enable: %v", err)
	}
	if got := keyIDs(set); len(got) != 3 {
		t.Fatalf("an enabled version returns to the set: got %v", got)
	}
	for _, k := range set.Keys {
		if k.Algorithm != "ES256" {
			t.Fatalf("%s: algorithm %q, want ES256", k.KeyID, k.Algorithm)
		}
		if _, ok := k.PublicKey.(*ecdsa.PublicKey); !ok {
			t.Fatalf("%s: public key %T, want *ecdsa.PublicKey", k.KeyID, k.PublicKey)
		}
	}
}

func TestKeySet_AfterRotation(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	generateKey(t, client, "sa-signer", "P-384")

	before, err := signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet: %v", err)
	}
	if got, want := keyIDs(before), []string{"sa-signer/1"}; !equalStrings(got, want) {
		t.Fatalf("key set %v, want %v", got, want)
	}

	rotateKey(t, client, "sa-signer")
	after, err := signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet after rotation: %v", err)
	}
	if got, want := keyIDs(after), []string{"sa-signer/1", "sa-signer/2"}; !equalStrings(got, want) {
		t.Fatalf("a rotation adds one version: got %v, want %v", got, want)
	}
	if after.Current != "sa-signer/2" {
		t.Fatalf("current %q, want sa-signer/2", after.Current)
	}
	old, ok := before.Keys[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !old.Equal(after.Keys[0].PublicKey) {
		t.Fatal("the previous version keeps its public key after a rotation")
	}
	if old.Equal(after.Keys[1].PublicKey) {
		t.Fatal("the new version has a new public key")
	}
	for _, k := range after.Keys {
		if k.Algorithm != "ES384" {
			t.Fatalf("%s: algorithm %q, want ES384", k.KeyID, k.Algorithm)
		}
	}

	// The published key of the version Sign used, under its advertised
	// algorithm (ES384: ECDSA P-384 over SHA-384), verifies what Sign
	// returns.
	digest := sha512.Sum384([]byte("claims"))
	signed, err := client.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "sa-signer", Data: digest[:], Hash: "SHA-384", DataIsDigest: true})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var used *signing.PublishedKey
	for i := range after.Keys {
		if after.Keys[i].Version == signed.KeyVersion {
			used = &after.Keys[i]
		}
	}
	if used == nil || used.KeyID != after.Current {
		t.Fatalf("Sign used version %d, not the published current %q", signed.KeyVersion, after.Current)
	}
	if used.Algorithm != "ES384" {
		t.Fatalf("signing version advertised as %q, want ES384", used.Algorithm)
	}
	if !ecdsa.VerifyASN1(used.PublicKey.(*ecdsa.PublicKey), digest[:], signed.Signature) {
		t.Fatal("the signing version's published key does not verify the service's SHA-384 signature")
	}
}

func TestKeySet_RevokedKeyPublishesNoVersion(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	generateKey(t, client, "sa-signer", "P-256")
	rotateKey(t, client, "sa-signer")

	before, err := signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet: %v", err)
	}
	if len(before.Keys) != 2 {
		t.Fatalf("key set %v, want two versions", keyIDs(before))
	}

	if _, err := client.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: "software", KeyID: "sa-signer", Reason: "compromised"}); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	// A verifier refreshing its set after the revocation trusts no version
	// of the key, though each version's own record is still enabled.
	after, err := signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet after revocation: %v", err)
	}
	if len(after.Keys) != 0 || after.Current != "" {
		t.Fatalf("a revoked key publishes %v (current %q), want none", keyIDs(after), after.Current)
	}
	jwks, err := after.JWKS()
	if err != nil || len(jwks.Keys) != 0 {
		t.Fatalf("JWKS of a revoked key %+v, err %v; want an empty set", jwks, err)
	}

	// A listing that does not report the key's status is refused, never
	// taken as an enabled key.
	if _, err := signing.KeySet(ctx, statusStripper{client}, "software", "sa-signer"); !errors.Is(err, signing.ErrKeyStatusMissing) {
		t.Fatalf("err %v, want ErrKeyStatusMissing", err)
	}
}

// statusStripper drops the key status from the listing.
type statusStripper struct {
	signing.KeyVersionLister
}

func (p statusStripper) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := p.KeyVersionLister.ListKeyVersions(ctx, req)
	if err != nil {
		return nil, err
	}
	resp.KeyStatus = ""
	return resp, nil
}

// schemeSetter records a fixed signing scheme on every version of the
// listing, as a backend whose keys fix their scheme (TPM2, cloud KMS) lists
// it.
type schemeSetter struct {
	signing.KeyVersionLister
	scheme string
}

func (p schemeSetter) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := p.KeyVersionLister.ListKeyVersions(ctx, req)
	if err != nil {
		return nil, err
	}
	for i := range resp.Versions {
		resp.Versions[i].SignatureAlgorithm = p.scheme
	}
	return resp, nil
}

func TestKeySet_AlgorithmFollowsTheRecordedScheme(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	for _, k := range []struct{ id, algorithm string }{{"rsa", "rsa"}, {"ec", "ecdsa"}, {"ed", "ed25519"}} {
		if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{
			KeyID: k.id, Backend: "software", KeyType: "signing", Algorithm: k.algorithm, KeySize: 2048,
		}); err != nil {
			t.Fatalf("GenerateKey %s: %v", k.id, err)
		}
	}
	for _, tc := range []struct {
		key, scheme, want string
	}{
		{key: "rsa", scheme: "SHA384-RSA-PSS", want: "PS384"},
		{key: "rsa", scheme: "SHA256-RSA-PSS", want: "PS256"},
		{key: "rsa", scheme: "SHA512-RSA", want: "RS512"},
		{key: "rsa", scheme: "SHA256-RSA", want: "RS256"},
		{key: "ec", scheme: "ECDSA-SHA256", want: "ES256"},
		{key: "ed", scheme: "Ed25519", want: "EdDSA"},
		// A scheme with no JOSE name, or one the key cannot sign with, is
		// refused rather than published under another name.
		{key: "rsa", scheme: "SHA1-RSA"},
		{key: "rsa", scheme: "ECDSA-SHA256"},
		{key: "ec", scheme: "ECDSA-SHA384"},
		{key: "ec", scheme: "SHA256-RSA"},
		{key: "ed", scheme: "ECDSA-SHA256"},
		// A backend that cannot use the key's fixed scheme reports it as
		// unsupported, which is refused, never treated as "no scheme".
		{key: "rsa", scheme: string(types.SigUnsupported)},
	} {
		t.Run(tc.key+"/"+tc.scheme, func(t *testing.T) {
			set, err := signing.KeySet(ctx, schemeSetter{client, tc.scheme}, "software", tc.key)
			if tc.want == "" {
				if !errors.Is(err, signing.ErrKeyAlgorithmUnsupported) {
					t.Fatalf("err %v, want ErrKeyAlgorithmUnsupported", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("KeySet: %v", err)
			}
			if len(set.Keys) != 1 || set.Keys[0].Algorithm != tc.want {
				t.Fatalf("key set %+v, want one %s key", set.Keys, tc.want)
			}
		})
	}
}

func TestKeySet_AlgorithmOfEachKeyType(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	for _, tc := range []struct {
		keyID, algorithm string
		size             int
		want             string
	}{
		{keyID: "rsa", algorithm: "rsa", size: 2048, want: "RS256"},
		{keyID: "ed", algorithm: "ed25519", want: "EdDSA"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{
				KeyID: tc.keyID, Backend: "software", KeyType: "signing", Algorithm: tc.algorithm, KeySize: tc.size,
			}); err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			set, err := signing.KeySet(ctx, client, "software", tc.keyID)
			if err != nil {
				t.Fatalf("KeySet: %v", err)
			}
			if len(set.Keys) != 1 || set.Keys[0].Algorithm != tc.want {
				t.Fatalf("key set %+v, want one %s key", set.Keys, tc.want)
			}
			jwks, err := set.JWKS()
			if err != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Alg != tc.want {
				t.Fatalf("JWKS %+v, err %v", jwks, err)
			}
		})
	}
}

// pemStripper drops the public key of one version from the listing, as a
// backend that cannot read it would.
type pemStripper struct {
	signing.KeyVersionLister
	version uint32
}

func (p pemStripper) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := p.KeyVersionLister.ListKeyVersions(ctx, req)
	if err != nil {
		return nil, err
	}
	for i := range resp.Versions {
		if resp.Versions[i].Version == p.version {
			resp.Versions[i].PublicKeyPEM = ""
		}
	}
	return resp, nil
}

func TestKeySet_MissingPublicKeyFails(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)

	t.Run("version without public key", func(t *testing.T) {
		generateKey(t, client, "sa-signer", "P-256")
		rotateKey(t, client, "sa-signer")
		_, err := signing.KeySet(ctx, pemStripper{KeyVersionLister: client, version: 1}, "software", "sa-signer")
		if !errors.Is(err, signing.ErrPublicKeyMissing) {
			t.Fatalf("err %v, want ErrPublicKeyMissing", err)
		}
		var verr *signing.KeyVersionError
		if !errors.As(err, &verr) || verr.Version != 1 || verr.KeyID != "sa-signer" {
			t.Fatalf("err %v does not name version 1 of sa-signer", err)
		}
	})

	t.Run("symmetric key", func(t *testing.T) {
		if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{
			KeyID: "aes", Backend: "software", KeyType: "Symmetric", Algorithm: "Symmetric", KeySize: 256,
		}); err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if _, err := signing.KeySet(ctx, client, "software", "aes"); !errors.Is(err, signing.ErrPublicKeyMissing) {
			t.Fatalf("err %v, want ErrPublicKeyMissing", err)
		}
	})

	t.Run("unknown key", func(t *testing.T) {
		if _, err := signing.KeySet(ctx, client, "software", "absent"); err == nil {
			t.Fatal("KeySet of a key that does not exist must fail")
		}
	})

	t.Run("arguments", func(t *testing.T) {
		if _, err := signing.KeySet(ctx, nil, "software", "sa-signer"); !errors.Is(err, signing.ErrKeyVersionListerRequired) {
			t.Fatalf("nil lister: err %v", err)
		}
		if _, err := signing.KeySet(ctx, client, "software", ""); !errors.Is(err, signing.ErrKeyIDRequired) {
			t.Fatalf("empty key: err %v", err)
		}
	})
}

// pemReplacer publishes a fixed public key for every version.
type pemReplacer struct {
	signing.KeyVersionLister
	pem string
}

func (p pemReplacer) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := p.KeyVersionLister.ListKeyVersions(ctx, req)
	if err != nil {
		return nil, err
	}
	for i := range resp.Versions {
		resp.Versions[i].PublicKeyPEM = p.pem
	}
	return resp, nil
}

func TestKeySet_UnreadablePublicKeyFails(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	generateKey(t, client, "sa-signer", "P-256")

	for name, text := range map[string]string{
		"not PEM":  "not a key",
		"not PKIX": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := signing.KeySet(ctx, pemReplacer{KeyVersionLister: client, pem: text}, "software", "sa-signer")
			if !errors.Is(err, signing.ErrPublicKeyUnreadable) {
				t.Fatalf("err %v, want ErrPublicKeyUnreadable", err)
			}
		})
	}
}

// TestKeySet_AlgorithmFollowsTheSignatureScheme is the #3260 regression: an
// RSA key bound to PSS publishes as PS256, never RS256, and a scheme that
// does not fit the key, or has no JOSE name, fails the set.
func TestKeySet_AlgorithmFollowsTheSignatureScheme(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "rsa", Backend: "software", KeyType: "signing", Algorithm: "rsa", KeySize: 2048,
	}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	generateKey(t, client, "ec384", "P-384")

	for _, tc := range []struct {
		key, scheme, want string
		err               error
	}{
		{key: "rsa", scheme: "SHA256-RSA-PSS", want: "PS256"},
		{key: "rsa", scheme: "SHA512-RSA-PSS", want: "PS512"},
		{key: "rsa", scheme: "SHA256-RSA", want: "RS256"},
		{key: "rsa", scheme: "SHA384-RSA", want: "RS384"},
		{key: "ec384", scheme: "ECDSA-SHA384", want: "ES384"},
		// JOSE binds each ES* name to one curve, so a P-384 key bound to
		// ECDSA-SHA256 has no JOSE name it signs under.
		{key: "ec384", scheme: "ECDSA-SHA256", err: signing.ErrSignatureSchemeMismatch},
		{key: "ec384", scheme: "SHA256-RSA-PSS", err: signing.ErrSignatureSchemeMismatch},
		{key: "rsa", scheme: "ECDSA-SHA256", err: signing.ErrSignatureSchemeMismatch},
		{key: "rsa", scheme: "Ed25519", err: signing.ErrSignatureSchemeMismatch},
		{key: "rsa", scheme: "SHA1-RSA", err: signing.ErrKeyAlgorithmUnsupported},
		{key: "rsa", scheme: "bogus", err: signing.ErrKeyAlgorithmUnsupported},
	} {
		t.Run(tc.key+" "+tc.scheme, func(t *testing.T) {
			set, err := signing.KeySet(ctx, schemeSetter{KeyVersionLister: client, scheme: tc.scheme}, "software", tc.key)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("err %v, want %v", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("KeySet: %v", err)
			}
			if len(set.Keys) != 1 || set.Keys[0].Algorithm != tc.want {
				t.Fatalf("key set %+v, want one %s key", set.Keys, tc.want)
			}
		})
	}
}

func TestKeySet_JWKSRoundTrip(t *testing.T) {
	ctx := context.Background()
	client := newKeySetService(t)
	generateKey(t, client, "sa-signer", "P-521")
	rotateKey(t, client, "sa-signer")

	set, err := signing.KeySet(ctx, client, "software", "sa-signer")
	if err != nil {
		t.Fatalf("KeySet: %v", err)
	}
	jwks, err := set.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	data, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed signing.JWKS
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(parsed.Keys) != len(set.Keys) {
		t.Fatalf("%d JWKs, want %d", len(parsed.Keys), len(set.Keys))
	}
	for i, k := range parsed.Keys {
		want := set.Keys[i]
		if k.Kid != want.KeyID || k.Alg != "ES512" || k.Use != "sig" || k.IsPrivate() {
			t.Fatalf("JWK %d: kid %q alg %q use %q private %v", i, k.Kid, k.Alg, k.Use, k.IsPrivate())
		}
		pub, err := k.ToPublicKey()
		if err != nil {
			t.Fatalf("JWK %d: %v", i, err)
		}
		if !pub.(*ecdsa.PublicKey).Equal(want.PublicKey) {
			t.Fatalf("JWK %d does not carry version %d's public key", i, want.Version)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil || len(der) == 0 {
			t.Fatalf("JWK %d: public key does not marshal: %v", i, err)
		}
	}
}
