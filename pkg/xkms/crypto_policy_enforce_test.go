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
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The enforcement tests (#3211 slice 4) run the key verbs on the real
// software backend under an operator or tenant crypto policy: a name
// outside the policy is refused, a retired name verifies until its date
// and then fails with ErrAlgorithmRetired.

// policyEnforcer is a software-backed service with a crypto policy store, and
// the revisions of the policies it has written.
type policyEnforcer struct {
	svc       *XKMSService
	store     *policystore.Store
	revisions map[string]uint64
}

func newPolicyEnforcer(t *testing.T) *policyEnforcer {
	t.Helper()
	svc := setupDeriveService(t)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	return &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}
}

// operator writes the operator policy of one use.
func (e *policyEnforcer) operator(t *testing.T, use cryptoagility.Use, allowed []string, retired ...transport.CryptoPolicyRetirement) {
	t.Helper()
	e.put(t, systemCtx(), transport.CryptoPolicyScopeOperator, use, allowed, retired)
}

// tenant writes the policy of one use for the tenant of ctx.
func (e *policyEnforcer) tenant(t *testing.T, ctx context.Context, use cryptoagility.Use, allowed []string) {
	t.Helper()
	e.put(t, ctx, transport.CryptoPolicyScopeTenant, use, allowed, nil)
}

func (e *policyEnforcer) put(t *testing.T, ctx context.Context, scope string, use cryptoagility.Use, allowed []string, retired []transport.CryptoPolicyRetirement) {
	t.Helper()
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(use), Allowed: allowed, Retired: retired}}}
	if scope == transport.CryptoPolicyScopeOperator {
		// The operator policy is written to the store itself: these tests
		// retire names the service's own sealing key depends on, which
		// CryptoPolicySet's lockout guard (tested on its own) refuses.
		policy, err := cryptoPolicyFromTransport(doc)
		require.NoError(t, err)
		rec, err := e.store.PutOperator(ctx, e.revisions[scope], policy)
		require.NoError(t, err)
		e.svc.cryptoPolicyCache.clear()
		e.revisions[scope] = rec.Revision
		return
	}
	rec, err := setCryptoPolicy(ctx, e.svc, scope, e.revisions[scope], doc)
	require.NoError(t, err)
	e.revisions[scope] = rec.Revision
}

// retire retires name with a grace period ending at until.
func peRetire(name string, until time.Time) transport.CryptoPolicyRetirement {
	return transport.CryptoPolicyRetirement{Name: name, VerifyUntil: until}
}

func peInGrace() time.Time   { return time.Now().Add(time.Hour) }
func pePastGrace() time.Time { return time.Now().Add(-time.Hour) }

// --- key-service-signature: Sign and Verify ---

func TestEnforce_SignRefusedOutsidePolicy(t *testing.T) {
	e := newPolicyEnforcer(t)
	_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
	})
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA384)})

	_, err = e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-256"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	_, err = e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-384"})
	require.NoError(t, err, "a name inside the policy signs")
}

// TestKeyVerbs_JudgedUnderTheirOwnUse: Sign, Verify, GenerateKey and
// RotateKey follow the key-service-signature policy. The same policy on
// signed-document, which covers DSSE documents only, changes nothing for
// them.
func TestKeyVerbs_JudgedUnderTheirOwnUse(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	sig := sign(t, e.svc, "signer", []byte("d"))
	onlyEd25519 := []string{string(types.SigEd25519)}

	verbs := []struct {
		name string
		call func(newKeyID string) error
	}{
		{"Sign", func(string) error {
			_, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-256"})
			return err
		}},
		{"Verify", func(string) error {
			resp, err := verify(e.svc, "signer", []byte("d"), sig.Signature, 0)
			if err == nil {
				assert.True(t, resp.Valid)
			}
			return err
		}},
		{"GenerateKey", func(id string) error {
			_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
				Backend: "software", KeyID: id, KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP256),
			})
			return err
		}},
		{"RotateKey", func(string) error {
			_, err := e.svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "signer"})
			return err
		}},
	}

	e.operator(t, cryptoagility.UseSignedDocument, onlyEd25519)
	for _, v := range verbs {
		require.NoError(t, v.call("under-signed-document"), "%s under a signed-document policy", v.name)
	}
	e.operator(t, cryptoagility.UseKeyServiceSignature, onlyEd25519)
	for _, v := range verbs {
		require.ErrorIs(t, v.call("under-key-service-signature"), cryptoagility.ErrNoAllowedAlgorithm, "%s under a key-service-signature policy", v.name)
	}
}

func TestEnforce_VerifyRefusedOutsidePolicy(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ed25519", 0)
	sig := sign(t, e.svc, "signer", []byte("d"))
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA384)})

	_, err := verify(e.svc, "signer", []byte("d"), sig.Signature, 0)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

// swappedKeyBackend returns another key's private key from GetKey, while
// its Signer still returns the listed key's.
type swappedKeyBackend struct {
	Backend
	other *types.KeyAttributes
}

func (b swappedKeyBackend) GetKey(ctx context.Context, _ *types.KeyAttributes) (crypto.PrivateKey, error) {
	return b.Backend.GetKey(ctx, b.other)
}

// TestEnforce_VerifyJudgesTheKeyItVerifiesWith: Verify judges the public key
// it verifies with, so a backend whose key differs from its signer's cannot
// verify under a scheme the policy never judged.
func TestEnforce_VerifyJudgesTheKeyItVerifiesWith(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "listed", "ecdsa", 0)
	genKey(t, e.svc, "", "actual", "rsa", 2048)
	sig := sign(t, e.svc, "actual", []byte("d"))
	actual, err := e.svc.resolveKeyIn(ctxFor(""), "software", "actual")
	require.NoError(t, err)
	e.svc.backends["software"] = swappedKeyBackend{Backend: e.svc.backends["software"], other: actual.representative()}
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})

	_, err = verify(e.svc, "listed", []byte("d"), sig.Signature, 0)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func TestEnforce_SignatureVerifiesInsideGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	sig := sign(t, e.svc, "signer", []byte("d"))
	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(string(types.SigECDSAWithSHA256), peInGrace()))

	_, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-256"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a retired name is out of new use")

	resp, err := verify(e.svc, "signer", []byte("d"), sig.Signature, 0)
	require.NoError(t, err)
	assert.True(t, resp.Valid, "a retired name verifies until its date")
}

func TestEnforce_SignatureRetiredAfterGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	sig := sign(t, e.svc, "signer", []byte("d"))
	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(string(types.SigECDSAWithSHA256), pePastGrace()))

	_, err := verify(e.svc, "signer", []byte("d"), sig.Signature, 0)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
}

func TestEnforce_SignatureRetiredWithNoGraceDate(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ed25519", 0)
	sig := sign(t, e.svc, "signer", []byte("d"))
	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(string(types.SigEd25519), time.Time{}))

	_, err := verify(e.svc, "signer", []byte("d"), sig.Signature, 0)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired, "with no grace date verification stops with use")
}

// TestEnforce_FailedPolicyStoreRefuses: a service whose configured policy
// store failed to build refuses the key verbs a policy would judge; one
// with no store wired at all signs unlimited.
func TestEnforce_FailedPolicyStoreRefuses(t *testing.T) {
	svc := setupDeriveService(t)
	genKey(t, svc, "", "signer", "ed25519", 0)
	sign(t, svc, "signer", []byte("d"))

	svc.SetCryptoPolicyStoreFailed(errors.New("cryptopolicy database: open failed"))
	_, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d")})
	require.ErrorIs(t, err, ErrNotConfigured)
	assert.Contains(t, err.Error(), "open failed")
	_, err = svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{Backend: "software", KeyID: "ed2", KeyType: "signing", Algorithm: "ed25519"})
	require.ErrorIs(t, err, ErrNotConfigured)

	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	sign(t, svc, "signer", []byte("d"))
}

// TestEnforce_ConcurrentStoreFailureIsNoEmptyPolicy: a policy read that a
// store failure or recovery overtakes answers the operator policy or the
// fault, never "no store was configured", which limits nothing.
func TestEnforce_ConcurrentStoreFailureIsNoEmptyPolicy(t *testing.T) {
	ctx := context.Background()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	_, err = store.PutOperator(ctx, 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseKeyServiceSignature, Allowed: []cryptoagility.Name{cryptoagility.Name(types.SigEd25519)},
	}}})
	require.NoError(t, err)
	svc := setupDeriveService(t)
	svc.SetCryptoPolicyStore(store)

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				svc.SetCryptoPolicyStoreFailed(errors.New("disk gone"))
				svc.SetCryptoPolicyStore(store)
			}
		}
	}()
	var unrestricted atomic.Int64
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for range 50000 {
				operator, _, err := svc.enforcedCryptoPolicies(ctx)
				if err == nil && operator == nil {
					unrestricted.Add(1)
				}
			}
		})
	}
	readers.Wait()
	close(stop)
	<-stopped
	assert.Zero(t, unrestricted.Load(), "reads that saw no policy store")

	// The loop above always ends on SetCryptoPolicyStore, so with it stopped
	// a read must return the policy: none of the failures it raced sticks.
	operator, _, err := svc.enforcedCryptoPolicies(ctx)
	require.NoError(t, err)
	require.NotNil(t, operator)
	require.Len(t, operator.Uses, 1)
	assert.Equal(t, cryptoagility.UseKeyServiceSignature, operator.Uses[0].Use)
}

// peMLDSA returns a policy enforcer whose service also has a quantum
// backend, with an ML-DSA-65 signing key "pq" and its signature over "d".
func peMLDSA(t *testing.T) (*policyEnforcer, []byte) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)
	backends := map[string]Backend{}
	providers := map[BackendType]types.KeyProvider{}
	for name, cfg := range map[BackendType]map[string]interface{}{
		BackendSoftware: {"key_dir": "memory"},
		BackendQuantum:  {},
	} {
		factory, ok := GetBackendFactory(name)
		require.True(t, ok, name)
		provider, err := factory(cfg)
		require.NoError(t, err)
		providers[name] = provider
		b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
		require.NoError(t, err)
		backends[string(name)] = b
	}
	require.NoError(t, Initialize(&ServiceConfig{KeyUseAudit: audittest.Discard{}, Backends: backends, DefaultBackend: string(BackendSoftware)}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	e := &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}

	// The service's GenerateKey names no ML-DSA algorithm, so the key is
	// created on the quantum provider itself.
	_, err = providers[BackendQuantum].GenerateKey(context.Background(), &types.KeyAttributes{
		CN: "pq", KeyType: types.KeyTypeSigning, StoreType: types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	})
	require.NoError(t, err)
	sig, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: []byte("d")})
	require.NoError(t, err)
	return e, sig.Signature
}

func peVerifyMLDSA(svc *XKMSService, sig []byte) (*transport.VerifyResponse, error) {
	return svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "quantum", KeyID: "pq", Data: []byte("d"), Signature: sig})
}

// TestEnforce_MLDSAVerifies: an ML-DSA signature verifies when its name is
// allowed and while it is retired inside grace, and fails with
// ErrAlgorithmRetired after it.
func TestEnforce_MLDSAVerifies(t *testing.T) {
	mldsa65 := string(types.QuantumAlgorithmMLDSA65)
	t.Run("allowed", func(t *testing.T) {
		e, sig := peMLDSA(t)
		e.operator(t, cryptoagility.UseKeyServiceSignature, []string{mldsa65})
		resp, err := peVerifyMLDSA(e.svc, sig)
		require.NoError(t, err)
		assert.True(t, resp.Valid)
		tampered := append([]byte(nil), sig...)
		tampered[0] ^= 1
		resp, err = peVerifyMLDSA(e.svc, tampered)
		require.NoError(t, err)
		assert.False(t, resp.Valid, "a changed signature does not verify")
	})
	t.Run("in grace", func(t *testing.T) {
		e, sig := peMLDSA(t)
		e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(mldsa65, peInGrace()))
		_, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: []byte("d")})
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		resp, err := peVerifyMLDSA(e.svc, sig)
		require.NoError(t, err)
		assert.True(t, resp.Valid)
	})
	t.Run("past grace", func(t *testing.T) {
		e, sig := peMLDSA(t)
		e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(mldsa65, pePastGrace()))
		_, err := peVerifyMLDSA(e.svc, sig)
		require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
	})
}

// handleSigner is a signer whose public half is an opaque handle, as a
// PKCS#11 token's ML-DSA key is.
type handleSigner struct{ crypto.Signer }

type handlePublicKey struct{}

func (handleSigner) Public() crypto.PublicKey { return handlePublicKey{} }

// opaqueProvider checks a signature itself, with the key the wrapped
// backend holds, as a PKCS#11 token does: a signature it finds wrong is a
// rejection (backend.RejectSignature), and fault, when set, is a device
// fault that keeps the check from completing.
type opaqueProvider struct {
	types.KeyProvider
	keys  Backend
	fault error
}

func (p opaqueProvider) Verify(attrs *types.KeyAttributes, digest, signature []byte) error {
	if p.fault != nil {
		return p.fault
	}
	key, err := p.keys.GetKey(context.Background(), attrs)
	if err != nil {
		return err
	}
	mpk, err := key.(crypto.Signer).Public().(mldsaPublicKey).MLDSA()
	if err != nil {
		return err
	}
	if err := mldsa.Verify(mpk, digest, signature, nil); err != nil {
		return backend.RejectSignature(err)
	}
	return nil
}

type opaqueBackend struct {
	Backend
	fault error
}

func (b opaqueBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := b.Backend.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return handleSigner{key.(crypto.Signer)}, nil
}

func (b opaqueBackend) KeyProvider() types.KeyProvider {
	return opaqueProvider{KeyProvider: b.Backend.KeyProvider(), keys: b.Backend, fault: b.fault}
}

// TestEnforce_OpaqueMLDSAKeyVerifiesThroughItsBackend: an ML-DSA key whose
// public half is an opaque handle verifies through its backend's verifier.
func TestEnforce_OpaqueMLDSAKeyVerifiesThroughItsBackend(t *testing.T) {
	e, sig := peMLDSA(t)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.QuantumAlgorithmMLDSA65)})
	e.svc.backends["quantum"] = opaqueBackend{Backend: e.svc.backends["quantum"]}
	resp, err := peVerifyMLDSA(e.svc, sig)
	require.NoError(t, err)
	assert.True(t, resp.Valid)
	tampered := append([]byte(nil), sig...)
	tampered[0] ^= 1
	resp, err = peVerifyMLDSA(e.svc, tampered)
	require.NoError(t, err)
	assert.False(t, resp.Valid, "a changed signature does not verify")
}

// TestEnforce_OpaqueKeyVerifierFaultIsAnError: a backend verifier fault
// that kept the check from completing (a device or session error) is an
// error, never a Valid=false verdict on a signature nobody checked.
func TestEnforce_OpaqueKeyVerifierFaultIsAnError(t *testing.T) {
	e, sig := peMLDSA(t)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.QuantumAlgorithmMLDSA65)})
	fault := errors.New("pkcs11: CKR_DEVICE_ERROR")
	e.svc.backends["quantum"] = opaqueBackend{Backend: e.svc.backends["quantum"], fault: fault}
	resp, err := peVerifyMLDSA(e.svc, sig)
	require.ErrorIs(t, err, ErrVerificationFailed, "a fault is not a verdict: %+v", resp)
	require.ErrorIs(t, err, fault)
	assert.Nil(t, resp)
}

// --- stored-secret: Encrypt and Decrypt ---

func peEncrypt(svc *XKMSService, keyID string) (*transport.EncryptResponse, error) {
	return svc.Encrypt(context.Background(), &transport.EncryptRequest{Backend: "software", KeyID: keyID, Plaintext: []byte("secret")})
}

func peDecrypt(svc *XKMSService, keyID string, enc *transport.EncryptResponse) (*transport.DecryptResponse, error) {
	return svc.Decrypt(context.Background(), &transport.DecryptRequest{
		Backend: "software", KeyID: keyID, Ciphertext: enc.Ciphertext, Nonce: enc.Nonce, Tag: enc.Tag, GCMNonceMode: enc.GCMNonceMode,
	})
}

func TestEnforce_EncryptRefusedOutsidePolicy(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "aead", "aes-256-gcm", 0)
	e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADChaCha20Poly1305)})

	_, err := peEncrypt(e.svc, "aead")
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	_, err = e.svc.Encrypt(context.Background(), &transport.EncryptRequest{
		Backend: "software", KeyID: "aead", Plaintext: []byte("block cipher text"), Mode: "cbc-pad",
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "an unauthenticated mode is outside a stored-secret policy")
}

func TestEnforce_DecryptRefusedOutsidePolicy(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "aead", "aes-256-gcm", 0)
	enc, err := peEncrypt(e.svc, "aead")
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADChaCha20Poly1305)})

	_, err = peDecrypt(e.svc, "aead", enc)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func TestEnforce_CiphertextDecryptsInsideGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "aead", "aes-256-gcm", 0)
	enc, err := peEncrypt(e.svc, "aead")
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseStoredSecret, nil, peRetire(string(types.AEADAES256GCM), peInGrace()))

	_, err = peEncrypt(e.svc, "aead")
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a retired name is out of new use")

	dec, err := peDecrypt(e.svc, "aead", enc)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), dec.Plaintext)
}

func TestEnforce_CiphertextRetiredAfterGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "aead", "aes-256-gcm", 0)
	enc, err := peEncrypt(e.svc, "aead")
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseStoredSecret, nil, peRetire(string(types.AEADAES256GCM), pePastGrace()))

	_, err = peDecrypt(e.svc, "aead", enc)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
}

// peMetered returns a policy enforcer over keyManagementService, so a key's
// uses are counted.
func peMetered(t *testing.T) *policyEnforcer {
	t.Helper()
	svc := keyManagementService(t)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	return &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}
}

func peSafetyOperations(t *testing.T, svc *XKMSService, keyID string) uint64 {
	t.Helper()
	got, err := svc.GetKeyMetadata(ctxFor(""), keyRequest(keyID))
	require.NoError(t, err)
	return got.Metadata.UsageStats.SafetyOperations
}

func TestEnforce_EncryptBatchRefusedOutsidePolicy(t *testing.T) {
	e := peMetered(t)
	e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADChaCha20Poly1305)})

	_, err := e.svc.EncryptBatch(context.Background(), &transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{{Plaintext: []byte("a")}, {Plaintext: []byte("b")}},
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	require.Zero(t, peSafetyOperations(t, e.svc, "aead"), "a refused batch counts no use")
}

func TestEnforce_DecryptBatchRetiredAfterGrace(t *testing.T) {
	e := peMetered(t)
	enc, err := peEncrypt(e.svc, "aead")
	require.NoError(t, err)
	items := []transport.DecryptBatchItem{{Ciphertext: enc.Ciphertext, Nonce: enc.Nonce, Tag: enc.Tag, GCMNonceMode: enc.GCMNonceMode}}

	e.operator(t, cryptoagility.UseStoredSecret, nil, peRetire(string(types.AEADAES256GCM), peInGrace()))
	got, err := e.svc.DecryptBatch(context.Background(), &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: items})
	require.NoError(t, err)
	require.Equal(t, []byte("secret"), got.Results[0].Plaintext, "a retired AEAD decrypts inside its grace period")

	e.operator(t, cryptoagility.UseStoredSecret, nil, peRetire(string(types.AEADAES256GCM), pePastGrace()))
	mid := peSafetyOperations(t, e.svc, "aead")
	_, err = e.svc.DecryptBatch(context.Background(), &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: items})
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
	require.Equal(t, mid, peSafetyOperations(t, e.svc, "aead"), "a refused batch counts no use")
}

// TestEnforce_RefusedVerifyCountsNoUse: a Verify the policies refuse for
// every version is refused before admission, so it counts no use (and so
// spends none of a MaxUsageCount); a permitted Verify still counts.
func TestEnforce_RefusedVerifyCountsNoUse(t *testing.T) {
	e := peMetered(t)
	genKey(t, e.svc, "", "metered-signer", "ecdsa", 0)
	uses := func() uint64 {
		t.Helper()
		got, err := e.svc.GetKeyMetadata(ctxFor(""), keyRequest("metered-signer"))
		require.NoError(t, err)
		return got.Metadata.UsageStats.Uses
	}
	sig := sign(t, e.svc, "metered-signer", []byte("d"))
	signed := uses()
	require.NotZero(t, signed, "the sign counted its use")

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})
	for _, hash := range []string{"", "SHA-256"} {
		_, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "metered-signer", Data: []byte("d"), Hash: hash, Signature: sig.Signature})
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "hash %q", hash)
	}
	require.Equal(t, signed, uses(), "a refused verify counts no use")

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "metered-signer", Data: []byte("d"), Hash: "SHA-256", Signature: sig.Signature})
	require.NoError(t, err)
	require.True(t, got.Valid)
	require.Equal(t, signed+1, uses(), "a permitted verify counts its use")
}

func TestEnforce_UnidentifiedECDSADigestRefusedToVerify(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})

	// A 20-byte digest under "NONE" names no ECDSA scheme: a governed
	// verification is refused before the key is used, not run unjudged.
	_, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{
		Backend: "software", KeyID: "signer", Data: make([]byte, 20), Hash: "NONE", Signature: []byte{0x30, 0x00},
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func TestEnforce_Ed25519VariantsAreNotPureEd25519(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "ed", "ed25519", 0)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})

	_, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "ed", Data: []byte("d")})
	require.NoError(t, err, "pure Ed25519 is inside the policy")
	_, err = e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "ed", Data: []byte("d"), PreHash: true})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "Ed25519ph is not Ed25519")
	_, err = e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "ed", Data: []byte("d"), Context: []byte("ctx")})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "Ed25519ctx is not Ed25519")
	_, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "ed", Data: []byte("d"), Context: []byte("ctx"), Signature: make([]byte, 64)})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "an Ed25519ctx verification is not Ed25519")
}

func TestEnforce_ECDSARatedByItsCurve(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "p256", "ecdsa", 0)
	ctx := context.Background()

	// The name follows the hash the signature is made with: a SHA-384
	// signature by a P-256 key is ECDSA-SHA384, outside an ECDSA-SHA256
	// allow-list, and a retired ECDSA-SHA384 stays retired on P-256.
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	_, err := e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "p256", Data: []byte("d"), Hash: "SHA-384"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "SHA-384 by a P-256 key is ECDSA-SHA384")
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "p256", Data: []byte("d"), Hash: "SHA-256"})
	require.NoError(t, err)

	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(string(types.SigECDSAWithSHA384), time.Time{}))
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "p256", Data: []byte("d"), Hash: "SHA-384"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a retired ECDSA-SHA384 is refused on P-256")

	// The curve bounds the strength: a P-256 key is below a 192-bit
	// minimum whatever hash it signs with, and is not created under it.
	policy := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseKeyServiceSignature, MinStrength: 192}}}
	rec, err := e.store.PutOperator(systemCtx(), e.revisions[transport.CryptoPolicyScopeOperator], policy)
	require.NoError(t, err)
	e.revisions[transport.CryptoPolicyScopeOperator] = rec.Revision
	e.svc.cryptoPolicyCache.clear()
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "p256", Data: []byte("d"), Hash: "SHA-384"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a P-256 key rates at 128 bits")
	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "p256b", KeyType: "signing", Algorithm: "ecdsa"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a P-256 key is below a 192-bit minimum")
}

// putOperatorPolicy writes an operator policy as it is, for the limits the
// transport document does not name.
func (e *policyEnforcer) putOperatorPolicy(t *testing.T, policy *cryptoagility.Policy) {
	t.Helper()
	rec, err := e.store.PutOperator(systemCtx(), e.revisions[transport.CryptoPolicyScopeOperator], policy)
	require.NoError(t, err)
	e.revisions[transport.CryptoPolicyScopeOperator] = rec.Revision
	e.svc.cryptoPolicyCache.clear()
}

// TestEnforce_ECDSARatedByTheCurveTable: an ECDSA key rates at its curve's
// strength, so a P-224 key (112 bits) is below a 128-bit minimum although
// the SHA-256 it signs with rates at 128.
func TestEnforce_ECDSARatedByTheCurveTable(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		bits  int
	}{
		{elliptic.P224(), 112},
		{elliptic.P256(), 128},
		{elliptic.P384(), 192},
		{elliptic.P521(), 256},
	} {
		attrs := &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: tc.curve}}
		bits, rated := keyStrength(attrs)
		require.True(t, rated)
		require.Equal(t, tc.bits, bits, tc.curve.Params().Name)
	}

	policy := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseKeyServiceSignature, MinStrength: 128}}}
	p224 := &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, KeyType: types.KeyTypeSigning, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P224()}}
	require.ErrorIs(t, keyStrengthRefusal(cryptoagility.UseKeyServiceSignature, p224, policy, nil), cryptoagility.ErrNoAllowedAlgorithm)

	e := newPolicyEnforcer(t)
	e.putOperatorPolicy(t, policy)
	require.ErrorIs(t, e.svc.permitKeyCreation(context.Background(), e.svc.backends["software"], p224), cryptoagility.ErrNoAllowedAlgorithm,
		"a P-224 key is not created under a 128-bit minimum")
}

// TestEnforce_MinRSAModulusLimitsKeyVerbs: a policy's minimum RSA modulus
// refuses a smaller RSA key on GenerateKey, Sign, Verify and an RSA-OAEP
// WrapKeyByID, not only its minimum strength.
func TestEnforce_MinRSAModulusLimitsKeyVerbs(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	genKey(t, e.svc, "", "rsa2048", "rsa", 2048)
	sig, err := e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa2048", Data: []byte("d"), Hash: "SHA-256"})
	require.NoError(t, err)
	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "kek", KeyType: "encryption", Algorithm: "rsa", KeySize: 2048})
	require.NoError(t, err)
	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true})
	require.NoError(t, err)

	e.putOperatorPolicy(t, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, MinRSAModulus: 3072},
		{Use: cryptoagility.UseKeyServiceWrap, MinRSAModulus: 3072},
	}})

	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "rsa2048b", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "GenerateKey")
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa2048", Data: []byte("d"), Hash: "SHA-256"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "Sign")
	_, err = e.svc.Verify(ctx, &transport.VerifyRequest{Backend: "software", KeyID: "rsa2048", Data: []byte("d"), Hash: "SHA-256", Signature: sig.Signature})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "Verify")
	_, err = peWrap(e.svc, types.WrapRSAOAEPSHA256)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "WrapKeyByID")

	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "rsa3072", KeyType: "signing", Algorithm: "rsa", KeySize: 3072})
	require.NoError(t, err, "a modulus at the minimum is created")
}

// TestEnforce_SignOmittedHashTakesThePolicyChoice: a sign request that
// names no hash takes the scheme the policies allow the key, not a fixed
// SHA-256 they exclude.
func TestEnforce_SignOmittedHashTakesThePolicyChoice(t *testing.T) {
	e := newPolicyEnforcer(t)
	_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "p384", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
	})
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA384)})

	resp, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "p384", Data: []byte("d")})
	require.NoError(t, err)
	require.Equal(t, "SHA-384", resp.Hash, "the response names the hash the policy chose")
	got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "p384", Data: []byte("d"), Hash: resp.Hash, Signature: resp.Signature})
	require.NoError(t, err, "the omitted hash was signed as SHA-384")
	require.True(t, got.Valid, "the omitted hash was signed as SHA-384")

	// A Verify that omits the hash too takes the same default, so the
	// signature an omitted-hash Sign made verifies.
	got, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "p384", Data: []byte("d"), Signature: resp.Signature})
	require.NoError(t, err)
	require.True(t, got.Valid, "an omitted-hash Verify takes the default an omitted-hash Sign took")
}

// TestEnforce_SignOmittedHashKeepsSHA256WhenAllowed: an omitted hash stays
// SHA-256, the default every caller verifies with, when the policies allow
// it beside stronger hashes.
func TestEnforce_SignOmittedHashKeepsSHA256WhenAllowed(t *testing.T) {
	e := newPolicyEnforcer(t)
	_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "p384", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
	})
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384), string(types.SigECDSAWithSHA512)})

	resp, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "p384", Data: []byte("d")})
	require.NoError(t, err)
	got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "p384", Data: []byte("d"), Hash: "SHA-256", Signature: resp.Signature})
	require.NoError(t, err)
	require.True(t, got.Valid, "the omitted hash was signed as SHA-256")
}

// TestEnforce_SignOmittedHashFollowsTheDefaultSet: a sign request that
// names no hash takes the default a policy sets for the use, also while the
// policies allow SHA-256, and a verify request that names none takes it too.
func TestEnforce_SignOmittedHashFollowsTheDefaultSet(t *testing.T) {
	sha256, sha384, sha512 := cryptoagility.Name(types.SigECDSAWithSHA256), cryptoagility.Name(types.SigECDSAWithSHA384), cryptoagility.Name(types.SigECDSAWithSHA512)
	for _, tc := range []struct {
		desc    string
		def     cryptoagility.Name
		allowed []cryptoagility.Name
		want    string
	}{
		{"both hashes allowed", sha384, []cryptoagility.Name{sha256, sha384}, "SHA-384"},
		{"no allow-list", sha384, nil, "SHA-384"},
		{"SHA-256 set", sha256, []cryptoagility.Name{sha256, sha384}, "SHA-256"},
		{"a default outside the allow-list", sha384, []cryptoagility.Name{sha256, sha512}, "SHA-512"},
		{"a default another key signs with", cryptoagility.Name(types.SigSHA384WithRSA), nil, "SHA-256"},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			e := newPolicyEnforcer(t)
			_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
				Backend: "software", KeyID: "p384", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
			})
			require.NoError(t, err)
			e.putOperatorPolicy(t, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
				{Use: cryptoagility.UseKeyServiceSignature, Allowed: tc.allowed, Default: tc.def},
			}})

			resp, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "p384", Data: []byte("d")})
			require.NoError(t, err)
			require.Equal(t, tc.want, resp.Hash)
			for _, hash := range []string{"", tc.want} {
				got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "p384", Data: []byte("d"), Hash: hash, Signature: resp.Signature})
				require.NoError(t, err, "hash %q", hash)
				require.True(t, got.Valid, "hash %q", hash)
			}
		})
	}
}

// TestEnforce_SuppliedDigestWithNoHash: a digest the caller built and names
// no hash for is signed under SHA-256 while the policies permit it, whatever
// default they set, and under the hash they choose where they exclude it. A
// verify request that names none accepts each digest Sign accepted.
func TestEnforce_SuppliedDigestWithNoHash(t *testing.T) {
	message := []byte("d")
	d256, d384 := sha256.Sum256(message), sha512.Sum384(message)
	for _, key := range []struct {
		desc, algorithm, curve, padding string
		size                            int
		sha256, sha384                  types.SignatureAlgorithmName
	}{
		{desc: "ECDSA", algorithm: "ecdsa", curve: string(types.CurveP384), sha256: types.SigECDSAWithSHA256, sha384: types.SigECDSAWithSHA384},
		{desc: "RSA", algorithm: "rsa", size: 2048, sha256: types.SigSHA256WithRSA, sha384: types.SigSHA384WithRSA},
		{desc: "RSA-PSS", algorithm: "rsa", size: 2048, padding: "PSS", sha256: types.SigSHA256WithRSAPSS, sha384: types.SigSHA384WithRSAPSS},
	} {
		name256, name384 := cryptoagility.Name(key.sha256), cryptoagility.Name(key.sha384)
		for _, tc := range []struct {
			desc            string
			policy          cryptoagility.UsePolicy
			digest, refused []byte
			want            string
		}{
			{
				"a SHA-384 default that permits SHA-256",
				cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{name256, name384}, Default: name384},
				d256[:], d384[:], "SHA-256",
			},
			{
				"SHA-256 excluded",
				cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{name384}},
				d384[:], d256[:], "SHA-384",
			},
			{
				"SHA-256 retired, still in its grace period",
				cryptoagility.UsePolicy{
					Allowed: []cryptoagility.Name{name256, name384},
					Retired: []cryptoagility.Retirement{{Name: name256, VerifyUntil: time.Now().Add(time.Hour)}},
				},
				d384[:], d256[:], "SHA-384",
			},
		} {
			t.Run(key.desc+"/"+tc.desc, func(t *testing.T) {
				ctx := context.Background()
				e := newPolicyEnforcer(t)
				_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
					Backend: "software", KeyID: "signer", KeyType: "signing", Algorithm: key.algorithm, Curve: key.curve, KeySize: key.size,
				})
				require.NoError(t, err)
				signDigest := func(digest []byte) (*transport.SignResponse, error) {
					return e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: digest, DataIsDigest: true, Padding: key.padding})
				}
				verifyDigest := func(digest, signature []byte) (*transport.VerifyResponse, error) {
					return e.svc.Verify(ctx, &transport.VerifyRequest{Backend: "software", KeyID: "signer", Data: digest, DataIsDigest: true, Padding: key.padding, Signature: signature})
				}
				before, err := signDigest(d256[:])
				require.NoError(t, err, "no policy governs the call yet")

				tc.policy.Use = cryptoagility.UseKeyServiceSignature
				e.putOperatorPolicy(t, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{tc.policy}})

				resp, err := signDigest(tc.digest)
				require.NoError(t, err)
				require.Equal(t, tc.want, resp.Hash)
				got, err := verifyDigest(tc.digest, resp.Signature)
				require.NoError(t, err)
				require.True(t, got.Valid, "Verify accepts the digest Sign accepted")

				_, err = signDigest(tc.refused)
				require.Error(t, err, "a digest of another length is not signed")

				// The digest is right and the signature is another digest's.
				other := slices.Clone(tc.digest)
				other[0] ^= 1
				got, err = verifyDigest(other, resp.Signature)
				require.NoError(t, err)
				require.NotNil(t, got, "a signature that does not verify is answered")
				require.False(t, got.Valid)

				// A signature made before the policy verifies while the
				// policy lets SHA-256 verify.
				got, err = verifyDigest(d256[:], before.Signature)
				if len(tc.policy.Allowed) == 1 {
					require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
				} else {
					require.NoError(t, err)
					require.True(t, got.Valid)
				}

				// A message still takes the policies' choice.
				msg, err := e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: message, Padding: key.padding})
				require.NoError(t, err)
				require.Equal(t, "SHA-384", msg.Hash)
			})
		}
	}
}

// TestEnforce_SignOmittedHashIsOneTheBackendSigns: Azure Key Vault signs a
// P-256 key only with SHA-256, so a policy that limits strength but names
// no scheme defaults an omitted hash to SHA-256, not to a stronger hash the
// backend cannot sign with.
func TestEnforce_SignOmittedHashIsOneTheBackendSigns(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.svc.backends["software"] = azureBackend{e.svc.backends["software"]}
	_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "p256", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP256),
	})
	require.NoError(t, err)
	e.peMinStrength(t, cryptoagility.UseKeyServiceSignature, 128)

	resp, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "p256", Data: []byte("d")})
	require.NoError(t, err)
	got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "software", KeyID: "p256", Data: []byte("d"), Hash: "SHA-256", Signature: resp.Signature})
	require.NoError(t, err)
	require.True(t, got.Valid, "the omitted hash was signed as SHA-256")
}

// TestEnforce_FailedStoreReplacementRefuses: a store that fails to open
// after a working one replaces it; the key verbs refuse rather than run
// under the previous store's policies, until a store is wired again.
func TestEnforce_FailedStoreReplacementRefuses(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	sign(t, e.svc, "signer", []byte("d"))

	e.svc.SetCryptoPolicyStoreFailed(errors.New("disk gone"))
	_, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d")})
	require.ErrorIs(t, err, ErrNotConfigured)
	_, _, err = e.svc.CryptoPolicies(context.Background())
	require.ErrorIs(t, err, ErrNotConfigured)

	e.svc.SetCryptoPolicyStore(e.store)
	sign(t, e.svc, "signer", []byte("d"))
}

// TestEnforce_SignUsesTheJudgedSigner: a governed Sign signs with the signer
// the policy judged. A backend that resolves another key (here Ed25519, a
// family the policy excludes) for a later Signer call signs nothing.
func TestEnforce_SignUsesTheJudgedSigner(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "p256", "ecdsa", 0)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	wrapped := &recreatedCurveBackend{Backend: e.svc.backends["software"], key: other}
	e.svc.backends["software"] = wrapped
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})

	testHookSignBeforeAdmit = func() { wrapped.swapped = true }
	t.Cleanup(func() { testHookSignBeforeAdmit = nil })
	resp, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "p256", Data: []byte("d"), Hash: "SHA-256"})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Signature)
	assert.Zero(t, wrapped.signs.Load(), "a signer the policy never judged signed")
}

func TestCryptoPolicyCache_ClearDuringLoadIsNotUndone(t *testing.T) {
	var c cryptoPolicyCache
	now := time.Now()
	_, gen, ok := c.get("acme", now)
	require.False(t, ok)

	// A write clears the cache while a load that read the store before it
	// is in flight: that load must not publish the replaced policies.
	c.clear()
	stale := cachedCryptoPolicies{operator: &cryptoagility.Policy{}, loaded: now}
	require.False(t, c.put("acme", gen, stale))
	_, gen2, ok := c.get("acme", now)
	require.False(t, ok, "the overtaken load published nothing")

	require.True(t, c.put("acme", gen2, stale))
	_, _, ok = c.get("acme", now)
	require.True(t, ok, "a load no write overtook is cached")
}

// TestCryptoPolicyCache_OvertakenOnEveryAttemptIsNotServed holds that a load
// a write overtook on every attempt fails with a retryable conflict instead
// of serving the policies the write replaced.
func TestCryptoPolicyCache_OvertakenOnEveryAttemptIsNotServed(t *testing.T) {
	var c cryptoPolicyCache
	reads := 0
	op, tn, err := c.load("acme", func() (*cryptoagility.Policy, *cryptoagility.Policy, error) {
		reads++
		c.clear() // a write lands during every read
		return &cryptoagility.Policy{}, &cryptoagility.Policy{}, nil
	})
	require.ErrorIs(t, err, policystore.ErrRevisionConflict)
	assert.Nil(t, op)
	assert.Nil(t, tn)
	assert.Equal(t, cryptoPolicyLoadAttempts+1, reads)
	_, _, ok := c.get("acme", time.Now())
	assert.False(t, ok)
}

// --- key-service-wrap: WrapKeyByID, UnwrapKeyByID, WrapKey and UnwrapKey ---

// peWrapFixture generates a KEK and an exportable target and wraps the
// target under the KEK with algorithm.
func peWrapFixture(t *testing.T, e *policyEnforcer, algorithm types.KeyWrapAlgorithm) []byte {
	t.Helper()
	genKey(t, e.svc, "", "kek", "aes-256-gcm", 0)
	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true,
	})
	require.NoError(t, err)
	resp, err := peWrap(e.svc, algorithm)
	require.NoError(t, err)
	return resp.WrappedKey
}

func peWrap(svc *XKMSService, algorithm types.KeyWrapAlgorithm) (*transport.WrapKeyByIDResponse, error) {
	return svc.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
		WrappingKeyBackend: "software", WrappingKeyID: "kek",
		TargetKeyBackend: "software", TargetKeyID: "target",
		Algorithm: string(algorithm),
	})
}

// TestEnforce_WrapAESGCMNeedsAnAESGCMKey: an AES_GCM wrap runs the
// wrapping key's own cipher, so a ChaCha20-Poly1305 key is refused rather
// than wrapping under ChaCha20 and naming AES_GCM.
func TestEnforce_WrapAESGCMNeedsAnAESGCMKey(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "kek", "chacha20-poly1305", 0)
	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true,
	})
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceWrap, []string{string(types.WrapAESGCM)})

	_, err = peWrap(e.svc, types.WrapAESGCM)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func peUnwrap(svc *XKMSService, algorithm types.KeyWrapAlgorithm, wrapped []byte) (*transport.UnwrapKeyByIDResponse, error) {
	return svc.UnwrapKeyByID(context.Background(), &transport.UnwrapKeyByIDRequest{
		WrappedKey:           wrapped,
		UnwrappingKeyBackend: "software", UnwrappingKeyID: "kek",
		Algorithm:        string(algorithm),
		TargetKeyBackend: "software", TargetKeyID: "recovered",
		TargetKeyType: "aes", TargetExportable: true,
	})
}

func TestEnforce_WrapRefusedOutsidePolicy(t *testing.T) {
	e := newPolicyEnforcer(t)
	wrapped := peWrapFixture(t, e, types.WrapAESKWP)
	e.operator(t, cryptoagility.UseKeyServiceWrap, []string{string(types.WrapAES256KWP)})

	_, err := peWrap(e.svc, types.WrapAESKWP)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	_, err = peUnwrap(e.svc, types.WrapAESKWP, wrapped)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	_, err = e.svc.WrapKey(context.Background(), &transport.WrapKeyRequest{Backend: "software", Algorithm: string(types.WrapRSAAESKWSHA256)})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	_, err = e.svc.UnwrapKey(context.Background(), &transport.UnwrapKeyRequest{Backend: "software", Algorithm: string(types.WrapRSAAESKWSHA256)})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func TestEnforce_WrappedKeyUnwrapsInsideGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	wrapped := peWrapFixture(t, e, types.WrapAESKWP)
	e.operator(t, cryptoagility.UseKeyServiceWrap, nil, peRetire(string(types.WrapAESKWP), peInGrace()))

	_, err := peWrap(e.svc, types.WrapAESKWP)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a retired name is out of new use")

	_, err = peUnwrap(e.svc, types.WrapAESKWP, wrapped)
	require.NoError(t, err, "a retired name unwraps until its date")
}

func TestEnforce_WrappedKeyRetiredAfterGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	wrapped := peWrapFixture(t, e, types.WrapAESKWP)
	e.operator(t, cryptoagility.UseKeyServiceWrap, nil, peRetire(string(types.WrapAESKWP), pePastGrace()))

	_, err := peUnwrap(e.svc, types.WrapAESKWP, wrapped)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)

	_, err = e.svc.UnwrapKey(context.Background(), &transport.UnwrapKeyRequest{Backend: "software", Algorithm: string(types.WrapAESKWP)})
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
}

// TestEnforce_SizeNamedWrapNeedsThatKeySize: a policy allowing only
// AES_256_KWP does not admit a wrap or unwrap under a 128-bit key, though
// the wrap implementation would run it as generic AES-KWP.
func TestEnforce_SizeNamedWrapNeedsThatKeySize(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "kek", "aes-128-gcm", 0)
	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true,
	})
	require.NoError(t, err)
	wrapped, err := peWrap(e.svc, types.WrapAESKWP)
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceWrap, []string{string(types.WrapAES256KWP)})

	_, err = peWrap(e.svc, types.WrapAES256KWP)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	assert.Contains(t, err.Error(), "128-bit")
	_, err = peUnwrap(e.svc, types.WrapAES256KWP, wrapped.WrappedKey)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	// A 256-bit KEK runs the name the policy allows.
	genKey(t, e.svc, "", "kek256", "aes-256-gcm", 0)
	resp, err := e.svc.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
		WrappingKeyBackend: "software", WrappingKeyID: "kek256",
		TargetKeyBackend: "software", TargetKeyID: "target",
		Algorithm: string(types.WrapAES256KWP),
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.WrappedKey)
}

// TestEnforce_WrapNameCaseVariantRefusedFirst: a case variant of a canonical
// wrap name is refused as unsupported by every wrap verb before the policy
// or the size check reads it, so no check judges one spelling while the
// mechanism table resolves another.
func TestEnforce_WrapNameCaseVariantRefusedFirst(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "kek", "aes-128-gcm", 0)
	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true,
	})
	require.NoError(t, err)
	wrapped, err := peWrap(e.svc, types.WrapAESKWP)
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceWrap, []string{string(types.WrapAES256KWP)})

	for _, variant := range []types.KeyWrapAlgorithm{"aes_256_kwp", "Aes_Gcm", types.KeyWrapAlgorithm(strings.ToLower(string(types.WrapRSAOAEPSHA256)))} {
		t.Run(string(variant), func(t *testing.T) {
			refused := func(verb string, err error) {
				t.Helper()
				require.ErrorIs(t, err, ErrOperationNotSupported, verb)
				assert.NotErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, verb+": the policy or size check ran first")
			}
			_, err := peWrap(e.svc, variant)
			refused("WrapKeyByID", err)
			_, err = peUnwrap(e.svc, variant, wrapped.WrappedKey)
			refused("UnwrapKeyByID", err)
			_, err = e.svc.WrapKey(context.Background(), &transport.WrapKeyRequest{Backend: "software", Algorithm: string(variant)})
			refused("WrapKey", err)
			_, err = e.svc.UnwrapKey(context.Background(), &transport.UnwrapKeyRequest{Backend: "software", Algorithm: string(variant)})
			refused("UnwrapKey", err)
		})
	}
}

func TestRefuseNonCanonicalWrapName(t *testing.T) {
	for name := range wrapMechanisms {
		require.NoError(t, refuseNonCanonicalWrapName(string(name), "wrap"), name)
	}
	require.NoError(t, refuseNonCanonicalWrapName("RSA_OAEP_3072_SHA256_AES_256", "wrap"), "a backend's own name is the backend's to decide")
	err := refuseNonCanonicalWrapName("aes_gcm", "unwrap")
	require.ErrorIs(t, err, ErrOperationNotSupported)
	assert.Contains(t, err.Error(), "unsupported unwrap algorithm: aes_gcm")
	assert.Contains(t, err.Error(), string(types.WrapAESGCM))
}

// --- key creation ---

func TestEnforce_GenerateKeyRefusedOutsidePolicy(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})

	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "ec", KeyType: "signing", Algorithm: "ecdsa",
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	genKey(t, e.svc, "", "ed", "ed25519", 0)

	e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADChaCha20Poly1305)})
	_, err = e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "aes", KeyType: "secret", Algorithm: "aes-256-gcm",
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func TestEnforce_GenerateKeyRefusesARetiredName(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(string(types.SigEd25519), peInGrace()))

	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "ed", KeyType: "signing", Algorithm: "ed25519",
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	genKey(t, e.svc, "", "ec", "ecdsa", 0)
}

// templatedProvider is a key provider that reports itself as GCP KMS,
// whose keys are created from a fixed signing template.
type templatedProvider struct{ types.KeyProvider }

func (templatedProvider) Type() types.BackendType { return types.BackendTypeGCPKMS }

type templatedBackend struct{ Backend }

func (b templatedBackend) KeyProvider() types.KeyProvider {
	return templatedProvider{b.Backend.KeyProvider()}
}

// TestEnforce_GenerateKeyJudgesTheBackendTemplate: a backend that creates a
// key from a fixed template is judged on the schemes of that template, so
// a PSS-only policy refuses an RSA key that could sign only PKCS#1 v1.5.
func TestEnforce_GenerateKeyJudgesTheBackendTemplate(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.svc.backends["software"] = templatedBackend{e.svc.backends["software"]}
	gen := func(id string) error {
		_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{Backend: "software", KeyID: id, KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
		return err
	}

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigSHA256WithRSAPSS)})
	require.ErrorIs(t, gen("pss"), cryptoagility.ErrNoAllowedAlgorithm, "the template signs no PSS scheme")

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigSHA256WithRSA)})
	require.NoError(t, gen("pkcs1"), "the template's own scheme is allowed")

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{Backend: "software", KeyID: "ec", KeyType: "signing", Algorithm: "ecdsa"})
	require.NoError(t, err, "the P-256 template's scheme is allowed")
}

// azureProvider is a key provider that reports itself as Azure Key Vault,
// which signs an ECDSA key only under the hash its curve names.
type azureProvider struct{ types.KeyProvider }

func (azureProvider) Type() types.BackendType { return types.BackendTypeAzureKV }

type azureBackend struct{ Backend }

func (b azureBackend) KeyProvider() types.KeyProvider {
	return azureProvider{b.Backend.KeyProvider()}
}

// TestEnforce_GenerateKeyJudgesAzureECDSASchemes: a P-384 key on Azure Key
// Vault signs only ECDSA-SHA384, so a SHA256-only policy refuses it.
func TestEnforce_GenerateKeyJudgesAzureECDSASchemes(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.svc.backends["software"] = azureBackend{e.svc.backends["software"]}
	gen := func(id string) error {
		_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{Backend: "software", KeyID: id, KeyType: "signing", Algorithm: "ecdsa", Curve: "P-384"})
		return err
	}
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	require.ErrorIs(t, gen("p384-sha256"), cryptoagility.ErrNoAllowedAlgorithm)

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA384)})
	require.NoError(t, gen("p384-sha384"))
}

// gcpProvider is a key provider that reports itself as GCP KMS, which
// creates an RSA or ECDSA key as a signing key whatever purpose it names.
type gcpProvider struct{ types.KeyProvider }

func (gcpProvider) Type() types.BackendType { return types.BackendTypeGCPKMS }

type gcpBackend struct{ Backend }

func (b gcpBackend) KeyProvider() types.KeyProvider {
	return gcpProvider{b.Backend.KeyProvider()}
}

// TestEnforce_GenerateKeyPurposeDoesNotExemptGCPSigningKeys: a GCP KMS
// RSA or ECDSA key is a signing key whatever purpose the request names, so
// a policy allowing none of its schemes refuses it.
func TestEnforce_GenerateKeyPurposeDoesNotExemptGCPSigningKeys(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.svc.backends["software"] = gcpBackend{e.svc.backends["software"]}
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})
	for _, alg := range []string{"rsa", "ecdsa"} {
		_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
			Backend: "software", KeyID: "gcp-" + alg, KeyType: "encryption", Algorithm: alg,
		})
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, alg)
	}
}

// TestEnforce_GenerateKeyPurposeDoesNotExemptEd25519: an Ed25519 key is a
// signing key whatever purpose the request names, so a policy allowing no
// Ed25519 signature refuses it.
func TestEnforce_GenerateKeyPurposeDoesNotExemptEd25519(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	for _, keyType := range []string{"encryption", "storage"} {
		_, err := e.svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
			Backend: "software", KeyID: "ed-" + keyType, KeyType: keyType, Algorithm: "ed25519",
		})
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, keyType)
	}
}

// TestGCPKMSSignatureTemplate: a GCP KMS key is named by the one scheme of
// the template GenerateKey creates it from, and a key with no template
// signs with nothing.
func TestGCPKMSSignatureTemplate(t *testing.T) {
	for name, tc := range map[string]struct {
		attrs   *types.KeyAttributes
		want    []x509.SignatureAlgorithm
		limited bool
	}{
		"RSA default size": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA}, want: []x509.SignatureAlgorithm{x509.SHA256WithRSA}, limited: true},
		"RSA 4096": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 4096}},
			want: []x509.SignatureAlgorithm{x509.SHA256WithRSA}, limited: true},
		"RSA unsupported size": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 1024}},
			want: []x509.SignatureAlgorithm{}, limited: true},
		"P-256": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA}, want: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256}, limited: true},
		"P-384": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}},
			want: []x509.SignatureAlgorithm{x509.ECDSAWithSHA384}, limited: true},
		"P-521": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P521()}},
			want: []x509.SignatureAlgorithm{}, limited: true},
		"Ed25519": {attrs: &types.KeyAttributes{KeyAlgorithm: x509.Ed25519}},
		"nil":     {},
	} {
		t.Run(name, func(t *testing.T) {
			got, limited := gcpKMSSignatureTemplate(tc.attrs)
			require.Equal(t, tc.limited, limited)
			require.Equal(t, tc.want, got)
		})
	}
}

// --- tenant policy and cache ---

func TestEnforce_TenantPolicyNarrowsItsOwnKeys(t *testing.T) {
	e := newPolicyEnforcer(t)
	acme := identityCtx("acme")
	genKey(t, e.svc, "acme", "signer", "ecdsa", 0)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	e.tenant(t, acme, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA384)})

	_, err := e.svc.Sign(acme, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-256"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	sign(t, e.svc, "signer", []byte("d"))
}

// TestEnforce_PlatformScopedCallerIsJudgedByTheKeysTenant: a platform-scoped
// admin acting in tenant acme signs with acme's key, so acme's policy judges
// the call, not the system tenant's: the policy tenant and the key tenant are
// read by the same function (cryptoPolicyTenant, scopedTenantIDFromContext).
func TestEnforce_PlatformScopedCallerIsJudgedByTheKeysTenant(t *testing.T) {
	e := newPolicyEnforcer(t)
	admin := identityCtx("acme", "admin")
	genKey(t, e.svc, "acme", "signer", "ecdsa", 0)
	signedDoc := func(name types.SignatureAlgorithmName) *transport.CryptoPolicyDocument {
		return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseKeyServiceSignature), Allowed: []string{string(name)}}}}
	}
	_, err := setCryptoPolicy(systemCtx(), e.svc, transport.CryptoPolicyScopeTenant, 0, signedDoc(types.SigECDSAWithSHA256))
	require.NoError(t, err)
	_, err = setCryptoPolicy(admin, e.svc, transport.CryptoPolicyScopeTenant, 0, signedDoc(types.SigECDSAWithSHA384))
	require.NoError(t, err)

	_, err = e.svc.Sign(admin, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-256"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "acme's policy, not the system tenant's, judges acme's key")
	_, err = e.svc.Sign(admin, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-384"})
	require.NoError(t, err, "a name acme's policy allows signs although the system tenant's does not allow it")
}

// TestCryptoPolicyTenant_IsTheKeyTenant: the policy tenant of a key verb is
// the tenant its keys resolve in, and the system tenant for a caller whose
// keys are the system tenant's.
func TestCryptoPolicyTenant_IsTheKeyTenant(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"tenant":          identityCtx("acme"),
		"platform-scoped": identityCtx("acme", "admin"),
		"system":          systemCtx(),
		"no identity":     context.Background(),
	} {
		t.Run(name, func(t *testing.T) {
			want := scopedTenantIDFromContext(ctx)
			if want == "" {
				want = qrdbsdk.SystemTenantID
			}
			assert.Equal(t, want, cryptoPolicyTenant(ctx))
		})
	}
	assert.Equal(t, "acme", cryptoPolicyTenant(identityCtx("acme", "admin")))
	assert.Equal(t, qrdbsdk.SystemTenantID, cryptoPolicyTenant(systemCtx()))
}

func TestEnforce_SignDoesNotReadTheStoreEachCall(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "signer", "ecdsa", 0)
	sign(t, e.svc, "signer", []byte("d"))

	// A write that bypasses CryptoPolicySet is seen only once the cache
	// expires; CryptoPolicySet drops the cache at once.
	policy := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseKeyServiceSignature, Allowed: []cryptoagility.Name{cryptoagility.Name(types.SigECDSAWithSHA384)},
	}}}
	_, err := e.store.PutOperator(context.Background(), 0, policy)
	require.NoError(t, err)
	sign(t, e.svc, "signer", []byte("d"))

	e.revisions[transport.CryptoPolicyScopeOperator] = 1
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA384)})
	_, err = e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("d"), Hash: "SHA-256"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}
