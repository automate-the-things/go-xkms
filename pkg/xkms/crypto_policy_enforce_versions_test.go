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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Review round 4 of #3347: a key's versions are judged one by one, an RSA
// key is rated by its modulus, a by-value wrap names no AES key, and a
// rotation is new use.

// peMinStrength writes an operator policy that sets only a minimum
// strength for use.
func (e *policyEnforcer) peMinStrength(t *testing.T, use cryptoagility.Use, bits int) {
	t.Helper()
	policy := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: use, MinStrength: bits}}}
	rec, err := e.store.PutOperator(systemCtx(), e.revisions[transport.CryptoPolicyScopeOperator], policy)
	require.NoError(t, err)
	e.revisions[transport.CryptoPolicyScopeOperator] = rec.Revision
	e.svc.cryptoPolicyCache.clear()
}

// versionSwapBackend returns another key's private key from GetKey for one
// version's backend key (cn), so that version holds a key the policy
// refuses while the others hold their own.
type versionSwapBackend struct {
	Backend
	cn    string
	other *types.KeyAttributes
}

func (b versionSwapBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs != nil && attrs.CN == b.cn {
		return b.Backend.GetKey(ctx, b.other)
	}
	return b.Backend.GetKey(ctx, attrs)
}

// TestEnforce_VerifySkipsARefusedVersion: a version the policy refuses is
// not tried, so a signature by a permitted version still verifies; the
// call fails with the refusal only when no version is permitted.
func TestEnforce_VerifySkipsARefusedVersion(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "multi", "ecdsa", 0)
	genKey(t, e.svc, "", "rsa", "rsa", 2048)
	sig := sign(t, e.svc, "multi", []byte("d"))
	require.Equal(t, uint32(2), rotate(t, e.svc, "", "multi"))

	k, err := e.svc.resolveKeyIn(ctxFor(""), "software", "multi")
	require.NoError(t, err)
	v2, err := k.attrsOf(2)
	require.NoError(t, err)
	rsaKey, err := e.svc.resolveKeyIn(ctxFor(""), "software", "rsa")
	require.NoError(t, err)
	// Version 2, tried first, holds an RSA key while it is listed as
	// ECDSA: the policy refuses it.
	e.svc.backends["software"] = versionSwapBackend{Backend: e.svc.backends["software"], cn: v2.attrs.CN, other: rsaKey.representative()}
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})

	resp, err := verify(e.svc, "multi", []byte("d"), sig.Signature, 0)
	require.NoError(t, err, "a refused newer version does not fail a signature by a permitted one")
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	_, err = verify(e.svc, "multi", []byte("d"), sig.Signature, 2)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "with only the refused version, the call is refused")
}

// TestEnforce_VerifyRefusedWhenEveryVersionIsRefused: a key every version
// of which the policy refuses fails with the refusal, not a false verdict.
func TestEnforce_VerifyRefusedWhenEveryVersionIsRefused(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "multi", "ecdsa", 0)
	sig := sign(t, e.svc, "multi", []byte("d"))
	rotate(t, e.svc, "", "multi")
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})

	_, err := verify(e.svc, "multi", []byte("d"), sig.Signature, 0)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

// TestPermittedVersions: refused versions are skipped, every version
// refused returns the first refusal, and a fault refuses at once.
func TestPermittedVersions(t *testing.T) {
	versions := []keyVersion{{number: 3}, {number: 2}, {number: 1}}
	refuse := func(numbers ...uint32) func(keyVersion) error {
		return func(v keyVersion) error {
			for _, n := range numbers {
				if v.number == n {
					return policyRefusal(cryptoagility.ErrAlgorithmRetired)
				}
			}
			return nil
		}
	}
	got, err := permittedVersions(versions, refuse(3))
	require.NoError(t, err)
	assert.Equal(t, []keyVersion{{number: 2}, {number: 1}}, got)

	_, err = permittedVersions(versions, refuse(3, 2, 1))
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)

	fault := errors.New("store down")
	_, err = permittedVersions(versions, func(keyVersion) error { return fault })
	require.ErrorIs(t, err, fault, "a fault reading the policies is not a refusal to skip")
}

// TestEnforce_DecryptJudgesEachVersionByItsOwnAEAD: a decryption is judged
// by the AEAD of each version, not the newest version's, and refused only
// when the policy lets no version decrypt.
func TestEnforce_DecryptJudgesEachVersionByItsOwnAEAD(t *testing.T) {
	e := newPolicyEnforcer(t)
	k := &versionedKey{keyID: "aead", present: map[uint32]*types.KeyAttributes{
		1: {KeyType: types.KeyTypeSecret, SymmetricAlgorithm: types.SymmetricAES128GCM},
		2: {KeyType: types.KeyTypeSecret, SymmetricAlgorithm: types.SymmetricAES256GCM},
	}}
	ctx := context.Background()

	e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADAES128GCM)})
	require.NoError(t, e.svc.permitSomeDecryptVersion(ctx, k, ""), "version 1's AEAD is permitted")
	permit := e.svc.permitDecryptVersion(ctx, "")
	require.NoError(t, permit(keyVersion{number: 1, attrs: k.present[1]}))
	require.ErrorIs(t, permit(keyVersion{number: 2, attrs: k.present[2]}), cryptoagility.ErrNoAllowedAlgorithm)

	e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADChaCha20Poly1305)})
	require.ErrorIs(t, e.svc.permitSomeDecryptVersion(ctx, k, ""), cryptoagility.ErrNoAllowedAlgorithm)
	require.ErrorIs(t, e.svc.permitSomeDecryptVersion(ctx, &versionedKey{keyID: "none"}, ""), cryptoagility.ErrNoAllowedAlgorithm,
		"a key with no version is refused while the use is listed")
}

// TestStoredSecretName_JudgesTheVersionThatEncrypts: Encrypt and
// EncryptBatch encrypt with the key's current version, and the stored-secret
// policy judges that version's AEAD, not another version present beside it.
// A key whose current version is missing is refused before the policy, as
// no version would encrypt.
func TestStoredSecretName_JudgesTheVersionThatEncrypts(t *testing.T) {
	k := &versionedKey{keyID: "aead", record: &keyversion.Record{Current: 1}, present: map[uint32]*types.KeyAttributes{
		1: {KeyType: types.KeyTypeSecret, SymmetricAlgorithm: types.SymmetricAES128GCM},
		2: {KeyType: types.KeyTypeSecret, SymmetricAlgorithm: types.SymmetricAES256GCM},
	}}
	cur, err := k.current()
	require.NoError(t, err)
	assert.Equal(t, cryptoagility.Name(types.AEADAES128GCM), storedSecretName(cur, ""), "the current version's AEAD")
	assert.Equal(t, cryptoagility.Name(types.AEADAES128GCM), storedSecretName(cur, "GCM"))
	assert.Empty(t, storedSecretName(cur, "cbc"), "an unauthenticated mode names no AEAD")
	assert.Empty(t, storedSecretName(keyVersion{number: 1, attrs: &types.KeyAttributes{KeyType: types.KeyTypeHMAC, SymmetricAlgorithm: types.SymmetricAES256GCM}}, ""),
		"an HMAC key names no AEAD")
	assert.Empty(t, storedSecretName(keyVersion{}, ""), "a version with no attributes names no AEAD")

	k.record.Current = 2
	cur, err = k.current()
	require.NoError(t, err)
	assert.Equal(t, cryptoagility.Name(types.AEADAES256GCM), storedSecretName(cur, ""), "rotation moves the judged AEAD")

	k.record.Current = 3
	_, err = k.current()
	var missing *KeyVersionMissingError
	require.ErrorAs(t, err, &missing, "no current version: nothing encrypts, so nothing is judged")
}

// TestEnforce_EncryptJudgedAgainAtAdmission: Encrypt and EncryptBatch judge
// the stored-secret policy again at admission, under the key record's lock,
// on the version that then encrypts. A policy that stops allowing the key's
// AEAD between the first check and admission refuses the call, and the
// refused call counts no use.
func TestEnforce_EncryptJudgedAgainAtAdmission(t *testing.T) {
	verbs := map[string]func(context.Context, *XKMSService) error{
		"Encrypt": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "sealed", Plaintext: []byte("x")})
			return err
		},
		"EncryptBatch": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{Backend: "software", KeyID: "sealed", Items: []transport.EncryptBatchItem{{Plaintext: []byte("x")}}})
			return err
		},
	}
	for name, run := range verbs {
		t.Run(name, func(t *testing.T) {
			svc := keyManagementService(t)
			store, err := policystore.New(testutil.NewMemoryDAOFactory())
			require.NoError(t, err)
			svc.SetCryptoPolicyStore(store)
			ctx := ctxFor("acme")
			genKey(t, svc, "acme", "sealed", "aes-256-gcm", 0)
			_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "sealed", MaxOperations: 100})
			require.NoError(t, err)
			used := func() uint64 {
				report, err := svc.SafetyReport(ctx, &transport.SafetyReportRequest{})
				require.NoError(t, err)
				require.Len(t, report.AllItems, 1)
				return report.AllItems[0].OperationsUsed
			}

			require.NoError(t, run(ctx, svc), "no policy limits the key's AEAD")
			require.Equal(t, uint64(1), used(), "the admitted call counted its use")

			testHookEncryptBeforeAdmit = func() {
				testHookEncryptBeforeAdmit = nil
				_, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
					Use: string(cryptoagility.UseStoredSecret), Allowed: []string{string(types.AEADChaCha20Poly1305)},
				}}})
				require.NoError(t, err)
			}
			t.Cleanup(func() { testHookEncryptBeforeAdmit = nil })
			err = run(ctx, svc)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "the policy written before admission refuses the call")
			assert.Equal(t, uint64(1), used(), "the refused call counted no use")
		})
	}
}

// TestEnforce_RSARatedByItsModulus: an RSA signature name carries no
// modulus size; the key's modulus is rated, so a 128-bit minimum admits
// RSA-3072 and refuses RSA-2048 for creation, signing and verification.
func TestEnforce_RSARatedByItsModulus(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "rsa2048", "rsa", 2048)
	genKey(t, e.svc, "", "rsa3072", "rsa", 3072)
	sig2048 := sign(t, e.svc, "rsa2048", []byte("d"))
	ctx := context.Background()

	e.peMinStrength(t, cryptoagility.UseKeyServiceSignature, 128)
	resp, err := e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa3072", Data: []byte("d")})
	require.NoError(t, err, "RSA-3072 rates at 128 bits")
	got, err := verify(e.svc, "rsa3072", []byte("d"), resp.Signature, 0)
	require.NoError(t, err)
	assert.True(t, got.Valid)
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa3072", Data: []byte("d"), Hash: "SHA-256", Padding: "pss"})
	require.NoError(t, err, "PSS is rated by the modulus too")

	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa2048", Data: []byte("d")})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "RSA-2048 rates at 112 bits")
	_, err = verify(e.svc, "rsa2048", []byte("d"), sig2048.Signature, 0)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "rsa4096", KeyType: "signing", Algorithm: "rsa", KeySize: 4096})
	require.NoError(t, err, "RSA-4096 is created under a 128-bit minimum")
	_, err = e.svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "rsa2048b", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	e.peMinStrength(t, cryptoagility.UseKeyServiceSignature, 192)
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa3072", Data: []byte("d")})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "no RSA key reaches 192 bits")

	e.peMinStrength(t, cryptoagility.UseKeyServiceSignature, 112)
	_, err = e.svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "rsa2048", Data: []byte("d")})
	require.NoError(t, err, "RSA-2048 meets a 112-bit minimum")
}

func TestRSAModulusStrength(t *testing.T) {
	for bits, want := range map[int]int{512: 0, 1024: 80, 2048: 112, 3072: 128, 4096: 128, 7680: 192, 15360: 256} {
		assert.Equal(t, want, rsaModulusStrength(bits), "RSA-%d", bits)
	}
}

// TestEnforce_ByValueWrapNamesNoAESKey: the by-value wrap verbs run under
// the caller's public key or the backend's import key pair, never an AES
// key, so a size-named AES wrap or AES_GCM is refused even where the
// policy allows the name.
func TestEnforce_ByValueWrapNamesNoAESKey(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	for _, algorithm := range []types.KeyWrapAlgorithm{types.WrapAES128KWP, types.WrapAES256KWP, types.WrapAESGCM} {
		_, err := e.svc.WrapKey(ctx, &transport.WrapKeyRequest{Backend: "software", Algorithm: string(algorithm), KeyMaterial: make([]byte, 32)})
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "wrap %s", algorithm)
		_, err = e.svc.UnwrapKey(ctx, &transport.UnwrapKeyRequest{Backend: "software", Algorithm: string(algorithm), WrappedKeyMaterial: make([]byte, 40)})
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "unwrap %s", algorithm)
	}

	e.operator(t, cryptoagility.UseKeyServiceWrap, []string{string(types.WrapAES256KWP)})
	_, err := e.svc.WrapKey(ctx, &transport.WrapKeyRequest{Backend: "software", Algorithm: string(types.WrapAES256KWP), KeyMaterial: make([]byte, 32)})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a policy allowing the name does not make the wrap size-checked")
}

// TestEnforce_RotateKeyIsNewUse: a rotation creates a new version of the
// key's algorithm, refused while the policy allows none of its names; the
// key keeps the versions it has.
func TestEnforce_RotateKeyIsNewUse(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "rot", "ecdsa", 0)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})

	_, err := e.svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "rot"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	k, err := e.svc.resolveKeyIn(ctxFor(""), "software", "rot")
	require.NoError(t, err)
	cur, err := k.current()
	require.NoError(t, err)
	assert.Equal(t, uint32(1), cur.number, "a refused rotation makes no version")

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	assert.Equal(t, uint32(2), rotate(t, e.svc, "", "rot"))
}

// TestEnforce_RotateKeyJudgesTheMeasuredKey: a rotation is judged by the
// key the next version is made like, measured from the current version's
// public key, not by the listing, which the software backend reports as
// P-256 or RSA-2048 whatever the key's own curve or modulus.
func TestEnforce_RotateKeyJudgesTheMeasuredKey(t *testing.T) {
	e := newPolicyEnforcer(t)
	_, err := e.svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "rot-p384", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
	})
	require.NoError(t, err)
	genKey(t, e.svc, "", "rot-rsa3072", "rsa", 3072)

	e.peMinStrength(t, cryptoagility.UseKeyServiceSignature, 128)
	assert.Equal(t, uint32(2), rotate(t, e.svc, "", "rot-rsa3072"), "an RSA-3072 key meets a 128-bit minimum")
	e.peMinStrength(t, cryptoagility.UseKeyServiceSignature, 192)
	assert.Equal(t, uint32(2), rotate(t, e.svc, "", "rot-p384"), "a P-384 key meets a 192-bit minimum")
}

// TestEnforce_SignRefusesAKeyWithNoVersion: a governed sign request on a
// key with no current version is refused, never run unjudged.
func TestEnforce_SignRefusesAKeyWithNoVersion(t *testing.T) {
	e := newPolicyEnforcer(t)
	genKey(t, e.svc, "", "empty", "ecdsa", 0)
	k, err := e.svc.resolveKeyIn(ctxFor(""), "software", "empty")
	require.NoError(t, err)
	k.present = map[uint32]*types.KeyAttributes{}

	_, err = e.svc.permitSignature(context.Background(), k, signatureRequest{hash: "SHA-256"})
	require.NoError(t, err, "with no policy the call is not governed")

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	_, err = e.svc.permitSignature(context.Background(), k, signatureRequest{hash: "SHA-256"})
	require.Error(t, err, "a governed call on a key with no version is refused")
}
