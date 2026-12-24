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

package xkms

import (
	"context"
	"crypto/fips140"
	"fmt"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/agilitytest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// conformingUses are the uses the key verbs enforce, each with its
// implementation. A use moves here from unenforcedUses with the change that
// enforces it.
var conformingUses = map[cryptoagility.Use]func(t *testing.T) agilitytest.Config{
	cryptoagility.UseSignedDocument: signedDocumentConformance,
	cryptoagility.UseStoredSecret:   storedSecretConformance,
	cryptoagility.UseKeyServiceWrap: keyServiceWrapConformance,
}

// unenforcedUses are the uses the key verbs do not enforce, each with the
// reason.
var unenforcedUses = map[cryptoagility.Use]string{
	cryptoagility.UseKeyReleaseWrap:             "pkg/keyrelease wraps with one fixed suite and reads no policy; pkg/xkms has no encapsulate verb",
	cryptoagility.UseEvidenceBindingDigest:      "no code judges it by policy yet",
	cryptoagility.UseMeasurementLogDigest:       "no code judges it by policy yet",
	cryptoagility.UseImageLayerKeyWrap:          "pkg/image reads no policy yet; it joins with the enforcement in stored choices",
	cryptoagility.UseImageLayerCipher:           "pkg/image reads no policy yet; it joins with the enforcement in stored choices",
	cryptoagility.UseStateDataKey:               "no code judges it by policy yet",
	cryptoagility.UseUnitCertificateKey:         "issuance judges the issuer's signature, not the key of the certificate",
	cryptoagility.UseUnitCertificateCurve:       "issuance judges the issuer's signature, not the key of the certificate",
	cryptoagility.UseCertificateIssuerSignature: "issuance refuses an issuer outside the policy as not configured, not with ErrNoAllowedAlgorithm, and no verb verifies a certificate by policy",
	cryptoagility.UseServiceAccountToken:        "pkg/kubernetes/tokensigner judges it by the policies of its configuration, not through a key verb, and verifies no token",
	cryptoagility.UseTransparencyLogSignature:   "a policy write is judged against the log's signer; signing a log head reads no policy",
	cryptoagility.UseLUKS2Cipher:                "pkg/luks reads no policy yet; it joins with the enforcement in stored choices",
	cryptoagility.UseLUKS2KeySize:               "pkg/luks reads no policy yet; it joins with the enforcement in stored choices",
	cryptoagility.UseLUKS2KDF:                   "pkg/luks reads no policy yet; it joins with the enforcement in stored choices",
	cryptoagility.UseLUKS2Integrity:             "pkg/luks reads no policy yet; it joins with the enforcement in stored choices",
}

// TestConformance_EveryUse runs the conformance suite on every use the key
// verbs enforce, over every name this build supports, and again over the
// FIPS set in FIPS 140 mode. A use in neither table fails it.
func TestConformance_EveryUse(t *testing.T) {
	t.Run("build", conformanceEveryUse)
	t.Run("FIPS", func(t *testing.T) {
		if runUnderFIPS140(t, "only") {
			conformanceEveryUse(t)
		}
	})
}

func conformanceEveryUse(t *testing.T) {
	uses := cryptoagility.Uses()
	for _, use := range uses {
		conformance, enforced := conformingUses[use]
		reason, listed := unenforcedUses[use]
		assert.NotEqual(t, enforced, listed, "use %s must be in one of conformingUses and unenforcedUses", use)
		if !enforced {
			assert.NotEmpty(t, reason, "use %s is not enforced: say why", use)
			t.Logf("use %s is not enforced: %s", use, reason)
			continue
		}
		t.Run(string(use), func(t *testing.T) { agilitytest.Run(t, conformance(t)) })
	}
	assert.Len(t, uses, len(conformingUses)+len(unenforcedUses), "a table lists a use pkg/cryptoagility does not have")
}

// refusedByFIPSModule are the names FIPS 140 mode refuses at run time. The
// identifier table marks only what go-xkms implements outside the module
// (Identifier.OutsideFIPSModule), so these are named here.
var refusedByFIPSModule = cryptoagility.NewSet(
	cryptoagility.Name(types.AEADChaCha20Poly1305),
	cryptoagility.Name(types.AEADXChaCha20Poly1305),
)

// conformanceNames are the names of the use this process supports: all of
// them, less those FIPS 140 mode refuses when it is on.
func conformanceNames(t *testing.T, use cryptoagility.Use, names ...cryptoagility.Name) []cryptoagility.Name {
	t.Helper()
	var out []cryptoagility.Name
	for _, n := range names {
		kind, err := use.KindOf(n)
		require.NoError(t, err)
		id, err := cryptoagility.Lookup(kind, n)
		require.NoError(t, err)
		if !fips140.Enabled() || !id.OutsideFIPSModule && !refusedByFIPSModule.Contains(n) {
			out = append(out, n)
		}
	}
	return out
}

// enforce puts the policies in force on the service, in a store of their
// own. The tenant's is written first: the operator then narrows it, which is
// how a tenant policy comes to name something the operator's does not.
func enforce(t testing.TB, svc *XKMSService, p agilitytest.Policies) {
	t.Helper()
	if p.Unreadable != nil {
		svc.SetCryptoPolicyStoreFailed(p.Unreadable)
		return
	}
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	if p.Tenant != nil {
		_, err = store.PutTenant(systemCtx(), qrdbsdk.SystemTenantID, 0, p.Tenant)
		require.NoError(t, err)
	}
	if p.Operator != nil {
		_, err = store.PutOperator(systemCtx(), 0, p.Operator)
		require.NoError(t, err)
	}
	svc.SetCryptoPolicyStore(store)
}

// signedDocumentConformance is Sign and Verify. The names of one key differ
// in the hash the call states.
func signedDocumentConformance(t *testing.T) agilitytest.Config {
	e, _ := peMLDSA(t)
	svc := e.svc
	_, err := svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "p384", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
	})
	require.NoError(t, err)
	genKey(t, svc, "", "ed25519", "ed25519", 0)
	genKey(t, svc, "", "rsa", "rsa", 2048)

	type call struct{ backend, key, hash string }
	calls := map[cryptoagility.Name]call{
		cryptoagility.Name(types.SigECDSAWithSHA256):      {"software", "p384", "SHA-256"},
		cryptoagility.Name(types.SigECDSAWithSHA384):      {"software", "p384", "SHA-384"},
		cryptoagility.Name(types.SigECDSAWithSHA512):      {"software", "p384", "SHA-512"},
		cryptoagility.Name(types.SigEd25519):              {"software", "ed25519", ""},
		cryptoagility.Name(types.SigSHA256WithRSA):        {"software", "rsa", "SHA-256"},
		cryptoagility.Name(types.QuantumAlgorithmMLDSA65): {"quantum", "pq", ""},
	}
	ecdsaNames := []cryptoagility.Name{
		cryptoagility.Name(types.SigECDSAWithSHA256),
		cryptoagility.Name(types.SigECDSAWithSHA384),
		cryptoagility.Name(types.SigECDSAWithSHA512),
	}
	const use = cryptoagility.UseSignedDocument
	data := []byte("document")
	return agilitytest.Config{
		Use: use,
		Names: conformanceNames(t, use, append(ecdsaNames,
			cryptoagility.Name(types.SigEd25519),
			cryptoagility.Name(types.SigSHA256WithRSA),
			cryptoagility.Name(types.QuantumAlgorithmMLDSA65))...),
		Absent: map[cryptoagility.Class]string{
			cryptoagility.ClassHybrid: "Sign makes one signature with one key; no key verb makes a hybrid pair",
		},
		Make: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			enforce(t, svc, p)
			c := calls[name]
			resp, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: c.backend, KeyID: c.key, Data: data, Hash: c.hash})
			if err != nil {
				return nil, err
			}
			return resp.Signature, nil
		},
		Verify: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			enforce(t, svc, p)
			c := calls[name]
			resp, err := svc.Verify(context.Background(), &transport.VerifyRequest{
				Backend: c.backend, KeyID: c.key, Data: data, Hash: c.hash, Signature: product.([]byte),
			})
			if err != nil {
				return err
			}
			if !resp.Valid {
				return fmt.Errorf("the %s signature does not verify", name)
			}
			return nil
		},
		Choice: &agilitytest.Choice{
			// A Sign that omits the hash takes SHA-256 when it may.
			Default: cryptoagility.Name(types.SigECDSAWithSHA256),
			Names:   ecdsaNames,
			Choose: func(t testing.TB, p agilitytest.Policies) (cryptoagility.Name, error) {
				enforce(t, svc, p)
				resp, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "p384", Data: data})
				if err != nil {
					return "", err
				}
				return cryptoagility.Name("ECDSA-" + strings.ReplaceAll(resp.Hash, "-", "")), nil
			},
		},
	}
}

// storedSecretConformance is Encrypt and Decrypt, with a key per AEAD.
func storedSecretConformance(t *testing.T) agilitytest.Config {
	svc := newPolicyEnforcer(t).svc
	const use = cryptoagility.UseStoredSecret
	algorithms := map[cryptoagility.Name]types.SymmetricAlgorithm{}
	var all []cryptoagility.Name
	for _, alg := range []types.SymmetricAlgorithm{
		types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM,
		types.SymmetricChaCha20Poly1305, types.SymmetricXChaCha20Poly1305,
	} {
		name, ok := aeadName(alg)
		require.True(t, ok, alg)
		algorithms[name] = alg
		all = append(all, name)
	}
	names := conformanceNames(t, use, all...)
	for _, n := range names {
		genKey(t, svc, "", string(n), string(algorithms[n]), 0)
	}
	return agilitytest.Config{
		Use:   use,
		Names: names,
		Make: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			enforce(t, svc, p)
			return peEncrypt(svc, string(name))
		},
		Verify: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			enforce(t, svc, p)
			resp, err := peDecrypt(svc, string(name), product.(*transport.EncryptResponse))
			if err != nil {
				return err
			}
			if string(resp.Plaintext) != "secret" {
				return fmt.Errorf("%s decrypted to %q", name, resp.Plaintext)
			}
			return nil
		},
		NoChoice: "Encrypt runs the AEAD of the key it names",
	}
}

// keyServiceWrapConformance is WrapKeyByID and UnwrapKeyByID.
func keyServiceWrapConformance(t *testing.T) agilitytest.Config {
	svc := newPolicyEnforcer(t).svc
	genKey(t, svc, "", "kek-aes", "aes-256-gcm", 0)
	genKey(t, svc, "", "kek-rsa", "rsa", 2048)
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true,
	})
	require.NoError(t, err)

	const use = cryptoagility.UseKeyServiceWrap
	keks := map[cryptoagility.Name]string{
		cryptoagility.Name(types.WrapAESKWP):        "kek-aes",
		cryptoagility.Name(types.WrapAES256KWP):     "kek-aes",
		cryptoagility.Name(types.WrapAESGCM):        "kek-aes",
		cryptoagility.Name(types.WrapRSAOAEPSHA256): "kek-rsa",
	}
	recovered := 0
	return agilitytest.Config{
		Use: use,
		Names: conformanceNames(t, use,
			cryptoagility.Name(types.WrapAESKWP), cryptoagility.Name(types.WrapAES256KWP),
			cryptoagility.Name(types.WrapAESGCM), cryptoagility.Name(types.WrapRSAOAEPSHA256)),
		Absent: map[cryptoagility.Class]string{
			cryptoagility.ClassPostQuantum: "no ML-KEM key wrap is implemented",
			cryptoagility.ClassHybrid:      "no hybrid key wrap is implemented",
		},
		Make: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			enforce(t, svc, p)
			return svc.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
				WrappingKeyBackend: "software", WrappingKeyID: keks[name],
				TargetKeyBackend: "software", TargetKeyID: "target", Algorithm: string(name),
			})
		},
		Verify: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			enforce(t, svc, p)
			recovered++
			_, err := svc.UnwrapKeyByID(context.Background(), &transport.UnwrapKeyByIDRequest{
				WrappedKey:           product.(*transport.WrapKeyByIDResponse).WrappedKey,
				UnwrappingKeyBackend: "software", UnwrappingKeyID: keks[name], Algorithm: string(name),
				TargetKeyBackend: "software", TargetKeyID: fmt.Sprintf("recovered-%d", recovered),
				TargetKeyType: "aes", TargetExportable: true,
			})
			return err
		},
		NoChoice: "every wrap call states its algorithm",
	}
}
