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
	"slices"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/agilitytest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// conformingUses are the uses the key verbs enforce, each with its
// implementation. A use moves here from usesNotRun with the change that
// enforces it.
var conformingUses = map[cryptoagility.Use]func(t *testing.T, f policyFault) agilitytest.Config{
	cryptoagility.UseKeyServiceSignature: keyServiceSignatureConformance,
	cryptoagility.UseStoredSecret:        storedSecretConformance,
	cryptoagility.UseKeyServiceWrap:      keyServiceWrapConformance,
}

// usesNotRun are the uses this suite does not run, each with the reason. Not
// run does not mean not judged: some are judged by other code, with tests of
// its own.
var usesNotRun = map[cryptoagility.Use]string{
	cryptoagility.UseKeyReleaseWrap:             "pkg/keyrelease and pkg/keyprovider/dispersal judge it, not a key verb; pkg/xkms has no encapsulate verb",
	cryptoagility.UseEvidenceBindingDigest:      "pkg/keyrelease judges it, not a key verb",
	cryptoagility.UseMeasurementLogDigest:       "nothing in go-xkms judges it: a measurement log is read with the hash it names",
	cryptoagility.UseImageLayerKeyWrap:          "nothing in go-xkms wraps an image layer key; discovery only lists its names",
	cryptoagility.UseImageLayerCipher:           "nothing in go-xkms encrypts an image layer; discovery only lists its names",
	cryptoagility.UseStateDataKey:               "sdk/go/statekey judges it, not a key verb",
	cryptoagility.UseSignedDocument:             "the signers and verifiers of the documents judge it (pkg/image, pkg/attestation, pkg/config, SetDeviceSharePolicy); Sign and Verify are key-service-signature",
	cryptoagility.UseUnitCertificateKey:         "issuance judges the issuer's signature, not the key of the certificate",
	cryptoagility.UseUnitCertificateCurve:       "issuance judges the issuer's signature, not the key of the certificate",
	cryptoagility.UseCertificateIssuerSignature: "issuance judges the key of the issuer, not a name the call states, and no verb verifies a certificate by policy",
	cryptoagility.UseServiceAccountToken:        "pkg/kubernetes/tokensigner judges it by the policies of its configuration, not through a key verb, and verifies no token",
	cryptoagility.UseTransparencyLogSignature:   "CryptoPolicySet judges the log's signer by it when a policy is written; no key verb does",
	cryptoagility.UseLUKS2Cipher:                "pkg/luks judges it, not a key verb",
	cryptoagility.UseLUKS2KeySize:               "pkg/luks judges it, not a key verb",
	cryptoagility.UseLUKS2KDF:                   "pkg/luks judges it, not a key verb",
	cryptoagility.UseLUKS2Integrity:             "pkg/luks judges it, not a key verb",
	cryptoagility.UseChannelKeyExchange:         "nothing in go-xkms judges the groups of a channel by policy; discovery only lists them",
	cryptoagility.UseSeedSignature:              "nothing in go-xkms judges it: go-xkms signs no seed",
	cryptoagility.UseDevicePolicyStatement:      "nothing in go-xkms judges it: SetDeviceSharePolicy judges its signature as signed-document",
	cryptoagility.UseReferenceValue:             "nothing in go-xkms judges it: pkg/attestation/refvalue judges its signatures as signed-document",
	cryptoagility.UseDPoPProof:                  "nothing in go-xkms judges it: pkg/oidc signs every proof with ECDSA P-256 and asks no policy",
	cryptoagility.UseAccessTokenSignature:       "a use of the layers above: nothing in go-xkms judges it",
	cryptoagility.UseIDTokenSignature:           "a use of the layers above: nothing in go-xkms judges it",
	cryptoagility.UseImageSignature:             "a use of the layers above: nothing in go-xkms judges it; pkg/image signs as signed-document",
	cryptoagility.UseProvenanceSignature:        "a use of the layers above: nothing in go-xkms judges it",
	cryptoagility.UsePackageSignature:           "a use of the layers above: nothing in go-xkms judges it",
	cryptoagility.UseIPsecKeyExchange:           "a use of the layers above: nothing in go-xkms judges it",
	cryptoagility.UseIPsecAuthentication:        "a use of the layers above: nothing in go-xkms judges it",
}

// TestConformance_EveryUse runs the conformance suite on the key verbs, a
// use at a time: Sign and Verify for key-service-signature, Encrypt and
// Decrypt for stored-secret, WrapKeyByID and UnwrapKeyByID for
// key-service-wrap. It runs them on the software and quantum backends over every name of the use that
// has a call (conformanceNames), and again in FIPS 140 mode over the names
// that mode permits. A use in neither table fails it.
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
		conformance, run := conformingUses[use]
		reason, listed := usesNotRun[use]
		assert.NotEqual(t, run, listed, "use %s must be in one of conformingUses and usesNotRun", use)
		if !run {
			assert.NotEmpty(t, reason, "use %s is not run by the suite: say why", use)
			t.Logf("use %s is not run by the suite: %s", use, reason)
			continue
		}
		for fault, f := range policyFaults {
			t.Run(string(use)+"/"+fault, func(t *testing.T) { agilitytest.Run(t, conformance(t, f)) })
		}
	}
	assert.Len(t, uses, len(conformingUses)+len(usesNotRun), "a table lists a use pkg/cryptoagility does not have")
}

// refusedByFIPSModule are the names FIPS 140 mode refuses at run time. The
// identifier table marks only what go-xkms implements outside the module
// (Identifier.OutsideFIPSModule), so these are named here.
var refusedByFIPSModule = cryptoagility.NewSet(
	cryptoagility.Name(types.AEADChaCha20Poly1305),
	cryptoagility.Name(types.AEADXChaCha20Poly1305),
)

// notMade are the names of the uses of conformingUses that no key verb
// makes, each with the reason.
var notMade = map[cryptoagility.Use]map[cryptoagility.Name]string{
	cryptoagility.UseKeyServiceWrap: {
		cryptoagility.Name(types.WrapRSAAESKWSHA256): "WrapKeyByID has no such mechanism; it is the import wrap of the cloud backends",
	},
}

// conformanceNames are the names of the use this process supports: every
// name the identifier table has for the use's kinds is in calls or in
// notMade, and those of calls are the supported ones, less the names FIPS 140
// mode refuses when it is on.
func conformanceNames[C any](t *testing.T, use cryptoagility.Use, calls map[cryptoagility.Name]C) []cryptoagility.Name {
	t.Helper()
	var out []cryptoagility.Name
	seen := 0
	for _, id := range cryptoagility.Identifiers() {
		if !slices.Contains(use.Kinds(), id.Kind) {
			continue
		}
		_, made := calls[id.Name]
		reason, listed := notMade[use][id.Name]
		assert.NotEqual(t, made, listed, "use %s: %s must have a call or a reason in notMade", use, id.Name)
		switch {
		case !made:
			t.Logf("use %s: %s is not run: %s", use, id.Name, reason)
			continue
		case fips140.Enabled() && (id.OutsideFIPSModule || refusedByFIPSModule.Contains(id.Name)):
			t.Logf("use %s: %s is not run: FIPS 140 mode refuses it", use, id.Name)
		default:
			out = append(out, id.Name)
		}
		seen++
	}
	assert.Len(t, calls, seen, "use %s: a call has a name the identifier table does not", use)
	return out
}

// policyFault makes reading the policies of the service fail with err.
type policyFault func(t testing.TB, svc *XKMSService, err error)

// policyFaults are the two ways a service comes to have policies it cannot
// read. The suite runs once with each.
var policyFaults = map[string]policyFault{
	"the store did not open": func(_ testing.TB, svc *XKMSService, err error) {
		svc.SetCryptoPolicyStoreFailed(err)
	},
	"a read of the store fails": func(t testing.TB, svc *XKMSService, err error) {
		store, openErr := policystore.New(dao.NewStoreFactory(failingReadKV{qrdbsdk.NewMemoryKVStore(), err}))
		require.NoError(t, openErr)
		svc.SetCryptoPolicyStore(store)
	},
}

// failingReadKV opens like any store, and fails every read with err.
type failingReadKV struct {
	qrdbsdk.KVStore
	err error
}

func (kv failingReadKV) Get(context.Context, string) ([]byte, error)  { return nil, kv.err }
func (kv failingReadKV) Exists(context.Context, string) (bool, error) { return false, kv.err }

// enforce puts the policies in force on the service, in a store of their
// own. The tenant's is written first: the operator then narrows it, which is
// how a tenant policy comes to name something the operator's does not.
func (f policyFault) enforce(t testing.TB, svc *XKMSService, p agilitytest.Policies) {
	t.Helper()
	if p.Unreadable != nil {
		f(t, svc, p.Unreadable)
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

// keyServiceSignatureConformance is Sign and Verify. The names of one key differ
// in the hash the call states.
func keyServiceSignatureConformance(t *testing.T, f policyFault) agilitytest.Config {
	e, _ := peMLDSA(t)
	svc := e.svc
	_, err := svc.GenerateKey(ctxFor(""), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "p384", KeyType: "signing", Algorithm: "ecdsa", Curve: string(types.CurveP384),
	})
	require.NoError(t, err)
	genKey(t, svc, "", "ed25519", "ed25519", 0)
	genKey(t, svc, "", "rsa", "rsa", 2048)

	quantum, err := svc.LookupBackend("quantum")
	require.NoError(t, err)
	for key, alg := range map[string]types.QuantumAlgorithm{
		"pq44": types.QuantumAlgorithmMLDSA44, "pq87": types.QuantumAlgorithmMLDSA87,
	} {
		_, err = quantum.KeyProvider().GenerateKey(context.Background(), &types.KeyAttributes{
			CN: key, KeyType: types.KeyTypeSigning, StoreType: types.StoreQuantum,
			QuantumAttributes: &types.QuantumAttributes{Algorithm: alg},
		})
		require.NoError(t, err)
	}

	type call struct{ backend, key, hash, padding string }
	calls := map[cryptoagility.Name]call{
		cryptoagility.Name(types.SigECDSAWithSHA256):      {"software", "p384", "SHA-256", ""},
		cryptoagility.Name(types.SigECDSAWithSHA384):      {"software", "p384", "SHA-384", ""},
		cryptoagility.Name(types.SigECDSAWithSHA512):      {"software", "p384", "SHA-512", ""},
		cryptoagility.Name(types.SigEd25519):              {"software", "ed25519", "", ""},
		cryptoagility.Name(types.SigSHA256WithRSA):        {"software", "rsa", "SHA-256", ""},
		cryptoagility.Name(types.SigSHA384WithRSA):        {"software", "rsa", "SHA-384", ""},
		cryptoagility.Name(types.SigSHA512WithRSA):        {"software", "rsa", "SHA-512", ""},
		cryptoagility.Name(types.SigSHA256WithRSAPSS):     {"software", "rsa", "SHA-256", "pss"},
		cryptoagility.Name(types.SigSHA384WithRSAPSS):     {"software", "rsa", "SHA-384", "pss"},
		cryptoagility.Name(types.SigSHA512WithRSAPSS):     {"software", "rsa", "SHA-512", "pss"},
		cryptoagility.Name(types.QuantumAlgorithmMLDSA44): {"quantum", "pq44", "", ""},
		cryptoagility.Name(types.QuantumAlgorithmMLDSA65): {"quantum", "pq", "", ""},
		cryptoagility.Name(types.QuantumAlgorithmMLDSA87): {"quantum", "pq87", "", ""},
	}
	const use = cryptoagility.UseKeyServiceSignature
	data := []byte("document")
	return agilitytest.Config{
		Use:   use,
		Names: conformanceNames(t, use, calls),
		// The P-384 key bounds every hash, the 2048-bit modulus every RSA name.
		Strengths: map[cryptoagility.Name]int{
			cryptoagility.Name(types.SigECDSAWithSHA256):  128,
			cryptoagility.Name(types.SigECDSAWithSHA384):  192,
			cryptoagility.Name(types.SigECDSAWithSHA512):  192,
			cryptoagility.Name(types.SigSHA256WithRSA):    112,
			cryptoagility.Name(types.SigSHA384WithRSA):    112,
			cryptoagility.Name(types.SigSHA512WithRSA):    112,
			cryptoagility.Name(types.SigSHA256WithRSAPSS): 112,
			cryptoagility.Name(types.SigSHA384WithRSAPSS): 112,
			cryptoagility.Name(types.SigSHA512WithRSAPSS): 112,
		},
		Absent: map[cryptoagility.Class]string{
			cryptoagility.ClassHybrid: "Sign makes one signature with one key; no key verb makes a hybrid pair",
		},
		Make: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			f.enforce(t, svc, p)
			c := calls[name]
			resp, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: c.backend, KeyID: c.key, Data: data, Hash: c.hash, Padding: c.padding})
			if err != nil {
				return nil, err
			}
			return resp.Signature, nil
		},
		Verify: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			f.enforce(t, svc, p)
			c := calls[name]
			resp, err := svc.Verify(context.Background(), &transport.VerifyRequest{
				Backend: c.backend, KeyID: c.key, Data: data, Hash: c.hash, Padding: c.padding, Signature: product.([]byte),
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
			Names: []cryptoagility.Name{
				cryptoagility.Name(types.SigECDSAWithSHA256),
				cryptoagility.Name(types.SigECDSAWithSHA384),
				cryptoagility.Name(types.SigECDSAWithSHA512),
			},
			Choose: func(t testing.TB, p agilitytest.Policies) (cryptoagility.Name, error) {
				f.enforce(t, svc, p)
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
func storedSecretConformance(t *testing.T, f policyFault) agilitytest.Config {
	svc := newPolicyEnforcer(t).svc
	const use = cryptoagility.UseStoredSecret
	algorithms := map[cryptoagility.Name]types.SymmetricAlgorithm{}
	for _, alg := range []types.SymmetricAlgorithm{
		types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM,
		types.SymmetricChaCha20Poly1305, types.SymmetricXChaCha20Poly1305,
	} {
		name, ok := aeadName(alg)
		require.True(t, ok, alg)
		algorithms[name] = alg
	}
	names := conformanceNames(t, use, algorithms)
	for _, n := range names {
		genKey(t, svc, "", string(n), string(algorithms[n]), 0)
	}
	return agilitytest.Config{
		Use:   use,
		Names: names,
		Make: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			f.enforce(t, svc, p)
			return peEncrypt(svc, string(name))
		},
		Verify: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			f.enforce(t, svc, p)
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
func keyServiceWrapConformance(t *testing.T, f policyFault) agilitytest.Config {
	svc := newPolicyEnforcer(t).svc
	genKey(t, svc, "", "kek-aes", "aes-256-gcm", 0)
	genKey(t, svc, "", "kek-rsa", "rsa", 2048)
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "target", KeyType: "secret", Algorithm: "aes-256-gcm", Exportable: true,
	})
	require.NoError(t, err)
	secret, err := peEncrypt(svc, "target")
	require.NoError(t, err)

	const use = cryptoagility.UseKeyServiceWrap
	keks := map[cryptoagility.Name]string{
		cryptoagility.Name(types.WrapAESKWP):        "kek-aes",
		cryptoagility.Name(types.WrapAES256KWP):     "kek-aes",
		cryptoagility.Name(types.WrapAESGCM):        "kek-aes",
		cryptoagility.Name(types.WrapRSAOAEPSHA256): "kek-rsa",
		cryptoagility.Name(types.WrapRSAOAEPSHA384): "kek-rsa",
		cryptoagility.Name(types.WrapRSAOAEPSHA512): "kek-rsa",
	}
	recovered := 0
	return agilitytest.Config{
		Use:   use,
		Names: conformanceNames(t, use, keks),
		// kek-aes has 256 bits, kek-rsa a 2048-bit modulus.
		Strengths: map[cryptoagility.Name]int{
			cryptoagility.Name(types.WrapAESKWP):        256,
			cryptoagility.Name(types.WrapAES256KWP):     256,
			cryptoagility.Name(types.WrapAESGCM):        256,
			cryptoagility.Name(types.WrapRSAOAEPSHA256): 112,
			cryptoagility.Name(types.WrapRSAOAEPSHA384): 112,
			cryptoagility.Name(types.WrapRSAOAEPSHA512): 112,
		},
		Absent: map[cryptoagility.Class]string{
			cryptoagility.ClassPostQuantum: "no ML-KEM key wrap is implemented",
			cryptoagility.ClassHybrid:      "no hybrid key wrap is implemented",
		},
		Make: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			f.enforce(t, svc, p)
			return svc.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
				WrappingKeyBackend: "software", WrappingKeyID: keks[name],
				TargetKeyBackend: "software", TargetKeyID: "target", Algorithm: string(name),
			})
		},
		Verify: func(t testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			f.enforce(t, svc, p)
			recovered++
			id := fmt.Sprintf("recovered-%d", recovered)
			_, err := svc.UnwrapKeyByID(context.Background(), &transport.UnwrapKeyByIDRequest{
				WrappedKey:           product.(*transport.WrapKeyByIDResponse).WrappedKey,
				UnwrappingKeyBackend: "software", UnwrappingKeyID: keks[name], Algorithm: string(name),
				TargetKeyBackend: "software", TargetKeyID: id,
				TargetKeyType: "aes", TargetExportable: true,
			})
			if err != nil {
				return err
			}
			// Only the key that was wrapped decrypts what it encrypted.
			resp, err := peDecrypt(svc, id, secret)
			if err != nil {
				return fmt.Errorf("the key recovered from %s does not decrypt: %w", name, err)
			}
			if string(resp.Plaintext) != "secret" {
				return fmt.Errorf("the key recovered from %s decrypted to %q", name, resp.Plaintext)
			}
			return nil
		},
		NoChoice: "every wrap call states its algorithm",
	}
}
