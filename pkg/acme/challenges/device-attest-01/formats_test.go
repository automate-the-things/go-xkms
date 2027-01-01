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

package deviceattest01

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

const testFormat AttestationFormat = "test/registered"

// testEntry is a format that exists in test code only.
func testEntry(verify evidenceVerifier) format.Entry {
	return format.Entry{
		Name:     format.Name(testFormat),
		Class:    "test",
		Claims:   map[string]claims.Class{"key_origin": claims.ClassVerified},
		Verifier: FormatVerifier(verify),
	}
}

func TestFormats_ComeFromTheRegistry(t *testing.T) {
	ctx := context.Background()

	t.Run("the shipped formats are tpm and dice", func(t *testing.T) {
		reg, err := NewFormats()
		require.NoError(t, err)
		assert.Equal(t, []format.Name{"dice", "tpm"}, reg.Names())
		class, ok := reg.Class(format.Name(FormatTPM))
		require.True(t, ok)
		assert.Equal(t, "tpm", class)
	})

	t.Run("a format the registry lacks is refused by name", func(t *testing.T) {
		reg := format.NewRegistry()
		require.NoError(t, reg.Register(FormatEntries()[0])) // tpm only
		obj := structurallyValidTPMObject()
		obj.Format = FormatDICE.String()

		_, err := VerifyAttestationIn(ctx, reg, &mockCA{}, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, ErrInvalidAttestationFormat)
		require.ErrorIs(t, err, format.ErrUnknownFormat)
		var fe *format.Error
		require.True(t, errors.As(err, &fe))
		assert.Equal(t, format.Name("dice"), fe.Format)
		assert.False(t, ValidateAttestationFormatIn(reg, FormatDICE))
	})

	t.Run("an unknown format is named by the default registry", func(t *testing.T) {
		obj := structurallyValidTPMObject()
		obj.Format = "apple"
		_, err := VerifyAttestation(ctx, &mockCA{}, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, ErrInvalidAttestationFormat)
		assert.Contains(t, err.Error(), `"apple"`)
	})

	t.Run("a registered format verifies with its own verifier", func(t *testing.T) {
		var got *Evidence
		reg := format.NewRegistry()
		require.NoError(t, reg.Register(testEntry(func(_ context.Context, obj *AttestationObject, v AttestationVerifier, keyAuth string) (*VerifiedAttestation, map[string]claims.Class, error) {
			got = &Evidence{Object: obj, Verifier: v, KeyAuthorization: keyAuth}
			return &VerifiedAttestation{}, nil, nil
		})))
		obj := structurallyValidTPMObject()
		obj.Format = testFormat.String()
		ca := &mockCA{}

		verified, err := VerifyAttestationIn(ctx, reg, ca, attestationPayload(t, obj), "keyauth")
		require.NoError(t, err)
		assert.Equal(t, testFormat, verified.Format)
		assert.Equal(t, "keyauth", verified.KeyAuthorization)
		require.NotNil(t, got)
		assert.Equal(t, "keyauth", got.KeyAuthorization)
		assert.Same(t, ca, got.Verifier)
		assert.True(t, ValidateAttestationFormatIn(reg, testFormat))

		// The default registry does not hold the test format.
		_, err = VerifyAttestation(ctx, ca, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, ErrInvalidAttestationFormat)
		assert.False(t, ValidateAttestationFormat(testFormat))
	})

	t.Run("a format's refusal is kept", func(t *testing.T) {
		cause := errors.New("evidence refused")
		reg := format.NewRegistry()
		require.NoError(t, reg.Register(testEntry(func(context.Context, *AttestationObject, AttestationVerifier, string) (*VerifiedAttestation, map[string]claims.Class, error) {
			return nil, nil, cause
		})))
		obj := structurallyValidTPMObject()
		obj.Format = testFormat.String()
		_, err := VerifyAttestationIn(ctx, reg, &mockCA{}, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, cause)
		assert.NotErrorIs(t, err, ErrInvalidAttestationFormat)
	})

	t.Run("a registered format without a verifier is refused by name", func(t *testing.T) {
		e := testEntry(nil)
		e.Verifier = nil
		reg := format.NewRegistry()
		require.NoError(t, reg.Register(e))
		obj := structurallyValidTPMObject()
		obj.Format = testFormat.String()
		_, err := VerifyAttestationIn(ctx, reg, &mockCA{}, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, ErrInvalidAttestationFormat)
		require.ErrorIs(t, err, format.ErrNoVerifier)
		assert.False(t, ValidateAttestationFormatIn(reg, testFormat))
	})

	t.Run("a verifier that returns nothing is refused", func(t *testing.T) {
		reg := format.NewRegistry()
		require.NoError(t, reg.Register(testEntry(func(context.Context, *AttestationObject, AttestationVerifier, string) (*VerifiedAttestation, map[string]claims.Class, error) {
			return nil, nil, nil
		})))
		obj := structurallyValidTPMObject()
		obj.Format = testFormat.String()
		_, err := VerifyAttestationIn(ctx, reg, &mockCA{}, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, ErrInvalidAttestationObject)
	})
}

// diceEvidence is genuine "dice" evidence for diceKeyAuth, as the registry
// hands it to the format's verifier.
func diceEvidence(t *testing.T) format.Evidence {
	t.Helper()
	leafDER, aliasKey := newDICEAlias(t, DICENonce(diceKeyAuth))
	return format.Evidence{
		Format: format.Name(FormatDICE),
		Nonce:  []byte(diceKeyAuth),
		Body: &Evidence{
			Object:           diceLeafObject(leafDER),
			Verifier:         provisionedFor(t, aliasKey),
			KeyAuthorization: diceKeyAuth,
		},
	}
}

// TestFormatVerifier_NonceIsTheKeyAuthorization: genuine evidence offered for
// another nonce than the key authorization it answers is refused (#3491).
func TestFormatVerifier_NonceIsTheKeyAuthorization(t *testing.T) {
	reg, err := NewFormats()
	require.NoError(t, err)
	ev := diceEvidence(t)
	_, err = reg.Verify(context.Background(), ev)
	require.NoError(t, err)

	for name, nonce := range map[string][]byte{"another nonce": []byte("another"), "no nonce": nil} {
		t.Run(name, func(t *testing.T) {
			changed := ev
			changed.Nonce = nonce
			_, err := reg.Verify(context.Background(), changed)
			require.ErrorIs(t, err, ErrInvalidAttestationObject)
		})
	}
}

// TestFormatVerifier_NoAttestationVerifierIsRefused: evidence that brings no
// server policy is refused, not dereferenced (#3491).
func TestFormatVerifier_NoAttestationVerifierIsRefused(t *testing.T) {
	reg, err := NewFormats()
	require.NoError(t, err)
	for _, name := range []AttestationFormat{FormatTPM, FormatDICE} {
		t.Run(name.String(), func(t *testing.T) {
			ev := diceEvidence(t)
			ev.Format = format.Name(name)
			ev.Body = &Evidence{Object: structurallyValidTPMObject(), KeyAuthorization: diceKeyAuth}
			_, err := reg.Verify(context.Background(), ev)
			require.ErrorIs(t, err, ErrNoAttestationVerifier)
		})
	}
}

// TestFormatVerifier_ReturnsTheClaimsItEstablished: a result carries the
// claims the verification established and no other, and the registry holds
// them to the ones the format declares (#3491).
func TestFormatVerifier_ReturnsTheClaimsItEstablished(t *testing.T) {
	t.Run("dice", func(t *testing.T) {
		reg, err := NewFormats()
		require.NoError(t, err)
		result, err := reg.Verify(context.Background(), diceEvidence(t))
		require.NoError(t, err)
		assert.Equal(t, map[string]claims.Class{
			"firmware_stages": claims.ClassEndorsed,
		}, result.Claims)
	})

	t.Run("dice with a root type and no firmware measurement", func(t *testing.T) {
		assert.Equal(t, map[string]claims.Class{}, diceClaims(&VerifiedAttestation{RootType: dice.RootTypeHardware}))
	})

	t.Run("tpm", func(t *testing.T) {
		object, keyAuth := validTPMObject(t)
		reg, err := NewFormats()
		require.NoError(t, err)
		result, err := reg.Verify(context.Background(), format.Evidence{
			Format: format.Name(FormatTPM),
			Nonce:  []byte(keyAuth),
			Body:   &Evidence{Object: object, Verifier: &mockCA{}, KeyAuthorization: keyAuth},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]claims.Class{
			"key_origin":         claims.ClassVerified,
			"ak_certificate_pem": claims.ClassEndorsed,
		}, result.Claims)
	})

	// The certification of a key the TPM did not make, or whose making its
	// attributes do not prove, verifies: only the origin is not claimed.
	for name, bend := range map[string]func(*gotpm.TPMAObject){
		"sensitiveDataOrigin clear": func(a *gotpm.TPMAObject) { a.SensitiveDataOrigin = false },
		"fixedTPM clear":            func(a *gotpm.TPMAObject) { a.FixedTPM = false },
		"fixedParent clear":         func(a *gotpm.TPMAObject) { a.FixedParent = false },
		"an imported key": func(a *gotpm.TPMAObject) {
			a.SensitiveDataOrigin, a.FixedTPM, a.FixedParent = false, false, false
		},
	} {
		t.Run("tpm, "+name, func(t *testing.T) {
			object, keyAuth := tpmObjectWith(t, bend)
			reg, err := NewFormats()
			require.NoError(t, err)
			result, err := reg.Verify(context.Background(), format.Evidence{
				Format: format.Name(FormatTPM),
				Nonce:  []byte(keyAuth),
				Body:   &Evidence{Object: object, Verifier: &mockCA{}, KeyAuthorization: keyAuth},
			})
			require.NoError(t, err)
			assert.Equal(t, map[string]claims.Class{"ak_certificate_pem": claims.ClassEndorsed}, result.Claims)
		})
	}

	t.Run("a claim the format does not declare is refused", func(t *testing.T) {
		entry := FormatEntries()[1] // dice
		entry.Claims = map[string]claims.Class{"key_origin": claims.ClassVerified}
		reg := format.NewRegistry()
		require.NoError(t, reg.Register(entry))
		_, err := reg.Verify(context.Background(), diceEvidence(t))
		require.ErrorIs(t, err, format.ErrUndeclaredClaim)
	})
}

// diceRecordEvidence is genuine "dice" evidence whose alias declares info,
// from a device registered by a DeviceID certificate under a DICE root
// (endorsed) or by its raw DeviceID key.
func diceRecordEvidence(t *testing.T, endorsed bool, info *dice.TcbInfo) format.Evidence {
	t.Helper()
	var leaf *x509.Certificate
	var verifier *TrustAnchorVerifier
	if endorsed {
		fixture := newDICEFixture(t, nil, true, false, false)
		leaf = mintAliasWithTcbInfo(t, &fixture.key.PublicKey, fixture.deviceID, fixture.key, x509.ECDSAWithSHA256, info)
		verifier = fixture.verifier(t, DICEPolicy{PermittedFlags: dice.OperationalFlags{NotSecure: true}})
	} else {
		key := newP256Key(t)
		leaf = mintAliasWithTcbInfo(t, &key.PublicKey, nil, key, x509.ECDSAWithSHA256, info)
		verifier = rootTypeVerifier(t, leaf)
	}
	return format.Evidence{
		Format: format.Name(FormatDICE),
		Nonce:  []byte(diceKeyAuth),
		Body:   &Evidence{Object: diceLeafObject(leaf.Raw), Verifier: verifier, KeyAuthorization: diceKeyAuth},
	}
}

// TestFormatVerifier_DICEReportsNoKeyOrigin: neither kind of provisioning
// record says where the device's key was made, so no "dice" result claims it
// and the format does not declare it.
func TestFormatVerifier_DICEReportsNoKeyOrigin(t *testing.T) {
	reg := shippedFormats(t)
	entry, err := reg.Lookup(format.Name(FormatDICE))
	require.NoError(t, err)
	assert.NotContains(t, entry.Claims, claimKeyOrigin)

	for name, endorsed := range map[string]bool{"a raw DeviceID key": false, "an endorsed DeviceID certificate": true} {
		t.Run(name, func(t *testing.T) {
			ev := diceRecordEvidence(t, endorsed, rootTypeAliasInfo(t, dice.RootTypeHardware, false))
			result, err := reg.Verify(context.Background(), ev)
			require.NoError(t, err)
			assert.NotContains(t, result.Claims, claimKeyOrigin)
			assert.Contains(t, result.Claims, claimFirmwareStages)
		})
	}
}

// TestFormatVerifier_DICERootTypeIsNoRootClass: where a device keeps its
// secret is no manifest root class, whatever it declares, so the root type
// stays in the detail and no root_class is claimed.
func TestFormatVerifier_DICERootTypeIsNoRootClass(t *testing.T) {
	reg := shippedFormats(t)
	entry, err := reg.Lookup(format.Name(FormatDICE))
	require.NoError(t, err)
	assert.NotContains(t, entry.Claims, "root_class")

	for root, info := range map[dice.RootType]*dice.TcbInfo{
		dice.RootTypeSoftware:   rootTypeAliasInfo(t, dice.RootTypeSoftware, true),
		dice.RootTypeHardware:   rootTypeAliasInfo(t, dice.RootTypeHardware, false),
		dice.RootTypeUnreported: {Vendor: "Automate The Things"},
	} {
		t.Run(root.String(), func(t *testing.T) {
			result, err := reg.Verify(context.Background(), diceRecordEvidence(t, true, info))
			require.NoError(t, err)
			assert.NotContains(t, result.Claims, "root_class")
			verified, ok := result.Detail.(*VerifiedAttestation)
			require.True(t, ok)
			assert.Equal(t, root, verified.RootType)
		})
	}
}

// The "tpm" entry is the server's one format of TPM evidence, so the roots a
// TPM quote is anchored in are the ones it declares, without the launch log's.
func TestFormatEntries_TPMDeclaresTheQuoteRoots(t *testing.T) {
	reg, err := NewFormats()
	require.NoError(t, err)
	assert.Equal(t, []string{"ak-root", "ek-root"}, reg.RootPurposes("tpm"))
}

// TestTypedNilTrustPolicyIsNoTrustPolicy: a nil *TrustAnchorVerifier inside
// the interface is refused as a nil verifier is, by a format's own check and
// by VerifyAttestationIn, for each shipped format.
func TestTypedNilTrustPolicyIsNoTrustPolicy(t *testing.T) {
	reg := shippedFormats(t)
	tpmObject, tpmKeyAuth := validTPMObject(t)
	diceBody, ok := diceEvidence(t).Body.(*Evidence)
	require.True(t, ok)

	for name, evidence := range map[AttestationFormat]Evidence{
		FormatTPM:  {Object: tpmObject, KeyAuthorization: tpmKeyAuth},
		FormatDICE: {Object: diceBody.Object, KeyAuthorization: diceBody.KeyAuthorization},
	} {
		for kind, verifier := range map[string]AttestationVerifier{
			"nil":                        nil,
			"a nil *TrustAnchorVerifier": (*TrustAnchorVerifier)(nil),
		} {
			t.Run(string(name)+" with "+kind, func(t *testing.T) {
				body := evidence
				body.Verifier = verifier
				_, err := reg.Verify(context.Background(), format.Evidence{
					Format: format.Name(name), Nonce: []byte(body.KeyAuthorization), Body: &body,
				})
				require.ErrorIs(t, err, ErrNoAttestationVerifier)

				// Refused before the payload is read.
				verified, err := VerifyAttestationIn(context.Background(), reg, verifier, []byte("no request"), body.KeyAuthorization)
				require.ErrorIs(t, err, ErrNoAttestationVerifier)
				assert.Nil(t, verified)
			})
		}
	}
}

// TestBindCSRKeyIn_ARegisteredFormatBindsByItsOwnRule: finalization binds a
// record by its format's registry entry, not by a fixed table,
// and refuses by name a format the registry no longer verifies (#3425).
func TestBindCSRKeyIn_ARegisteredFormatBindsByItsOwnRule(t *testing.T) {
	leafDER, aliasKey := newDICEAlias(t, DICENonce(diceKeyAuth))
	dice, err := VerifyAttestation(context.Background(), provisionedFor(t, aliasKey), attestationPayload(t, diceLeafObject(leafDER)), diceKeyAuth)
	require.NoError(t, err)
	software, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// The same verified evidence, recorded under a format registered at run
	// time whose binding rule is the dice one.
	registered := *dice
	registered.Format = testFormat
	bound := 0
	entry := testEntry(verifyDICEAttestation)
	entry.Verifier = CSRBindingFormatVerifier(verifyDICEAttestation, diceEvidenceIdentity, func(v *VerifiedAttestation, csr *x509.CertificateRequest) error {
		bound++
		asDICE := *v
		asDICE.Format = FormatDICE
		return bindByInvariants(diceCSREvidence)(&asDICE, csr)
	})
	reg, err := NewFormats()
	require.NoError(t, err)
	require.NoError(t, reg.Register(entry))

	t.Run("the format's own rule binds", func(t *testing.T) {
		require.NoError(t, registered.BindCSRKeyIn(reg, csrFor(t, aliasKey)))
		assert.Equal(t, 1, bound, "the registered format's binder ran")
		assert.ErrorIs(t, registered.BindCSRKeyIn(reg, csrFor(t, software)), attestation.ErrKeyNotBound)
		assert.True(t, registered.bindsThroughTheCSRIn(reg))
	})

	t.Run("a format the registry does not hold is refused by name", func(t *testing.T) {
		err := registered.BindCSRKey(csrFor(t, aliasKey))
		require.ErrorIs(t, err, ErrKeyBindingUnavailable)
		require.ErrorIs(t, err, format.ErrUnknownFormat)
		var fe *format.Error
		require.True(t, errors.As(err, &fe))
		assert.Equal(t, format.Name(testFormat), fe.Format)

		// A dice record, after dice left the registry.
		tpmOnly := format.NewRegistry()
		require.NoError(t, tpmOnly.Register(FormatEntries()[0]))
		err = dice.BindCSRKeyIn(tpmOnly, csrFor(t, aliasKey))
		require.ErrorIs(t, err, ErrKeyBindingUnavailable)
		require.True(t, errors.As(err, &fe))
		assert.Equal(t, format.Name(FormatDICE), fe.Format)
		require.NoError(t, dice.BindCSRKeyIn(reg, csrFor(t, aliasKey)), "the shipped dice rule is unchanged")
	})

	t.Run("a format held without a verifier is refused by name", func(t *testing.T) {
		e := testEntry(nil)
		e.Verifier = nil
		noVerifier := format.NewRegistry()
		require.NoError(t, noVerifier.Register(e))
		err := registered.BindCSRKeyIn(noVerifier, csrFor(t, aliasKey))
		require.ErrorIs(t, err, ErrKeyBindingUnavailable)
		require.ErrorIs(t, err, format.ErrNoVerifier)
		var fe *format.Error
		require.True(t, errors.As(err, &fe))
		assert.Equal(t, format.Name(testFormat), fe.Format)
	})

	t.Run("a verifier with no binding rule is refused", func(t *testing.T) {
		plain := format.NewRegistry()
		require.NoError(t, plain.Register(testEntry(verifyDICEAttestation)))
		err := registered.BindCSRKeyIn(plain, csrFor(t, aliasKey))
		require.ErrorIs(t, err, ErrKeyBindingUnavailable)
		assert.Contains(t, err.Error(), string(testFormat))
		assert.False(t, registered.bindsThroughTheCSRIn(plain))
	})

	t.Run("a nil binding rule is refused", func(t *testing.T) {
		e := testEntry(nil)
		e.Verifier = CSRBindingFormatVerifier(verifyDICEAttestation, diceEvidenceIdentity, nil)
		noRule := format.NewRegistry()
		require.NoError(t, noRule.Register(e))
		err := registered.BindCSRKeyIn(noRule, csrFor(t, aliasKey))
		require.ErrorIs(t, err, ErrKeyBindingUnavailable)
		assert.Contains(t, err.Error(), string(testFormat))
		assert.True(t, registered.bindsThroughTheCSRIn(noRule), "the evidence alone never completes the binding")
	})
}

// TestDICEVerifierUnderAnotherName: the shipped "dice" verifier accepts no
// evidence and binds no key under another name, where finalization would ask
// for neither the possession request nor the provisioning record. A verifier
// that hands it the evidence as "dice" does not get past it either.
func TestDICEVerifierUnderAnotherName(t *testing.T) {
	leafDER, aliasKey := newDICEAlias(t, DICENonce(diceKeyAuth))
	shipped := FormatEntries()[1].Verifier // dice
	aliased := func(t *testing.T, name AttestationFormat, verifier format.Verifier) *format.Registry {
		t.Helper()
		e := FormatEntries()[1]
		e.Name, e.Verifier = format.Name(name), verifier
		formats := shippedFormats(t)
		require.NoError(t, formats.Register(e))
		return formats
	}
	renames := format.VerifierFunc(func(ctx context.Context, ev format.Evidence) (*format.Result, error) {
		body := *ev.Body.(*Evidence)
		object := *body.Object
		object.Format = string(FormatDICE)
		body.Object = &object
		ev.Body = &body
		return shipped.Verify(ctx, ev)
	})

	for name, verifier := range map[string]format.Verifier{
		"registered as it is":                  shipped,
		"embedded in another verifier":         struct{ format.Verifier }{shipped},
		"given the evidence as dice by a wrap": renames,
	} {
		t.Run(name, func(t *testing.T) {
			formats := aliased(t, testFormat, verifier)
			object := diceLeafObject(leafDER)
			object.Format = string(testFormat)
			verified, err := VerifyAttestationIn(context.Background(), formats, provisionedFor(t, aliasKey), attestationPayload(t, object), diceKeyAuth)
			require.ErrorIs(t, err, ErrInvalidAttestationFormat)
			assert.Nil(t, verified)
		})
	}

	t.Run("a record of the other name binds no key", func(t *testing.T) {
		record, err := VerifyAttestation(context.Background(), provisionedFor(t, aliasKey), attestationPayload(t, diceLeafObject(leafDER)), diceKeyAuth)
		require.NoError(t, err)
		formats := aliased(t, testFormat, shipped)
		require.NoError(t, record.BindCSRKeyIn(formats, csrFor(t, aliasKey)))
		record.Format = testFormat
		require.ErrorIs(t, record.BindCSRKeyIn(formats, csrFor(t, aliasKey)), ErrKeyBindingUnavailable)
	})
}

// TestBindCSRKeyIn_AFormatOutsideTheInvariantTable: a format pkg/attestation
// does not know finalizes by its registered rule alone. The rule's refusal
// stands, and a certificate request whose own signature does not verify is
// refused before the rule is asked.
func TestBindCSRKeyIn_AFormatOutsideTheInvariantTable(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	software, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	record := &VerifiedAttestation{Format: testFormat, KeyAuthorization: "keyauth", AttestedSPKI: spki}
	require.ErrorIs(t, attestation.VerifyInvariants(&attestation.Evidence{Format: string(testFormat), SubjectSPKI: spki}),
		attestation.ErrUnknownFormat, "the binding gate keeps refusing a format outside its table")

	errRule := errors.New("the rule refuses")
	asked := 0
	bindBy := func(rule func(v *VerifiedAttestation, csr *x509.CertificateRequest) error) *format.Registry {
		e := testEntry(verifyDICEAttestation)
		e.Verifier = CSRBindingFormatVerifier(verifyDICEAttestation, nil, func(v *VerifiedAttestation, csr *x509.CertificateRequest) error {
			asked++
			return rule(v, csr)
		})
		formats := shippedFormats(t)
		require.NoError(t, formats.Register(e))
		return formats
	}
	sameKey := bindBy(func(v *VerifiedAttestation, csr *x509.CertificateRequest) error {
		if !bytes.Equal(v.AttestedSPKI, csr.RawSubjectPublicKeyInfo) {
			return errRule
		}
		return nil
	})
	require.NoError(t, record.BindCSRKeyIn(sameKey, csrFor(t, key)))
	require.ErrorIs(t, record.BindCSRKeyIn(sameKey, csrFor(t, software)), errRule)
	assert.Equal(t, 2, asked)

	unsigned := csrFor(t, key)
	unsigned.Signature = csrFor(t, software).Signature
	acceptsAll := bindBy(func(*VerifiedAttestation, *x509.CertificateRequest) error { return nil })
	require.ErrorIs(t, record.BindCSRKeyIn(acceptsAll, unsigned), attestation.ErrKeyNotBound)
	assert.Equal(t, 2, asked, "the rule is not asked about a request nobody signed")
}

// TestBindCSRKeyIn_ShippedFormatsRefuseASoftwareKey: the shipped rules still
// answer by pkg/attestation's binding gate.
func TestBindCSRKeyIn_ShippedFormatsRefuseASoftwareKey(t *testing.T) {
	software, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpmObject, tpmAuth := validTPMObject(t)
	leafDER, aliasKey := newDICEAlias(t, DICENonce(diceKeyAuth))
	for name, tc := range map[string]struct {
		object   *AttestationObject
		verifier AttestationVerifier
		keyAuth  string
	}{
		"tpm":  {tpmObject, &mockCA{}, tpmAuth},
		"dice": {diceLeafObject(leafDER), provisionedFor(t, aliasKey), diceKeyAuth},
	} {
		t.Run(name, func(t *testing.T) {
			verified, err := VerifyAttestation(context.Background(), tc.verifier, attestationPayload(t, tc.object), tc.keyAuth)
			require.NoError(t, err)
			require.ErrorIs(t, verified.BindCSRKeyIn(shippedFormats(t), csrFor(t, software)), attestation.ErrKeyNotBound)
		})
	}
}

// ownBinder is a format verifier that implements CSRBinder itself.
type ownBinder struct{ format.Verifier }

func (ownBinder) CSREvidence(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error) {
	return nil, ErrKeyBindingUnavailable
}

var _ CSRBinder = ownBinder{}

// evidenceBinder is the verifier of a format another module brings: none of
// this package's constructors built it, and CSREvidence answers for its key.
type evidenceBinder struct {
	format.Verifier
	evidence func(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error)
}

func (b evidenceBinder) CSREvidence(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
	return b.evidence(v, csr)
}

// TestBindCSRKeyIn_AnOwnCSRBinderIsJudgedByTheGate: a verifier that implements
// CSRBinder itself binds the attested key, and pkg/attestation's binding gate
// judges the evidence it returns.
func TestBindCSRKeyIn_AnOwnCSRBinderIsJudgedByTheGate(t *testing.T) {
	leafDER, aliasKey := newDICEAlias(t, DICENonce(diceKeyAuth))
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	software, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	record := &VerifiedAttestation{Format: testFormat, KeyAuthorization: diceKeyAuth, Leaf: leaf}

	asked := 0
	withEvidence := func(name string, answer error, none bool) *format.Registry {
		e := testEntry(nil)
		e.Verifier = evidenceBinder{
			Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
				return &format.Result{}, nil
			}),
			evidence: func(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
				asked++
				if answer != nil || none {
					return nil, answer
				}
				return &attestation.Evidence{
					Format: name, Leaf: v.Leaf, SubjectSPKI: csr.RawSubjectPublicKeyInfo,
					ExpectedChallenge: DICENonce(v.KeyAuthorization),
				}, nil
			},
		}
		formats := shippedFormats(t)
		require.NoError(t, formats.Register(e))
		return formats
	}

	formats := withEvidence(attestation.FormatDICE, nil, false)
	assert.True(t, record.bindsThroughTheCSRIn(formats))
	require.NoError(t, record.BindCSRKeyIn(formats, csrFor(t, aliasKey)), "the attested key")
	require.ErrorIs(t, record.BindCSRKeyIn(formats, csrFor(t, software)), attestation.ErrKeyNotBound, "another key")
	assert.Equal(t, 2, asked)

	unsigned := csrFor(t, aliasKey)
	unsigned.Signature = csrFor(t, software).Signature
	require.ErrorIs(t, record.BindCSRKeyIn(formats, unsigned), attestation.ErrKeyNotBound)
	assert.Equal(t, 2, asked, "the method is not asked about a request nobody signed")

	stale := *record
	stale.KeyAuthorization = "another exchange"
	require.Error(t, stale.BindCSRKeyIn(formats, csrFor(t, aliasKey)), "the gate checks the challenge")

	errOwn := errors.New("the method refuses")
	require.ErrorIs(t, record.BindCSRKeyIn(withEvidence("", errOwn, false), csrFor(t, aliasKey)), errOwn)
	require.ErrorIs(t, record.BindCSRKeyIn(withEvidence("", nil, true), csrFor(t, aliasKey)), ErrKeyBindingUnavailable, "no evidence binds nothing")
	require.ErrorIs(t, record.BindCSRKeyIn(withEvidence(string(testFormat), nil, false), csrFor(t, aliasKey)), attestation.ErrUnknownFormat, "a format outside the gate's table")
}

// TestBindCSRKeyIn_AnEmbeddedRuleIsNotInherited: a verifier that embeds one
// built by CSRBindingFormatVerifier has its Verify alone. It binds by its own
// CSREvidence, never by the embedded rule, and by nothing without one.
func TestBindCSRKeyIn_AnEmbeddedRuleIsNotInherited(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	built := CSRBindingFormatVerifier(verifyDICEAttestation, diceEvidenceIdentity, func(*VerifiedAttestation, *x509.CertificateRequest) error {
		t.Error("the embedded rule was asked")
		return nil
	})
	errOwn := errors.New("the method refuses")
	for name, tc := range map[string]struct {
		verifier format.Verifier
		binds    bool
		want     error
	}{
		"without a rule of its own": {struct{ format.Verifier }{built}, false, ErrKeyBindingUnavailable},
		"with its own CSREvidence": {evidenceBinder{built, func(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error) {
			return nil, errOwn
		}}, true, errOwn},
	} {
		t.Run(name, func(t *testing.T) {
			e := testEntry(nil)
			e.Verifier = tc.verifier
			formats := format.NewRegistry()
			require.NoError(t, formats.Register(e))
			record := &VerifiedAttestation{Format: testFormat}
			assert.Equal(t, tc.binds, record.bindsThroughTheCSRIn(formats))
			require.ErrorIs(t, record.BindCSRKeyIn(formats, csrFor(t, key)), tc.want)
		})
	}
}

// identifyingBinder is an ownBinder that states its identity rule.
type identifyingBinder struct {
	ownBinder
	identity func(*VerifiedAttestation) (string, error)
}

func (b identifyingBinder) DeviceIdentity(v *VerifiedAttestation) (string, error) {
	return b.identity(v)
}

var _ DeviceIdentifier = identifyingBinder{}

// TestDeviceIdentity_ByTheVerifiersOwnRule: a verifier that implements
// DeviceIdentifier names the device by it, also around a shipped verifier,
// whose rule is not asked. An error is returned, and an empty identity names
// no device.
func TestDeviceIdentity_ByTheVerifiersOwnRule(t *testing.T) {
	errRule := errors.New("the rule refuses")
	shipped := CSRBindingFormatVerifier(verifyDICEAttestation, func(*VerifiedAttestation) (string, error) {
		t.Error("the wrapped identity rule was asked")
		return "", nil
	}, bindByInvariants(diceCSREvidence))
	for name, tc := range map[string]struct {
		identity string
		err      error
		want     error
	}{
		"names the device": {"unit-7", nil, nil},
		"names no device":  {"", nil, ErrDeviceIdentityUnavailable},
		"its own error":    {"unit-7", errRule, errRule},
	} {
		t.Run(name, func(t *testing.T) {
			record := &VerifiedAttestation{Format: testFormat}
			e := testEntry(nil)
			e.Verifier = identifyingBinder{ownBinder{shipped}, func(v *VerifiedAttestation) (string, error) {
				assert.Same(t, record, v)
				return tc.identity, tc.err
			}}
			formats := format.NewRegistry()
			require.NoError(t, formats.Register(e))

			identity, err := record.DeviceIdentity(formats)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.Empty(t, identity)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.identity, identity)
		})
	}
}

// TestDeviceIdentity_ACSRBinderWithoutARuleNamesNoDevice: a verifier that
// implements CSRBinder alone, or wraps one that has an identity rule, names no
// device, and the refusal names both places a rule can be stated.
func TestDeviceIdentity_ACSRBinderWithoutARuleNamesNoDevice(t *testing.T) {
	shipped := CSRBindingFormatVerifier(verifyDICEAttestation, diceEvidenceIdentity, bindByInvariants(diceCSREvidence))
	for name, verifier := range map[string]format.Verifier{
		"an own CSRBinder":  ownBinder{FormatVerifier(verifyDICEAttestation)},
		"a wrapped shipped": ownBinder{shipped},
	} {
		t.Run(name, func(t *testing.T) {
			e := testEntry(nil)
			e.Verifier = verifier
			formats := format.NewRegistry()
			require.NoError(t, formats.Register(e))

			identity, err := (&VerifiedAttestation{Format: testFormat}).DeviceIdentity(formats)
			require.ErrorIs(t, err, ErrDeviceIdentityUnavailable)
			assert.Contains(t, err.Error(), "CSRBindingFormatVerifier")
			assert.Contains(t, err.Error(), "DeviceIdentifier")
			assert.Empty(t, identity)
		})
	}
}

// shippedFormats is the registry of the formats this package ships.
func shippedFormats(t *testing.T) *format.Registry {
	t.Helper()
	formats, err := NewFormats()
	require.NoError(t, err)
	return formats
}

// TestDeviceIdentity_ByTheRegisteredRule: the identity rule a format was
// registered with names the device, for a format this package does not ship,
// and a format without one names none.
func TestDeviceIdentity_ByTheRegisteredRule(t *testing.T) {
	const name = "test/custom"
	noBinding := func(*VerifiedAttestation, *x509.CertificateRequest) error {
		return ErrKeyBindingUnavailable
	}
	errRule := errors.New("the rule refuses")
	named := func(identity string, err error) func(*VerifiedAttestation) (string, error) {
		return func(*VerifiedAttestation) (string, error) { return identity, err }
	}
	registered := func(t *testing.T, verifier format.Verifier) *format.Registry {
		formats := shippedFormats(t)
		require.NoError(t, formats.Register(format.Entry{
			Name: name, Class: "test", Claims: map[string]claims.Class{claimKeyOrigin: claims.ClassVerified}, Verifier: verifier,
		}))
		return formats
	}
	verified := &VerifiedAttestation{Format: name}

	identity, err := verified.DeviceIdentity(registered(t, CSRBindingFormatVerifier(verifyDICEAttestation, named("unit-7", nil), noBinding)))
	require.NoError(t, err)
	assert.Equal(t, "unit-7", identity)

	for caseName, tc := range map[string]struct {
		formats *format.Registry
		want    error
	}{
		"no registry":           {nil, format.ErrUnknownFormat},
		"format not registered": {shippedFormats(t), format.ErrUnknownFormat},
		"no verifier":           {registered(t, nil), ErrDeviceIdentityUnavailable},
		"no identity rule":      {registered(t, FormatVerifier(verifyDICEAttestation)), ErrDeviceIdentityUnavailable},
		"a nil identity rule":   {registered(t, CSRBindingFormatVerifier(verifyDICEAttestation, nil, noBinding)), ErrDeviceIdentityUnavailable},
		"an empty identity":     {registered(t, CSRBindingFormatVerifier(verifyDICEAttestation, named("", nil), noBinding)), ErrDeviceIdentityUnavailable},
		"the rule's own error":  {registered(t, CSRBindingFormatVerifier(verifyDICEAttestation, named("", errRule), noBinding)), errRule},
	} {
		t.Run(caseName, func(t *testing.T) {
			identity, err := verified.DeviceIdentity(tc.formats)
			require.ErrorIs(t, err, tc.want)
			if !errors.Is(tc.want, errRule) {
				require.ErrorIs(t, err, ErrDeviceIdentityUnavailable)
			}
			assert.Empty(t, identity)
		})
	}

	_, err = (*VerifiedAttestation)(nil).DeviceIdentity(shippedFormats(t))
	require.ErrorIs(t, err, ErrNoVerifiedAttestation)
}

// TestAdaptersOfNoEvidenceCheckAreNotRegistered: neither adapter hides a
// missing evidence check from the registry, whether or not a key is released
// to the format, so it cannot be registered and panic at its first evidence.
func TestAdaptersOfNoEvidenceCheckAreNotRegistered(t *testing.T) {
	noIdentity := func(*VerifiedAttestation) (string, error) { return "", nil }
	noBinding := func(*VerifiedAttestation, *x509.CertificateRequest) error { return nil }
	for name, verifier := range map[string]format.Verifier{
		"FormatVerifier":           FormatVerifier(nil),
		"CSRBindingFormatVerifier": CSRBindingFormatVerifier(nil, noIdentity, noBinding),
	} {
		for _, releaseTarget := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, release target %t", name, releaseTarget), func(t *testing.T) {
				entry := FormatEntries()[0] // tpm
				entry.Verifier = verifier
				entry.ReleaseTarget = releaseTarget
				reg := format.NewRegistry()
				require.ErrorIs(t, reg.Register(entry), format.ErrInvalidEntry)
				_, err := reg.Lookup(entry.Name)
				require.ErrorIs(t, err, format.ErrUnknownFormat)
			})
		}
	}
}
