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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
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
		require.NoError(t, reg.Register(testEntry(func(_ context.Context, obj *AttestationObject, v AttestationVerifier, keyAuth string) (*VerifiedAttestation, error) {
			got = &Evidence{Object: obj, Verifier: v, KeyAuthorization: keyAuth}
			return &VerifiedAttestation{}, nil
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
		require.NoError(t, reg.Register(testEntry(func(context.Context, *AttestationObject, AttestationVerifier, string) (*VerifiedAttestation, error) {
			return nil, cause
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
		require.NoError(t, reg.Register(testEntry(func(context.Context, *AttestationObject, AttestationVerifier, string) (*VerifiedAttestation, error) {
			return nil, nil
		})))
		obj := structurallyValidTPMObject()
		obj.Format = testFormat.String()
		_, err := VerifyAttestationIn(ctx, reg, &mockCA{}, attestationPayload(t, obj), "keyauth")
		require.ErrorIs(t, err, ErrInvalidAttestationObject)
	})
}

// TestBindCSRKeyIn_ARegisteredFormatBindsByItsOwnRule: finalization binds a
// record by its format's registry entry (CSRBinder), not by a fixed table,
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
	entry.Verifier = CSRBindingFormatVerifier(verifyDICEAttestation, func(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
		bound++
		return diceCSREvidence(v, csr)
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
}
