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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
