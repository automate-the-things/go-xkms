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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// formatsVerifier is a verifier that brings its own format registry, as the
// server's does.
type formatsVerifier struct {
	mockCA
	formats *format.Registry
}

func (v *formatsVerifier) Formats() *format.Registry { return v.formats }

// The formats device-attest-01 verifies are entries of the format registry:
// tpm and dice are entries with their class, and a verifier that carries a
// registry without a format refuses that format by its name.
func TestFormats_ComeFromTheRegistry(t *testing.T) {
	entries := Formats()
	names := make([]format.Name, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name)
		assert.NotNil(t, e.Verifier, e.Name)
	}
	assert.ElementsMatch(t, []format.Name{format.Name(FormatTPM), format.Name(FormatDICE)}, names)

	reg, err := format.NewRegistry(entries...)
	require.NoError(t, err)
	class, ok := reg.Class(format.Name(FormatTPM))
	assert.True(t, ok)
	assert.Equal(t, "tpm", class)
	class, ok = reg.Class(format.Name(FormatDICE))
	assert.True(t, ok)
	assert.Equal(t, "trustzone", class, "dice is of the contract's class trustzone")
	tpm, err := reg.Lookup(format.Name(FormatTPM))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"ak-root", "ek-root"}, tpm.RootPurposes)

	for format := range evidenceVerifiers {
		assert.True(t, ValidateAttestationFormat(format), format)
	}

	// A registry without dice: the dice evidence is refused, and the refusal
	// names the format.
	onlyTPM, err := format.NewRegistry(entries[0])
	require.NoError(t, err)
	require.Equal(t, format.Name(FormatTPM), entries[0].Name)
	obj := &AttestationObject{Format: string(FormatDICE), AttStatement: AttestationStatement{X5c: []interface{}{[]byte("leaf")}}}
	_, err = VerifyAttestation(context.Background(), &formatsVerifier{formats: onlyTPM}, attestationPayload(t, obj), "keyauth")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidAttestationFormat)
	assert.ErrorIs(t, err, format.ErrUnknownFormat)
	assert.Contains(t, err.Error(), `"dice"`)

	// Without a registry of its own the verifier gets this package's formats,
	// and an unknown one is still refused by name.
	obj.Format = "apple"
	_, err = VerifyAttestation(context.Background(), &mockCA{}, attestationPayload(t, obj), "keyauth")
	var unknown *format.UnknownFormatError
	require.True(t, errors.As(err, &unknown))
	assert.Equal(t, format.Name("apple"), unknown.Name)
}

// A DICE device answers every challenge with a fresh alias certificate that
// carries the nonce; the registry entry names the device by its verified
// UEID, so two fresh answers from one device name the same hardware
// identity, the one a factory record holds (#3265).
func TestFormats_DICEDeviceIsTheSameAcrossFreshChallenges(t *testing.T) {
	const otherKeyAuth = "another-token.another-thumbprint"
	fixture := newDICEFixture(t, DICENonce(diceKeyAuth), true, true, true)
	verifier := fixture.verifier(t, DICEPolicy{})
	reg, err := format.NewRegistry(Formats()...)
	require.NoError(t, err)
	entry, err := reg.Lookup(format.Name(FormatDICE))
	require.NoError(t, err)

	first, err := entry.Verifier.Verify(context.Background(), format.Evidence{
		Payload: attestationPayload(t, fixture.object()), Nonce: []byte(diceKeyAuth), Anchors: verifier,
	})
	require.NoError(t, err)

	fresh := newDICEFixture(t, DICENonce(otherKeyAuth), true, true, true)
	fixture.leafDER = fixture.aliasFrom(t, fresh.leafDER)
	second, err := entry.Verifier.Verify(context.Background(), format.Evidence{
		Payload: attestationPayload(t, fixture.object()), Nonce: []byte(otherKeyAuth), Anchors: verifier,
	})
	require.NoError(t, err)

	assert.NotEqual(t, first.Detail.(*VerifiedAttestation).Leaf.Raw, second.Detail.(*VerifiedAttestation).Leaf.Raw)
	assert.Equal(t, hex.EncodeToString(diceUeid), first.Device)
	assert.Equal(t, first.Device, second.Device)
}

// aliasFrom re-issues the alias template of another fixture's leaf under this
// fixture's DeviceID key: the same device answering another challenge.
func (f *diceFixture) aliasFrom(t *testing.T, otherLeaf []byte) []byte {
	t.Helper()
	other, err := x509.ParseCertificate(otherLeaf)
	require.NoError(t, err)
	// Only the DICE evidence extensions travel: the X.509 ones (2.5.29.*)
	// name the other fixture's issuer.
	var evidence []pkix.Extension
	for _, ext := range other.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, ext.Id[len(ext.Id)-1]}) {
			evidence = append(evidence, ext)
		}
	}
	template := &x509.Certificate{
		SerialNumber:       big.NewInt(4),
		Subject:            other.Subject,
		NotBefore:          other.NotBefore,
		NotAfter:           other.NotAfter,
		SignatureAlgorithm: other.SignatureAlgorithm,
		ExtraExtensions:    evidence,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, f.deviceID, f.key.Public(), f.key)
	require.NoError(t, err)
	return der
}
