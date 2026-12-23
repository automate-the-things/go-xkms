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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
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
	assert.Equal(t, "trustzone", class, "dice is of the trustzone class, which is not a release target")
	tpm, err := reg.Lookup(format.Name(FormatTPM))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"ak-root", "ek-root"}, tpm.RootPurposes)

	for _, e := range entries {
		assert.True(t, ValidateAttestationFormat(AttestationFormat(e.Name), nil), e.Name)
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

// ValidateAttestationFormat answers for the registry the verifier carries:
// a format it leaves out is not supported, a format it adds with a verifier
// is, and an entry without a verifier is not.
func TestValidateAttestationFormat_AnswersForTheVerifiersRegistry(t *testing.T) {
	var tpmEntry format.Entry
	for _, e := range Formats() {
		if e.Name == format.Name(FormatTPM) {
			tpmEntry = e
		}
	}
	tpmOnly, err := format.NewRegistry(tpmEntry)
	require.NoError(t, err)
	v := &formatsVerifier{formats: tpmOnly}
	assert.True(t, ValidateAttestationFormat(FormatTPM, v))
	assert.False(t, ValidateAttestationFormat(FormatDICE, v), "dice is not in the verifier's registry")

	extra, err := format.NewRegistry(append(Formats(),
		format.Entry{Name: "apple", Class: "trustzone", Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return nil, errors.New("not used")
		})},
		format.Entry{Name: "appraised-elsewhere", Class: "trustzone"},
	)...)
	require.NoError(t, err)
	v = &formatsVerifier{formats: extra}
	assert.True(t, ValidateAttestationFormat("apple", v), "apple is in the verifier's registry")
	assert.False(t, ValidateAttestationFormat("appraised-elsewhere", v), "an entry without a verifier cannot be verified here")

	assert.True(t, ValidateAttestationFormat(FormatDICE, &mockCA{}), "a verifier without a registry answers for the built-in formats")
}

// A registered format with no CSR binding is not an authorization at the
// challenge: Verify says the key cannot be bound rather than answering valid.
func TestVerify_FormatWithoutBindingIsRefused(t *testing.T) {
	const name = "test-format"
	reg, err := format.NewRegistry(format.Entry{
		Name:  name,
		Class: "test",
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return &format.Result{Device: "device", Detail: &VerifiedAttestation{}}, nil
		}),
	})
	require.NoError(t, err)
	obj := &AttestationObject{Format: name, AttStatement: AttestationStatement{X5c: []interface{}{[]byte("leaf")}}}
	err = Verify(context.Background(), &formatsVerifier{formats: reg}, attestationPayload(t, obj), "keyauth")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyBindingUnavailable)
	assert.Contains(t, err.Error(), name)
}

// keyedFormat is a registered format beside tpm and dice whose evidence
// names its device and its key, and which binds the key through the CSR by
// its own rule: the request's key must be the key the evidence named.
type keyedFormat struct{ spki []byte }

func (k keyedFormat) Verify(context.Context, format.Evidence) (*format.Result, error) {
	return &format.Result{Device: "keyed-device-1", Detail: &VerifiedAttestation{AttestedSPKI: k.spki}}, nil
}

func (keyedFormat) BindCSR(v *VerifiedAttestation, csr *x509.CertificateRequest) error {
	if !bytes.Equal(csr.RawSubjectPublicKeyInfo, v.AttestedSPKI) {
		return attestation.ErrKeyNotBound
	}
	return nil
}

// A format the server registers beside tpm and dice is verified at the
// challenge, names its device by its own rule, and binds at finalization by
// its own CSR binding, not refused for lack of a tpm or dice rule (#3425).
// A record restored after the registry dropped the format, or kept it with
// no verifier, is refused by its name.
func TestBindCSRKeyIn_ARegisteredFormatBindsByItsOwnRule(t *testing.T) {
	const name = "keyed"
	ecKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	device, software := ecKey(), ecKey()
	attested := csrFor(t, device)
	reg, err := format.NewRegistry(append(Formats(), format.Entry{Name: name, Class: "test", Verifier: keyedFormat{spki: attested.RawSubjectPublicKeyInfo}})...)
	require.NoError(t, err)
	verifier := &formatsVerifier{formats: reg}
	obj := &AttestationObject{Format: name, AttStatement: AttestationStatement{X5c: []interface{}{[]byte("leaf")}}}

	err = Verify(context.Background(), verifier, attestationPayload(t, obj), "keyauth")
	assert.ErrorIs(t, err, ErrKeyBindingRequired, "the format binds through the CSR")

	verified, err := VerifyAttestation(context.Background(), verifier, attestationPayload(t, obj), "keyauth")
	require.NoError(t, err)
	identity, err := verified.DeviceIdentity()
	require.NoError(t, err)
	assert.Equal(t, "keyed-device-1", identity, "the device is the one the format's entry named")

	restored, err := FromRecord(verified.Record("permanent-identifier", identity))
	require.NoError(t, err)
	require.NoError(t, restored.BindCSRKeyIn(FormatsOf(verifier), attested))
	assert.ErrorIs(t, restored.BindCSRKeyIn(FormatsOf(verifier), csrFor(t, software)), attestation.ErrKeyNotBound)
	assert.ErrorIs(t, restored.BindCSRKey(attested), ErrKeyBindingUnavailable, "the built-in formats hold no rule for it")

	// The registry changed between the challenge and finalization.
	dropped, err := format.NewRegistry(Formats()...)
	require.NoError(t, err)
	err = restored.BindCSRKeyIn(dropped, attested)
	require.ErrorIs(t, err, ErrKeyBindingUnavailable)
	unsupported, ok := format.UnsupportedName(err)
	require.True(t, ok)
	assert.Equal(t, format.Name(name), unsupported)

	unverified, err := format.NewRegistry(append(Formats(), format.Entry{Name: name, Class: "test"})...)
	require.NoError(t, err)
	err = restored.BindCSRKeyIn(unverified, attested)
	require.ErrorIs(t, err, format.ErrNoVerifier)
	unsupported, ok = format.UnsupportedName(err)
	require.True(t, ok)
	assert.Equal(t, format.Name(name), unsupported)
}

// A format whose result names no device is refused at the challenge: there
// is no identity to authorize an order's identifier with (#3425).
func TestVerifyAttestation_AResultNamingNoDeviceIsRefused(t *testing.T) {
	reg, err := format.NewRegistry(format.Entry{Name: "nameless", Class: "test", Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
		return &format.Result{Detail: &VerifiedAttestation{}}, nil
	})})
	require.NoError(t, err)
	obj := &AttestationObject{Format: "nameless", AttStatement: AttestationStatement{X5c: []interface{}{[]byte("leaf")}}}
	_, err = VerifyAttestation(context.Background(), &formatsVerifier{formats: reg}, attestationPayload(t, obj), "keyauth")
	assert.ErrorIs(t, err, ErrDeviceIdentityUnavailable)
}

// A format verifier that returns neither a result nor an error is refused by
// name, not read through.
func TestVerifyAttestation_FormatWithNoResultIsRefused(t *testing.T) {
	const name = "test-format"
	reg, err := format.NewRegistry(format.Entry{
		Name:  name,
		Class: "test",
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return nil, nil
		}),
	})
	require.NoError(t, err)
	obj := &AttestationObject{Format: name, AttStatement: AttestationStatement{X5c: []interface{}{[]byte("leaf")}}}
	var verifyErr error
	require.NotPanics(t, func() {
		_, verifyErr = VerifyAttestation(context.Background(), &formatsVerifier{formats: reg}, attestationPayload(t, obj), "keyauth")
	})
	require.Error(t, verifyErr)
	assert.ErrorIs(t, verifyErr, ErrInvalidAttestationFormat)
	assert.Contains(t, verifyErr.Error(), name)
}

// A TrustAnchorVerifier built with the server's format registry dispatches
// through it, and reads it at each attestation: a format the registry lacks
// is refused by name, and one registered after construction is taken.
func TestTrustAnchorVerifier_FormatsFromTheRegistry(t *testing.T) {
	onlyDICE, err := format.NewRegistry(Formats()[1])
	require.NoError(t, err)
	require.Equal(t, format.Name(FormatDICE), Formats()[1].Name)
	verifier, err := NewTrustAnchorVerifier(TrustAnchors{
		TPMRoots: []*x509.Certificate{newAIKIssuer(t, "root").cert},
		Formats:  onlyDICE,
	})
	require.NoError(t, err)
	require.Same(t, onlyDICE, verifier.Formats())

	obj := &AttestationObject{Format: string(FormatTPM), AttStatement: AttestationStatement{X5c: []interface{}{[]byte("leaf")}}}
	_, err = VerifyAttestation(context.Background(), verifier, attestationPayload(t, obj), "keyauth")
	assert.ErrorIs(t, err, format.ErrUnknownFormat)
	assert.Contains(t, err.Error(), `"tpm"`)

	const name = "test-format"
	require.NoError(t, onlyDICE.Register(format.Entry{
		Name:  name,
		Class: "test",
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return &format.Result{Device: "device", Detail: &VerifiedAttestation{}}, nil
		}),
	}))
	obj.Format = name
	verified, err := VerifyAttestation(context.Background(), verifier, attestationPayload(t, obj), "keyauth")
	require.NoError(t, err)
	assert.Equal(t, AttestationFormat(name), verified.Format)
}
