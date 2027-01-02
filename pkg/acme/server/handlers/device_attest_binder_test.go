//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// unitBinder is the verifier of a format another module brings: it states its
// key binding by CSREvidence and names no device.
type unitBinder struct{ format.Verifier }

func (unitBinder) CSREvidence(v *deviceattest01.VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
	leaf, err := x509.ParseCertificate(v.LeafDER)
	if err != nil {
		return nil, err
	}
	return &attestation.Evidence{
		Format: attestation.FormatDICE, Leaf: leaf, SubjectSPKI: csr.RawSubjectPublicKeyInfo,
		ExpectedChallenge: deviceattest01.DICENonce(v.KeyAuthorization),
	}, nil
}

// identifiedUnitBinder is a unitBinder that also states its identity rule.
type identifiedUnitBinder struct{ unitBinder }

func (identifiedUnitBinder) DeviceIdentity(v *deviceattest01.VerifiedAttestation) (string, error) {
	return customUnitIdentity(v)
}

// binderFormat is the registry entry of a unitBinder, with the identity rule
// when identified.
func binderFormat(identified bool) format.Entry {
	binder := unitBinder{deviceattest01.FormatVerifier(
		func(_ context.Context, object *deviceattest01.AttestationObject, _ deviceattest01.AttestationVerifier, _ string) (*deviceattest01.VerifiedAttestation, map[string]claims.Class, error) {
			der, ok := object.AttStatement.X5c[0].([]byte)
			if !ok {
				return nil, nil, deviceattest01.ErrInvalidAttestationObject
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, nil, err
			}
			return &deviceattest01.VerifiedAttestation{Leaf: leaf, LeafDER: der},
				map[string]claims.Class{"key_origin": claims.ClassVerified}, nil
		})}
	entry := format.Entry{
		Name: customFormatName, Class: "test",
		Claims:   map[string]claims.Class{"key_origin": claims.ClassVerified},
		Verifier: binder,
	}
	if identified {
		entry.Verifier = identifiedUnitBinder{binder}
	}
	return entry
}

// TestDeviceAttest01_CSRBinderFromChallengeToCertificate: a format whose
// verifier states its key binding by CSREvidence and its identity by
// DeviceIdentity passes the challenge for the order that names the device. The
// order is then finalized for the attested key and for no other, and the
// certificate names the device.
func TestDeviceAttest01_CSRBinderFromChallengeToCertificate(t *testing.T) {
	const unit = "unit-deadbeef"
	setup := newDeviceAttestChallengeSetup(t, unit, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	mockCA := &MockCAForFinalize{}
	setCA(t, setup.service, mockCA)

	stored := runCustomFormat(t, setup, binderFormat(true))
	require.Equal(t, common.StatusValid, stored.Status, "%+v", stored.Error)
	require.NotNil(t, stored.DeviceAttestation)
	require.Equal(t, unit, stored.DeviceAttestation.DeviceIdentityValue)

	orderDAO, err := setup.service.storageFactory.OrderDAO(setup.account.ID)
	require.NoError(t, err)
	order, err := orderDAO.Get(context.Background(), setup.authz.OrderID)
	require.NoError(t, err)
	require.Equal(t, common.StatusReady, order.Status)
	finalize := &deviceFinalizeSetup{
		service: setup.service, mockCA: mockCA, accountKey: setup.accountKey, accountID: setup.account.ID, order: order,
	}
	request := func(key *ecdsa.PrivateKey) *x509.CertificateRequest {
		return createPermanentIdentifierCSR(t, &x509.CertificateRequest{}, key, unit)
	}

	assertErrorType(t, finalize.finalizeCSR(t, request(newDICEAliasDeviceKey(t))), common.ErrTypeBadCSR, http.StatusBadRequest)
	require.Nil(t, mockCA.lastSignOptions, "nothing was signed for a key the device did not attest")

	resp := finalize.finalizeCSR(t, request(setup.deviceKey))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, mockCA.lastSignOptions)
	require.Len(t, mockCA.lastSignOptions.OtherNames, 1)
	named, err := ca.ParsePermanentIdentifierExtension(mockCA.lastSignOptions.OtherNames[0].Value)
	require.NoError(t, err)
	require.Equal(t, unit, named.IdentifierValue)
}

// TestDeviceAttest01_CSRBinderRefusedAtTheChallenge: a CSRBinder that states no
// identity rule names no device, and one that states it passes only for the
// order that names its device.
func TestDeviceAttest01_CSRBinderRefusedAtTheChallenge(t *testing.T) {
	for name, tc := range map[string]struct {
		identifier string
		identified bool
	}{
		"no identity rule":       {"unit-deadbeef", false},
		"another device's order": {"unit-00", true},
	} {
		t.Run(name, func(t *testing.T) {
			setup := newDeviceAttestChallengeSetup(t, tc.identifier, []byte{0xDE, 0xAD, 0xBE, 0xEF})

			stored := runCustomFormat(t, setup, binderFormat(tc.identified))
			require.Equal(t, common.StatusInvalid, stored.Status)
			require.NotNil(t, stored.Error)
			require.Nil(t, stored.DeviceAttestation)
		})
	}
}
