// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

//go:build codec_json

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"net/http"
	"strconv"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// recordTPMEvidence replaces the record of the order's only device with a TPM's
// certification of the same key, as a challenge validated earlier left it.
func recordTPMEvidence(t *testing.T, setup *deviceFinalizeSetup, device string) {
	t.Helper()
	const es256 = -7
	key := setup.deviceKeys[device]
	point, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	public := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: point[1:33]},
			Y: tpm2.TPM2BECCParameter{Buffer: point[33:]},
		}),
	}
	name, err := tpm2.ObjectName(&public)
	require.NoError(t, err)
	extraData, err := deviceattest01.TPMExtraData(es256, deviceAttestTestKeyAuth)
	require.NoError(t, err)
	certInfo := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestCertify,
		ExtraData: tpm2.TPM2BData{Buffer: extraData},
		Attested:  tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *name, QualifiedName: *name}),
	})
	aik, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256(certInfo)
	signature, err := ecdsa.SignASN1(rand.Reader, aik, digest[:])
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), UnknownExtKeyUsage: []asn1.ObjectIdentifier{certstore.OIDTCGKpAIKCertificate}}
	leaf, err := x509.CreateCertificate(rand.Reader, template, template, aik.Public(), aik)
	require.NoError(t, err)

	authzID, err := strconv.ParseUint(setup.order.Authorizations[0], 10, 64)
	require.NoError(t, err)
	authzDAO, err := setup.service.storageFactory.AuthorizationDAO(setup.accountID)
	require.NoError(t, err)
	authz, err := authzDAO.Get(context.Background(), authzID)
	require.NoError(t, err)
	authz.Challenges[0].DeviceAttestation = &entities.DeviceAttestation{
		Format:              string(deviceattest01.FormatTPM),
		DeviceIdentityType:  common.AuthzTypePermanentIdentifier,
		DeviceIdentityValue: device,
		KeyAuthorization:    deviceAttestTestKeyAuth,
		LeafDER:             leaf,
		Algorithm:           es256,
		CertInfo:            certInfo,
		Signature:           signature,
		PubArea:             tpm2.Marshal(public),
	}
	require.NoError(t, authzDAO.Save(context.Background(), authz))
}

// An order validated before device-attest-01 was switched off is finalized by
// the formats of the server that signs, not by the shipped ones.
func TestDeviceAttest01_ServerFormatsDecideWhenNotOffered(t *testing.T) {
	finalize := func(t *testing.T, formats ...deviceattest01.AttestationFormat) (*deviceFinalizeSetup, *x509.CertificateRequest) {
		t.Helper()
		setup := newDeviceFinalizeSetup(t, nil, deviceA)
		recordTPMEvidence(t, setup, deviceA)
		setup.service.endorseEvidence = &EndorseEvidence{Formats: formatRegistry(t, formats...)}
		delete(setup.service.attestingVerifiers, common.ChallengeTypeDeviceAttest01)
		return setup, createPermanentIdentifierCSR(t, &x509.CertificateRequest{}, setup.deviceKeys[deviceA], deviceA)
	}

	t.Run("a registered format finalizes", func(t *testing.T) {
		setup, csr := finalize(t, deviceattest01.FormatTPM)

		resp := setup.finalizeCSR(t, csr)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	})

	t.Run("a format left out is refused", func(t *testing.T) {
		setup, csr := finalize(t, deviceattest01.FormatDICE)

		resp := setup.finalizeCSR(t, csr)
		body := resp.Body.String()
		assertErrorType(t, resp, common.ErrTypeBadCSR, http.StatusBadRequest)
		require.Contains(t, body, "not one this server verifies")
		require.Nil(t, setup.mockCA.lastSignOptions, "nothing was signed")
	})
}
