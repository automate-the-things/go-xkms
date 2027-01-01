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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// newTPMDeviceAttestation is the record a device-attest-01 challenge leaves
// for a TPM device whose certified key is key: a TPM2_Certify answering
// deviceAttestTestKeyAuth, signed in software by an attestation key.
func newTPMDeviceAttestation(t *testing.T, key *ecdsa.PrivateKey, deviceIdentity string) *entities.DeviceAttestation {
	t.Helper()
	const es256 = int64(-7) // COSE ECDSA with SHA-256
	point, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	area := gotpm.TPMTPublic{
		Type:    gotpm.TPMAlgECC,
		NameAlg: gotpm.TPMAlgSHA256,
		ObjectAttributes: gotpm.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true,
		},
		Parameters: gotpm.NewTPMUPublicParms(gotpm.TPMAlgECC, &gotpm.TPMSECCParms{CurveID: gotpm.TPMECCNistP256}),
		Unique: gotpm.NewTPMUPublicID(gotpm.TPMAlgECC, &gotpm.TPMSECCPoint{
			X: gotpm.TPM2BECCParameter{Buffer: point[1:33]},
			Y: gotpm.TPM2BECCParameter{Buffer: point[33:]},
		}),
	}
	name, err := gotpm.ObjectName(&area)
	require.NoError(t, err)
	extraData, err := deviceattest01.TPMExtraData(es256, deviceAttestTestKeyAuth)
	require.NoError(t, err)
	certInfo := gotpm.Marshal(gotpm.TPMSAttest{
		Magic:     gotpm.TPMGeneratedValue,
		Type:      gotpm.TPMSTAttestCertify,
		ExtraData: gotpm.TPM2BData{Buffer: extraData},
		Attested: gotpm.NewTPMUAttest(gotpm.TPMSTAttestCertify,
			&gotpm.TPMSCertifyInfo{Name: *name, QualifiedName: *name}),
	})

	attestationKey := newDICEAliasDeviceKey(t)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{certstore.OIDTCGKpAIKCertificate},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, template, template, attestationKey.Public(), attestationKey)
	require.NoError(t, err)
	digest := sha256.Sum256(certInfo)
	signature, err := ecdsa.SignASN1(rand.Reader, attestationKey, digest[:])
	require.NoError(t, err)

	return &entities.DeviceAttestation{
		Format:              string(deviceattest01.FormatTPM),
		DeviceIdentityType:  common.AuthzTypePermanentIdentifier,
		DeviceIdentityValue: deviceIdentity,
		KeyAuthorization:    deviceAttestTestKeyAuth,
		LeafDER:             leafDER,
		Algorithm:           es256,
		CertInfo:            certInfo,
		Signature:           signature,
		PubArea:             gotpm.Marshal(area),
	}
}

// TestBindDeviceAttestationKey_TPMOrderNeedsATrustPolicy: a TPM order whose
// challenge was validated before the server restarted is finalized only while
// the server has a trust policy. A TPM record is confirmed against no device
// registry, so nothing after this refusal would miss the policy.
func TestBindDeviceAttestationKey_TPMOrderNeedsATrustPolicy(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)
	key := newDICEAliasDeviceKey(t)
	rec := newTPMDeviceAttestation(t, key, "device")
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)

	finalize := func(policy deviceattest01.AttestationVerifier) *entities.Error {
		service.attestingVerifiers = map[string]common.AttestingVerifier{
			common.ChallengeTypeDeviceAttest01: NewDeviceAttestVerifier(deviceTestFormats(t), policy),
		}
		return service.bindDeviceAttestationKey(context.Background(), rec, deviceAttestOrder(rec), csr)
	}

	require.Nil(t, finalize(newRegisteredDevices(t)), "the order is genuine")
	for name, policy := range map[string]deviceattest01.AttestationVerifier{
		"no trust policy":            nil,
		"a nil *TrustAnchorVerifier": (*deviceattest01.TrustAnchorVerifier)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			requireProblem(t, finalize(policy), common.ErrTypeUnauthorized)
		})
	}
}
