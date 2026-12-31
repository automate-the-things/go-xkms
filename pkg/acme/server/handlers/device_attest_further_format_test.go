// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

//go:build codec_json

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// serialFormat is an evidence format only these tests know. Its evidence is a
// serial number, without any certificate, and it names its devices itself.
type serialFormat struct{ format.Verifier }

const serialFormatName = "test-serial"

var errNoSerial = errors.New("test: the evidence has no serial number")

func newSerialFormat() serialFormat {
	return serialFormat{deviceattest01.FormatVerifier(func(_ context.Context, object *deviceattest01.AttestationObject, _ deviceattest01.AttestationVerifier, _ string) (*deviceattest01.VerifiedAttestation, error) {
		return &deviceattest01.VerifiedAttestation{CertInfo: object.AttStatement.CertInfo}, nil
	})}
}

func (serialFormat) DeviceIdentity(v *deviceattest01.VerifiedAttestation) (string, error) {
	if string(v.CertInfo) == "none" {
		return "", errNoSerial
	}
	return string(v.CertInfo), nil
}

// A format registered beside the shipped ones authorizes the device it names
// itself, and no other.
func TestDeviceAttest01_AFurtherFormatNamesItsDevice(t *testing.T) {
	answer := func(t *testing.T, serial string) (status string, recorded bool) {
		t.Helper()
		setup := newDeviceAttestChallengeSetup(t, "serial-7", []byte{0x07})
		registry, err := deviceattest01.NewFormats()
		require.NoError(t, err)
		require.NoError(t, registry.Register(format.Entry{
			Name: serialFormatName, Class: "test", Verifier: newSerialFormat(),
			Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
		}))
		setup.service.attestingVerifiers[common.ChallengeTypeDeviceAttest01] = NewDeviceAttestVerifierIn(registry, setup.registry)
		payload, err := deviceattest01.EncodeAttestationRequest(&deviceattest01.AttestationObject{
			Format:       serialFormatName,
			AttStatement: deviceattest01.AttestationStatement{CertInfo: []byte(serial)},
		})
		require.NoError(t, err)

		stored := setup.run(t, json.RawMessage(payload))
		if stored.DeviceAttestation != nil {
			require.Equal(t, serial, stored.DeviceAttestation.DeviceIdentityValue)
			require.Equal(t, serialFormatName, stored.DeviceAttestation.Format)
		}
		return stored.Status, stored.DeviceAttestation != nil
	}

	for serial, want := range map[string]string{
		"serial-7": common.StatusValid,
		"serial-8": common.StatusInvalid,
		"none":     common.StatusInvalid,
		"":         common.StatusInvalid,
	} {
		t.Run("evidence of "+serial, func(t *testing.T) {
			status, recorded := answer(t, serial)
			require.Equal(t, want, status)
			require.Equal(t, want == common.StatusValid, recorded)
		})
	}
}
