// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

//go:build codec_json

package handlers

import (
	"encoding/hex"
	"net/http"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// formatRegistry is a registry that holds only the named shipped formats.
func formatRegistry(t *testing.T, names ...deviceattest01.AttestationFormat) *format.Registry {
	t.Helper()
	registry := format.NewRegistry()
	for _, entry := range deviceattest01.FormatEntries() {
		if slices.Contains(names, deviceattest01.AttestationFormat(entry.Name)) {
			require.NoError(t, registry.Register(entry))
		}
	}
	require.Len(t, registry.Names(), len(names))
	return registry
}

// useFormats rebuilds service's device-attest-01 verifier over a registry
// that holds only the named shipped formats, as a server composed with them.
func useFormats(t *testing.T, service *RestService, names ...deviceattest01.AttestationFormat) {
	t.Helper()
	registry := formatRegistry(t, names...)
	service.attestingVerifiers[common.ChallengeTypeDeviceAttest01] = NewDeviceAttestVerifierIn(registry, serviceRegistry(t, service))
}

// TestDeviceAttest01_ServerFormatsDecide proves that the server's own format
// registry, not the shipped table, decides which evidence device-attest-01
// accepts: at the challenge, and at finalization for evidence an earlier
// server still accepted.
func TestDeviceAttest01_ServerFormatsDecide(t *testing.T) {
	identity := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	t.Run("a registered format validates the challenge", func(t *testing.T) {
		setup := newDeviceAttestChallengeSetup(t, hex.EncodeToString(identity), identity)
		useFormats(t, setup.service, deviceattest01.FormatDICE)

		require.Equal(t, common.StatusValid, setup.run(t, setup.payload).Status)
	})

	t.Run("a format left out is refused at the challenge", func(t *testing.T) {
		setup := newDeviceAttestChallengeSetup(t, hex.EncodeToString(identity), identity)
		useFormats(t, setup.service, deviceattest01.FormatTPM)

		stored := setup.run(t, setup.payload)
		require.Equal(t, common.StatusInvalid, stored.Status)
		require.NotNil(t, stored.Error)
		require.Nil(t, stored.DeviceAttestation)
	})

	t.Run("a registered format finalizes", func(t *testing.T) {
		setup := newDeviceFinalizeSetup(t, nil, deviceA)
		useFormats(t, setup.service, deviceattest01.FormatDICE)

		resp := setup.finalize(t, deviceA, setup.deviceKeys[deviceA])
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	})

	t.Run("a format left out is refused at finalization", func(t *testing.T) {
		setup := newDeviceFinalizeSetup(t, nil, deviceA)
		useFormats(t, setup.service, deviceattest01.FormatTPM)

		resp := setup.finalize(t, deviceA, setup.deviceKeys[deviceA])
		body := resp.Body.String()
		assertErrorType(t, resp, common.ErrTypeBadCSR, http.StatusBadRequest)
		require.Contains(t, body, "not one this server verifies")
		require.Nil(t, setup.mockCA.lastSignOptions, "nothing was signed")
	})

	t.Run("no registry accepts no format", func(t *testing.T) {
		setup := newDeviceAttestChallengeSetup(t, hex.EncodeToString(identity), identity)
		setup.service.attestingVerifiers[common.ChallengeTypeDeviceAttest01] = NewDeviceAttestVerifierIn(nil, setup.registry)

		require.Equal(t, common.StatusInvalid, setup.run(t, setup.payload).Status)
	})
}
