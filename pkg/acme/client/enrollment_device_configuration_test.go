// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// enrollWithDeviceConfigEndpoint drives enroll-01 against the endpoint's mock
// server with the given MAC.
func enrollWithDeviceConfigEndpoint(t *testing.T, e *deviceConfigEndpoint, mac string) (*EnrollmentResult, *mockTPMForEnrollment, error) {
	t.Helper()
	certDER2, _ := generateTestCert(t)
	e.server.certDER2 = certDER2

	tpm := newMockTPMForEnrollment(t)
	config := &EnrollmentConfig{
		Challenge:  "enroll-01",
		TPMModule:  tpm,
		IPAddress:  "192.168.1.4",
		CommonName: "test-device",
		Port:       freePort(t),
		Timeout:    10 * time.Second,
		MAC:        mac,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result, err := e.client.EnrollDevice(ctx, config)
	return result, tpm, err
}

func TestEnrollDevice_DownloadsTheDeviceConfiguration(t *testing.T) {
	template := []byte("hostname: enrolled-device\n")
	e := newDeviceConfigEndpoint(t, templateAnswer(template))
	mac := testMAC(t).String()

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, mac)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, template, result.DeviceConfiguration)

	seen := e.seen()
	require.Len(t, seen, 1, "exactly one device-configuration request")
	req := seen[0]
	assert.Equal(t, e.server.URL+"/acme/order/1/device-configuration", req.url)
	assert.True(t, req.verified, "the JWS is signed by the account key")
	var payload map[string]string
	require.NoError(t, json.Unmarshal(req.payload, &payload))
	assert.Equal(t, map[string]string{"mac": mac}, payload)
}

func TestEnrollDevice_NoDeviceConfigurationStillEnrolls(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusNotFound, ErrTypeMalformed,
		"no device configuration for this order; endorse the device with endorse-01")}

	result, tpm, err := enrollWithDeviceConfigEndpoint(t, e, testMAC(t).String())
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.NotNil(t, result.IDevIDCertificate, "the IDevID certificate is issued")
	assert.NotNil(t, result.IAKCertificate, "the IAK certificate is issued")
	require.NotNil(t, tpm.provisionedIAKCert, "the IAK certificate is installed")
	assert.Nil(t, result.DeviceConfiguration)
	assert.Len(t, e.seen(), 1)
}

func TestEnrollDevice_DeviceConfigurationErrorFailsEnrollment(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusForbidden, ErrTypeUnauthorized,
		"enroll-01 did not validate this order")}

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, testMAC(t).String())
	require.Error(t, err)
	require.NotNil(t, result)
	assert.Nil(t, result.DeviceConfiguration)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.True(t, IsUnauthorized(err), "the chain reaches the problem: err = %v", err)
}

func TestEnrollDevice_DeviceConfigurationErrorKeepsTheCertificates(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusForbidden, ErrTypeUnauthorized,
		"enroll-01 did not validate this order")}

	result, tpm, err := enrollWithDeviceConfigEndpoint(t, e, testMAC(t).String())
	require.Error(t, err)
	require.NotNil(t, result, "the issued certificates are returned with the error")
	assert.NotNil(t, result.IAKCertificate)
	assert.NotNil(t, result.IDevIDCertificate)
	assert.NotNil(t, tpm.provisionedIAKCert, "the IAK certificate is installed")
	assert.Nil(t, result.DeviceConfiguration)
}

func TestEnrollDevice_WithoutMACDownloadsNothing(t *testing.T) {
	e := newDeviceConfigEndpoint(t)

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, "")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Nil(t, result.DeviceConfiguration)
	assert.Empty(t, e.seen(), "no device-configuration request without a MAC")
}

func TestEnrollmentConfig_Validate_MAC(t *testing.T) {
	valid := func(mac string) *EnrollmentConfig {
		return &EnrollmentConfig{
			Challenge:  "enroll-01",
			TPMModule:  newMockTPMForEnrollment(t),
			IPAddress:  "192.168.1.4",
			CommonName: "test-device",
			Port:       freePort(t),
			Timeout:    10 * time.Second,
			MAC:        mac,
		}
	}

	err := valid("not-a-mac").Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidMACAddress), "err = %v", err)

	// A device configuration names its device by an EUI-48 MAC, so the
	// other lengths net.ParseMAC accepts (EUI-64, 20-byte InfiniBand) are
	// refused before the enrollment starts.
	for _, mac := range []string{
		"02:00:5e:10:00:00:00:01",
		"00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
	} {
		err = valid(mac).Validate()
		require.Error(t, err, mac)
		assert.True(t, errors.Is(err, ErrInvalidMACAddress), "%s: err = %v", mac, err)
	}

	assert.NoError(t, valid(testMAC(t).String()).Validate())
	assert.NoError(t, valid("").Validate())
}
