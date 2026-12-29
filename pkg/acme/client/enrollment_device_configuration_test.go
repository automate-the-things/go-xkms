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
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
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
	e := newDeviceConfigEndpoint(t, noContentAnswer, templateAnswer(template))
	mac := testMAC(t).String()

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, mac)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, template, result.DeviceConfiguration)
	assert.Equal(t, 1, e.server.finalizeCount)

	seen := e.seen()
	require.Len(t, seen, 2, "the probe before finalize, then the download")
	for _, req := range seen {
		assert.Equal(t, e.server.URL+"/acme/order/1/device-configuration", req.url)
		assert.True(t, req.verified, "the JWS is signed by the account key")
		var payload map[string]string
		require.NoError(t, json.Unmarshal(req.payload, &payload))
		assert.Equal(t, map[string]string{"mac": mac}, payload)
	}
}

// noContentAnswer is a ready order's answer to a device with a
// configuration: it exists, and the template waits for finalize.
func noContentAnswer(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

// TestEnrollDevice_NoDeviceConfigurationEndsEnrollment: a device with no
// configuration is issued nothing by enroll-01 and is handed to endorse-01:
// the caller gets a typed *NoDeviceConfigurationError naming the device's
// MAC and the order and carrying the device's endorsement request (its EK,
// its MAC and a fresh nonce) for an admin to approve. No endorse-01 order is
// opened: that waits for the admin's approval.
func TestEnrollDevice_NoDeviceConfigurationEndsEnrollment(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusNotFound, deviceconfig.ProblemTypeNoConfiguration,
		"no device configuration for this order")}

	mac := testMAC(t)
	result, tpm, err := enrollWithDeviceConfigEndpoint(t, e, mac.String())
	require.Error(t, err)
	var noConfig *NoDeviceConfigurationError
	require.True(t, errors.As(err, &noConfig), "err = %T %v, want *NoDeviceConfigurationError", err, err)
	assert.Equal(t, mac.String(), noConfig.MAC)
	assert.NotEmpty(t, noConfig.OrderURL)
	assert.True(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.Nil(t, result, "enroll-01 issues nothing to a device without a configuration")
	assert.Zero(t, e.server.finalizeCount, "the order is not finalized")
	assert.Nil(t, tpm.provisionedIAKCert, "no IAK certificate is installed")
	assert.Len(t, e.seen(), 1, "only the probe asks for the device configuration")
	assert.Equal(t, 1, e.server.orderCount, "the enroll-01 order is the only order: no endorse-01 order is opened before approval")
	assertHandsToEndorse01(t, noConfig, tpm, mac)
}

// assertHandsToEndorse01 checks that noConfig carries the endorse-01
// endorsement request for tpm's EK and mac.
func assertHandsToEndorse01(t *testing.T, noConfig *NoDeviceConfigurationError, tpm *mockTPMForEnrollment, mac net.HardwareAddr) {
	t.Helper()
	require.NotEmpty(t, noConfig.EndorsementRequest, "the error hands the device to endorse-01: %v", noConfig)
	req, err := endorsement.ParseRequest(noConfig.EndorsementRequest)
	require.NoError(t, err)
	ekDER, err := x509.MarshalPKIXPublicKey(tpm.EK())
	require.NoError(t, err)
	assert.Equal(t, ekDER, req.EKPublic, "the request names the TPM's EK")
	assert.Equal(t, mac, req.MAC, "the request names the device's MAC")
	assert.Len(t, req.Nonce, endorsement.NonceSize)
	assert.NotContains(t, noConfig.Error(), noConfig.EndorsementRequest, "the error text never carries the request: it reaches logs and HTTP answers")
	assert.Contains(t, noConfig.Error(), "endorse-01")
}

// Each enrollment ended for no configuration carries a fresh nonce, so an
// approval of one request is never an approval of the next.
func TestNoDeviceConfiguration_FreshNonceEachTime(t *testing.T) {
	tpm := newMockTPMForEnrollment(t)
	config := &EnrollmentConfig{TPMModule: tpm, MAC: "02-00-5E-10-00-01"}
	a := noDeviceConfiguration(config, "https://ca/order/1", ErrNoDeviceConfiguration, rand.Reader)
	b := noDeviceConfiguration(config, "https://ca/order/1", ErrNoDeviceConfiguration, rand.Reader)
	assert.Equal(t, "02:00:5e:10:00:01", a.MAC, "the MAC is canonical")
	require.NotEmpty(t, a.EndorsementRequest)
	require.NotEmpty(t, b.EndorsementRequest)
	assert.NotEqual(t, a.EndorsementRequest, b.EndorsementRequest)
}

// failingNonceReader fails every read with err.
type failingNonceReader struct{ err error }

func (r failingNonceReader) Read([]byte) (int, error) { return 0, r.err }

// A request that cannot be built still ends the enrollment with the typed
// error: EndorsementRequest is empty, and Err keeps both the server's answer
// and why the request was not built.
func TestNoDeviceConfiguration_RequestNotBuilt(t *testing.T) {
	nonceErr := errors.New("entropy exhausted")
	tests := []struct {
		name   string
		config *EnrollmentConfig
		rnd    io.Reader
		target error
	}{
		{name: "no TPM", config: &EnrollmentConfig{MAC: "02:00:5e:10:00:01"}, rnd: rand.Reader, target: ErrMissingTPMModule},
		{name: "MAC not EUI-48", config: &EnrollmentConfig{TPMModule: newMockTPMForEnrollment(t), MAC: "not-a-mac"}, rnd: rand.Reader, target: ErrInvalidMACAddress},
		{name: "nonce unreadable", config: &EnrollmentConfig{TPMModule: newMockTPMForEnrollment(t), MAC: "02:00:5e:10:00:01"}, rnd: failingNonceReader{nonceErr}, target: nonceErr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := noDeviceConfiguration(tt.config, "https://ca/order/1", ErrNoDeviceConfiguration, tt.rnd)
			assert.Empty(t, got.EndorsementRequest)
			assert.ErrorIs(t, got, ErrNoDeviceConfiguration)
			assert.ErrorIs(t, got, tt.target)
			assert.Contains(t, got.Error(), "no endorse-01 endorsement request was built")
		})
	}
}

// answerFinalize makes the endpoint's mock server answer every finalize with
// answer.
func answerFinalize(e *deviceConfigEndpoint, answer http.HandlerFunc) {
	next := e.server.Config.Handler
	e.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/acme/finalize/") {
			answer(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A configuration removed after a successful probe makes finalize answer the
// no-configuration problem: the enrollment ends with the same typed error the
// probe gives, naming the MAC and the order.
func TestEnrollDevice_FinalizeNoDeviceConfigurationIsTyped(t *testing.T) {
	e := newDeviceConfigEndpoint(t, noContentAnswer)
	answerFinalize(e, e.problemAnswer(http.StatusNotFound, deviceconfig.ProblemTypeNoConfiguration,
		"the device configuration was removed"))

	mac := testMAC(t)
	result, tpm, err := enrollWithDeviceConfigEndpoint(t, e, mac.String())
	require.Error(t, err)
	var noConfig *NoDeviceConfigurationError
	require.True(t, errors.As(err, &noConfig), "err = %T %v, want *NoDeviceConfigurationError", err, err)
	assert.Equal(t, mac.String(), noConfig.MAC)
	assert.NotEmpty(t, noConfig.OrderURL)
	assert.True(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.Nil(t, result)
	assert.Equal(t, 1, e.server.orderCount, "the enroll-01 order is the only order: no endorse-01 order is opened before approval")
	assertHandsToEndorse01(t, noConfig, tpm, mac)
}

// Any other finalize refusal is kept as the error's cause.
func TestEnrollDevice_OtherFinalizeErrorIsItsCause(t *testing.T) {
	e := newDeviceConfigEndpoint(t, noContentAnswer)
	answerFinalize(e, e.problemAnswer(http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "refused"))

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, testMAC(t).String())
	require.Error(t, err)
	var acmeErr *acme.Error
	require.True(t, errors.As(err, &acmeErr), "err = %T %v, want the finalize problem as its cause", err, err)
	assert.Equal(t, http.StatusForbidden, acmeErr.StatusCode)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	var noConfig *NoDeviceConfigurationError
	assert.False(t, errors.As(err, &noConfig))
	assert.Nil(t, result)
}

func TestEnrollDevice_DeviceConfigurationErrorFailsEnrollment(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{noContentAnswer, e.problemAnswer(http.StatusForbidden, ErrTypeUnauthorized,
		"enroll-01 did not validate this order")}

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, testMAC(t).String())
	require.Error(t, err)
	require.NotNil(t, result)
	assert.Nil(t, result.DeviceConfiguration)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.True(t, IsUnauthorized(err), "the chain reaches the problem: err = %v", err)
}

// TestEnrollDevice_ProbeErrorFailsBeforeFinalize pins that a probe answer
// other than "defined" or "none" (here a 404 page without the problem type)
// stops the enrollment before anything is issued.
func TestEnrollDevice_ProbeErrorFailsBeforeFinalize(t *testing.T) {
	e := newDeviceConfigEndpoint(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "404 page not found", http.StatusNotFound)
	})

	result, _, err := enrollWithDeviceConfigEndpoint(t, e, testMAC(t).String())
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.Nil(t, result)
	assert.Zero(t, e.server.finalizeCount)
}

func TestEnrollDevice_DeviceConfigurationErrorKeepsTheCertificates(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{noContentAnswer, e.problemAnswer(http.StatusInternalServerError, ErrTypeServerInternal,
		"the download failed")}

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

	// The server's rule (deviceconfig.ParseMAC): any separator spelling of
	// an EUI-48 address, or none, is the same device.
	for _, mac := range []string{"02005e100001", "02-00-5E-10-00-01", "0200.5e10.0001"} {
		assert.NoError(t, valid(mac).Validate(), mac)
	}
	assert.NoError(t, valid(testMAC(t).String()).Validate())
	assert.NoError(t, valid("").Validate())
}
