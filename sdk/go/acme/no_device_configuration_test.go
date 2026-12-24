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

package trustedca_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	trustedca "github.com/jeremyhahn/go-xkms/sdk/go/acme"
)

// An SDK-only caller (go-quicbaas) of ACMEClient.EnrollDevice retrieves the
// endorsement request of a device with no configuration through the SDK's
// names alone, and hands it to endorse-01 as
// ACMEEnrollmentConfig.EndorsementRequest (docs/SPEC.md device-configuration
// and device-endorsement).
func TestSDK_NoDeviceConfigurationHandsTheRequestToEndorse01(t *testing.T) {
	const request = "endorsement-request-for-the-device"
	// The shape EnrollDevice ends with: the typed error, wrapping the
	// sentinel, possibly wrapped again on the way out.
	enrollErr := fmt.Errorf("enroll edge01: %w", &trustedca.ACMENoDeviceConfigurationError{
		MAC:                "02:00:5e:10:00:01",
		OrderURL:           "https://ca.example/acme/order/1",
		EndorsementRequest: request,
		Err:                fmt.Errorf("server answer: %w", trustedca.ACMEErrNoDeviceConfiguration),
	})

	if !errors.Is(enrollErr, trustedca.ACMEErrNoDeviceConfiguration) {
		t.Fatalf("errors.Is(err, ACMEErrNoDeviceConfiguration) = false for %v", enrollErr)
	}
	var noConfig *trustedca.ACMENoDeviceConfigurationError
	if !errors.As(enrollErr, &noConfig) {
		t.Fatalf("errors.As(err, *ACMENoDeviceConfigurationError) = false for %v", enrollErr)
	}
	if noConfig.EndorsementRequest != request {
		t.Fatalf("EndorsementRequest = %q, want %q", noConfig.EndorsementRequest, request)
	}
	if strings.Contains(enrollErr.Error(), request) {
		t.Errorf("the error text must not carry the endorsement request: %q", enrollErr.Error())
	}

	endorse := trustedca.ACMEEnrollmentConfig{MAC: noConfig.MAC, EndorsementRequest: noConfig.EndorsementRequest}
	if endorse.EndorsementRequest != request {
		t.Errorf("endorse-01 config carries %q, want %q", endorse.EndorsementRequest, request)
	}
}
