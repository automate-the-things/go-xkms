// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xkms_test

import (
	"context"
	"errors"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	trustedca "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

func TestSDKCAHostTCGExports(t *testing.T) {
	config := new(trustedca.CAConfig)
	*config = *xkms.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "SDK Host CA"
	config.Identity[0].Keys[0].KeyType = "CA"
	config.TCGConfig = &trustedca.TCGConfig{
		TrustAnchors: &truststore.Config{},
	}

	authority, err := newSDKLoggedCAWithConfig(t, config, &sdkIssuanceLog{})
	if err != nil {
		t.Fatalf("init CA: %v", err)
	}
	cert, err := authority.CACertificate()
	if err != nil {
		t.Fatalf("CA certificate: %v", err)
	}

	// With no manufacturer trust anchors, the CA refuses the presented
	// certificate before beginning AK activation.
	challenge, err := authority.(*xkms.CA).BeginAKActivation(context.Background(),
		&trustedca.CACertificateRequest{}, []byte{1}, cert.Raw)
	if challenge != nil || !errors.Is(err, trustedca.ErrTCGEKCertUntrusted) {
		t.Fatalf("challenge = %v, error = %v, want ErrTCGEKCertUntrusted", challenge, err)
	}
}
