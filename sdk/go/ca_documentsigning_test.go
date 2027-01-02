// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	pkgca "github.com/jeremyhahn/go-xkms/pkg/ca"
)

// TestSDK_DocumentSigningProfile issues and verifies a document-signing
// certificate through the SDK names alone, and checks a code-signing
// certificate from the same CA is refused with the SDK error.
func TestSDK_DocumentSigningProfile(t *testing.T) {
	if ProfileNameDocumentSigning != "document-signing" || NewDocumentSigningProfile().Name() != ProfileNameDocumentSigning {
		t.Fatalf("profile name = %q, constructor's %q", ProfileNameDocumentSigning, NewDocumentSigningProfile().Name())
	}
	if ErrCANotDocumentSigning != pkgca.ErrNotDocumentSigning {
		t.Fatal("ErrCANotDocumentSigning does not alias pkg/ca")
	}

	trustedCA := newSDKTestCA(t)
	root, err := trustedCA.CACertificate()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(profile string) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := trustedCA.SignCSR(context.Background(), sdkCSR(t, key), &TrustedCASignOptions{TenantID: sdkTestTenant, Profile: profile})
		if err != nil {
			t.Fatalf("sign under %s: %v", profile, err)
		}
		return cert
	}

	chains, err := VerifyDocumentSigningChain(issue(ProfileNameDocumentSigning), nil, roots)
	if err != nil || len(chains) != 1 {
		t.Fatalf("chains = %d, err = %v, want one chain", len(chains), err)
	}
	if _, err := VerifyDocumentSigningChain(issue(ProfileNameCodeSigning), nil, roots); !errors.Is(err, ErrCANotDocumentSigning) {
		t.Fatalf("code-signing certificate: err = %v, want ErrCANotDocumentSigning", err)
	}
}
