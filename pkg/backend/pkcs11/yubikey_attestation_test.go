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

//go:build pkcs11 && yubikey_hardware

package pkcs11

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	p11 "github.com/miekg/pkcs11"
)

// yubikeyAttestation9D is the subject the card gives its attestation of slot
// 9D (Yubico, "PIV Attestation", section "Implementation",
// https://developers.yubico.com/PIV/Introduction/PIV_attestation.html).
const yubikeyAttestation9D = "YubiKey PIV Attestation 9d"

// makerRoots is a trust-root store with the given authenticator-maker roots.
type makerRoots []*x509.Certificate

func (r makerRoots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	if purpose != truststore.PurposeAuthenticatorMaker {
		return nil, nil
	}
	return r, nil
}

// TestYubiKeyPIV_AttestationShowsPINPolicy has the card make a key in slot 9D
// and reads the card's own attestation of it with pkg/attestation/keyuse. The
// key is made without a policy, so it has the slot's default, a PIN once in a
// session, and the evidence has to say that it needs the PIN. The trusted
// root is the card's own attestation certificate: this test is about the form
// of a genuine attestation, not about the maker's root.
func TestYubiKeyPIV_AttestationShowsPINPolicy(t *testing.T) {
	yk := openYubiKey(t)
	defer yk.close()

	if err := yk.ctx.Login(yk.session, p11.CKU_SO, yubikeyDefaultMgmtKey); err != nil {
		if !errors.Is(err, p11.Error(p11.CKR_USER_ALREADY_LOGGED_IN)) {
			t.Fatalf("SO login: %v", err)
		}
	}
	id := []byte{0x03} // PIV slot 9D
	publicKey, _, err := yk.ctx.GenerateKeyPair(yk.session,
		[]*p11.Mechanism{p11.NewMechanism(p11.CKM_EC_KEY_PAIR_GEN, nil)},
		[]*p11.Attribute{
			p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PUBLIC_KEY),
			p11.NewAttribute(p11.CKA_KEY_TYPE, p11.CKK_EC),
			p11.NewAttribute(p11.CKA_TOKEN, true),
			p11.NewAttribute(p11.CKA_ID, id),
			// The curve P-256, as a DER object identifier.
			p11.NewAttribute(p11.CKA_EC_PARAMS, []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}),
			p11.NewAttribute(p11.CKA_VERIFY, true),
		},
		[]*p11.Attribute{
			p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PRIVATE_KEY),
			p11.NewAttribute(p11.CKA_KEY_TYPE, p11.CKK_EC),
			p11.NewAttribute(p11.CKA_TOKEN, true),
			p11.NewAttribute(p11.CKA_ID, id),
			p11.NewAttribute(p11.CKA_PRIVATE, true),
			p11.NewAttribute(p11.CKA_SIGN, true),
		})
	if err != nil {
		t.Fatalf("GenerateKeyPair(ECDSA P-256, slot 9D): %v", err)
	}
	attrs, err := yk.ctx.GetAttributeValue(yk.session, publicKey, []*p11.Attribute{p11.NewAttribute(p11.CKA_EC_POINT, nil)})
	if err != nil || len(attrs) == 0 {
		t.Fatalf("GetAttributeValue(CKA_EC_POINT): %v", err)
	}
	var point []byte
	if _, err := asn1.Unmarshal(attrs[0].Value, &point); err != nil {
		t.Fatalf("CKA_EC_POINT: %v", err)
	}
	enrolled, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatalf("CKA_EC_POINT: %v", err)
	}

	certs := yk.certificates(t)
	var slot, card *x509.Certificate
	for _, cert := range certs {
		if cert.Subject.CommonName == yubikeyAttestation9D {
			slot = cert
		}
	}
	if slot == nil {
		t.Fatalf("no certificate with the subject %q among the %d of the card", yubikeyAttestation9D, len(certs))
	}
	for _, cert := range certs {
		if bytes.Equal(cert.RawSubject, slot.RawIssuer) {
			card = cert
		}
	}
	if card == nil {
		t.Fatalf("the card shows no attestation certificate %q", slot.Issuer)
	}

	v, err := keyuse.NewVerifier(makerRoots{card})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	got, err := v.Verify(t.Context(),
		keyuse.Evidence{Format: keyuse.FormatPIV, Statement: slot.Raw},
		keyuse.EnrolledKey{PublicKey: enrolled})
	if err != nil {
		t.Fatalf("a genuine attestation is refused: %v", err)
	}
	if !got.NeedsPIN {
		t.Fatal("NeedsPIN is false for a key with the PIN policy \"once\"")
	}
}

// certificates returns every certificate the card shows that can be parsed.
func (y *ykctx) certificates(t *testing.T) []*x509.Certificate {
	t.Helper()
	if err := y.ctx.FindObjectsInit(y.session, []*p11.Attribute{
		p11.NewAttribute(p11.CKA_CLASS, p11.CKO_CERTIFICATE),
	}); err != nil {
		t.Fatalf("FindObjectsInit: %v", err)
	}
	handles, _, err := y.ctx.FindObjects(y.session, 100)
	if finalErr := y.ctx.FindObjectsFinal(y.session); err == nil {
		err = finalErr
	}
	if err != nil {
		t.Fatalf("FindObjects: %v", err)
	}
	var certs []*x509.Certificate
	for _, handle := range handles {
		attrs, err := y.ctx.GetAttributeValue(y.session, handle, []*p11.Attribute{p11.NewAttribute(p11.CKA_VALUE, nil)})
		if err != nil || len(attrs) == 0 {
			t.Logf("certificate object %d has no value: %v", handle, err)
			continue
		}
		cert, err := x509.ParseCertificate(attrs[0].Value)
		if err != nil {
			t.Logf("certificate object %d cannot be parsed: %v", handle, err)
			continue
		}
		certs = append(certs, cert)
	}
	return certs
}
