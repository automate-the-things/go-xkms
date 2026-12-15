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

package common

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ErrMalformedCertID reports an RFC 9773 certificate identifier that cannot be built or parsed.
var ErrMalformedCertID = errors.New("acme: malformed ARI certificate identifier")

// CertID is the RFC 9773 §4.1 certificate identifier: the issuer's AKI keyIdentifier and the serial.
type CertID struct {
	AKI    []byte
	Serial *big.Int
}

// NewCertID builds the identifier of cert; it needs an AKI keyIdentifier and a positive serial.
func NewCertID(cert *x509.Certificate) (CertID, error) {
	if cert == nil {
		return CertID{}, fmt.Errorf("%w: nil certificate", ErrMalformedCertID)
	}
	if len(cert.AuthorityKeyId) == 0 {
		return CertID{}, fmt.Errorf("%w: certificate has no authority key identifier", ErrMalformedCertID)
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
		return CertID{}, fmt.Errorf("%w: certificate serial is not positive", ErrMalformedCertID)
	}
	return CertID{
		AKI:    append([]byte(nil), cert.AuthorityKeyId...),
		Serial: new(big.Int).Set(cert.SerialNumber),
	}, nil
}

// ParseCertID parses an RFC 9773 §4.1 certificate identifier: unpadded base64url AKI, ".", unpadded base64url DER serial.
func ParseCertID(s string) (CertID, error) {
	akiText, serialText, ok := strings.Cut(s, ".")
	if !ok || strings.Contains(serialText, ".") {
		return CertID{}, fmt.Errorf("%w: expected exactly one '.' separator", ErrMalformedCertID)
	}
	if akiText == "" || serialText == "" {
		return CertID{}, fmt.Errorf("%w: empty AKI or serial", ErrMalformedCertID)
	}
	// The strict decoder skips CR and LF, so a component holding them
	// would decode to a value its text does not spell, or to nothing.
	if strings.ContainsAny(s, "\r\n") {
		return CertID{}, fmt.Errorf("%w: line break in the AKI or serial", ErrMalformedCertID)
	}
	aki, err := base64.RawURLEncoding.Strict().DecodeString(akiText)
	if err != nil {
		return CertID{}, fmt.Errorf("%w: AKI is not unpadded base64url: %v", ErrMalformedCertID, err)
	}
	der, err := base64.RawURLEncoding.Strict().DecodeString(serialText)
	if err != nil {
		return CertID{}, fmt.Errorf("%w: serial is not unpadded base64url: %v", ErrMalformedCertID, err)
	}
	if len(aki) == 0 || len(der) == 0 {
		return CertID{}, fmt.Errorf("%w: empty AKI or serial", ErrMalformedCertID)
	}
	if der[0]&0x80 != 0 {
		return CertID{}, fmt.Errorf("%w: serial is negative", ErrMalformedCertID)
	}
	if len(der) > 1 && der[0] == 0 && der[1]&0x80 == 0 {
		return CertID{}, fmt.Errorf("%w: serial is not minimally encoded", ErrMalformedCertID)
	}
	serial := new(big.Int).SetBytes(der)
	if serial.Sign() == 0 {
		return CertID{}, fmt.Errorf("%w: serial is zero", ErrMalformedCertID)
	}
	return CertID{AKI: aki, Serial: serial}, nil
}

// SerialBytes returns the content octets of the serial's DER INTEGER encoding.
func (c CertID) SerialBytes() []byte {
	if c.Serial == nil {
		return nil
	}
	b := c.Serial.Bytes()
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// String returns the identifier in its RFC 9773 §4.1 text form.
func (c CertID) String() string {
	return base64.RawURLEncoding.EncodeToString(c.AKI) + "." + base64.RawURLEncoding.EncodeToString(c.SerialBytes())
}
