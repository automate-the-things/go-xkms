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
	"errors"
	"math/big"
)

// ErrMalformedCertID reports an RFC 9773 certificate identifier that cannot be built or parsed.
var ErrMalformedCertID = errors.New("acme: malformed ARI certificate identifier")

// CertID is the RFC 9773 §4.1 certificate identifier: the issuer's AKI keyIdentifier and the serial.
type CertID struct {
	AKI    []byte
	Serial *big.Int
}

// NewCertID builds the identifier of cert.
func NewCertID(cert *x509.Certificate) (CertID, error) {
	return CertID{}, nil
}

// ParseCertID parses an RFC 9773 §4.1 certificate identifier.
func ParseCertID(s string) (CertID, error) {
	return CertID{Serial: new(big.Int)}, nil
}

// SerialBytes returns the content octets of the serial's DER INTEGER encoding.
func (c CertID) SerialBytes() []byte {
	return nil
}

// String returns the identifier in its RFC 9773 §4.1 text form.
func (c CertID) String() string {
	return ""
}
