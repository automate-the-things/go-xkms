// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package evidence

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
)

// OIDVirtualTPMPolicy (1.3.6.1.4.1.29377.101.30) is the certificate policy
// that marks an EK or AK certificate as one of a virtual TPM. Only this
// policy separates a virtual TPM's certificate from a platform TPM's: both
// chain to the endorsement intermediate.
var OIDVirtualTPMPolicy = mustOID(1, 3, 6, 1, 4, 1, 29377, 101, 30)

// ErrVirtualTPMSubject reports a subject that is not of the form
// vm:<id>@host:<hex SHA-256 of the host EK's SubjectPublicKeyInfo>.
var ErrVirtualTPMSubject = errors.New("evidence: malformed virtual TPM subject")

// HasVirtualTPMPolicy reports whether cert carries OIDVirtualTPMPolicy.
func HasVirtualTPMPolicy(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, p := range cert.Policies {
		if p.Equal(OIDVirtualTPMPolicy) {
			return true
		}
	}
	return false
}

// HostEKDigest is the SHA-256 of the SubjectPublicKeyInfo of a host's EK.
func HostEKDigest(pub crypto.PublicKey) ([sha256.Size]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(spki), nil
}

// VirtualTPMSubject is the subject common name of a virtual TPM's EK
// certificate: vm:<id>@host:<hex HostEKDigest>.
func VirtualTPMSubject(vmID string, hostEKDigest [sha256.Size]byte) string {
	return "vm:" + vmID + "@host:" + hex.EncodeToString(hostEKDigest[:])
}

// ParseVirtualTPMSubject splits a subject made by VirtualTPMSubject. It
// returns ErrVirtualTPMSubject for anything else.
func ParseVirtualTPMSubject(subject string) (vmID string, hostEKDigest [sha256.Size]byte, err error) {
	rest, ok := strings.CutPrefix(subject, "vm:")
	if !ok {
		return "", hostEKDigest, ErrVirtualTPMSubject
	}
	i := strings.LastIndex(rest, "@host:")
	if i <= 0 {
		return "", hostEKDigest, ErrVirtualTPMSubject
	}
	vmID, hexDigest := rest[:i], rest[i+len("@host:"):]
	if len(hexDigest) != hex.EncodedLen(sha256.Size) || strings.ToLower(hexDigest) != hexDigest {
		return "", hostEKDigest, ErrVirtualTPMSubject
	}
	if _, err := hex.Decode(hostEKDigest[:], []byte(hexDigest)); err != nil {
		return "", [sha256.Size]byte{}, ErrVirtualTPMSubject
	}
	return vmID, hostEKDigest, nil
}
