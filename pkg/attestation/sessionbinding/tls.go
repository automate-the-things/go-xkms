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

package sessionbinding

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"fmt"
)

const (
	// ExporterLabel is the TLS exporter label (RFC 5705, RFC 9846 section 7.5)
	// of this binding. It is its own, so a value exported for another protocol
	// on the same session is never accepted here.
	ExporterLabel = "EXPORTER-xkms-session-binding"

	// ExporterLength is the number of bytes exported.
	ExporterLength = 32
)

// Challenge is what one caller has bound: the inputs of its leaf digest.
type Challenge struct {
	// Nonce is the caller's nonce.
	Nonce []byte
	// ServingSPKI is the DER SubjectPublicKeyInfo of the key that serves the
	// caller's session.
	ServingSPKI []byte
	// Exporter is the exporter value of the caller's session, nil when the
	// caller supplied none.
	Exporter []byte
}

// ExporterValue returns the exporter value of a TLS session: ExporterLength
// bytes under ExporterLabel with no context. Both ends of one session derive
// the same value, and no other session yields it. A session that is missing,
// whose handshake is not complete, or that exports no keying material (TLS 1.2
// without the extended master secret) returns ErrSessionNotBound.
func ExporterValue(state *tls.ConnectionState) ([]byte, error) {
	if err := established(state); err != nil {
		return nil, err
	}
	value, err := state.ExportKeyingMaterial(ExporterLabel, nil, ExporterLength)
	if err != nil {
		return nil, fmt.Errorf("%w: export keying material: %w", ErrSessionNotBound, err)
	}
	return value, nil
}

// ChallengeFromTLS returns the challenge of a caller, for the side that serves
// the session state and answers. servingCert is the certificate that side
// presented on it. suppliedExporter is the exporter value the caller sent, nil
// when it sent none: the challenge then has no channel binding. A supplied
// value, an empty one included, is bound only when it equals the session's own;
// any other returns ErrChannelBindingMismatch, so a value relayed from another
// session gets no evidence.
func ChallengeFromTLS(state *tls.ConnectionState, servingCert *x509.Certificate, nonce, suppliedExporter []byte) (Challenge, error) {
	if err := established(state); err != nil {
		return Challenge{}, err
	}
	spki, err := certificateSPKI(servingCert)
	if err != nil {
		return Challenge{}, err
	}
	if len(nonce) == 0 {
		return Challenge{}, fmt.Errorf("%w: challenge without a nonce", errInvalidInput)
	}
	c := Challenge{Nonce: bytes.Clone(nonce), ServingSPKI: spki}
	if suppliedExporter == nil {
		return c, nil
	}
	own, err := ExporterValue(state)
	if err != nil {
		return Challenge{}, err
	}
	if subtle.ConstantTimeCompare(own, suppliedExporter) != 1 {
		return Challenge{}, ErrChannelBindingMismatch
	}
	c.Exporter = own
	return c, nil
}

// ServingSPKI returns the DER SubjectPublicKeyInfo of the key that serves the
// session, for the caller: the key of the certificate its peer presented. It
// does not check the certificate; the handshake did, or the caller does.
func ServingSPKI(state *tls.ConnectionState) ([]byte, error) {
	if err := established(state); err != nil {
		return nil, err
	}
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("%w: the peer presented no certificate", ErrSessionNotBound)
	}
	return certificateSPKI(state.PeerCertificates[0])
}

// established refuses a missing session and one whose handshake is not
// complete.
func established(state *tls.ConnectionState) error {
	if state == nil {
		return fmt.Errorf("%w: no TLS connection state", ErrSessionNotBound)
	}
	if !state.HandshakeComplete {
		return fmt.Errorf("%w: TLS handshake not complete", ErrSessionNotBound)
	}
	return nil
}

// certificateSPKI returns a copy of cert's DER SubjectPublicKeyInfo.
func certificateSPKI(cert *x509.Certificate) ([]byte, error) {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return nil, fmt.Errorf("%w: no serving certificate", ErrSessionNotBound)
	}
	return bytes.Clone(cert.RawSubjectPublicKeyInfo), nil
}
