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

package keyuse

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
)

// verifyWebAuthn verifies a passkey's registration.
//
// Only the format "packed" with certificates passes. There the authenticator
// signs the authenticator data it made, with a key its maker certified. In
// "tpm" and "android-key" the host composes that data; in "fido-u2f" the
// signature leaves the flags out, so the host could set user verification.
//
// The WebAuthn library verifies the signature over the authenticator data
// and the client data, and the form of the signer's certificate, which says
// that it attests authenticators. The rest is compared here: the signer's
// chain, the ceremony, the credential, the relying party and the user
// verification flag. The challenge is not checked: an enrolment has none
// from the server, and the evidence is about the key, not about who sends it.
func (v *Verifier) verifyWebAuthn(ctx context.Context, ev Evidence, enrolled EnrolledKey) (*Result, error) {
	registration, err := protocol.ParseCredentialCreationResponseBytes(ev.Statement)
	if err != nil {
		return nil, fmt.Errorf("%w: registration: %w", ErrStatement, err)
	}
	chain, err := parseChain(ev.Chain)
	if err != nil {
		return nil, err
	}
	object := &registration.Response.AttestationObject
	if object.Format != string(protocol.AttestationFormatPacked) {
		return nil, fmt.Errorf("%w: attestation format %q", ErrNoMaker, object.Format)
	}
	signers, err := packedSigners(object.AttStatement)
	if err != nil {
		return nil, err
	}
	if ceremony := registration.Response.CollectedClientData.Type; ceremony != protocol.CreateCeremony {
		return nil, fmt.Errorf("%w: client data of type %q", ErrStatement, ceremony)
	}
	clientDataHash := sha256.Sum256(registration.Raw.AttestationResponse.ClientDataJSON)
	if err := object.VerifyAttestation(clientDataHash[:], nil, protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return nil, fmt.Errorf("%w: attestation: %w", ErrStatement, err)
	}

	result, err := v.result(ctx, FormatWebAuthn, signers[0], append(signers[1:], chain...), object.AuthData.Flags.HasUserVerified())
	if err != nil {
		return nil, err
	}
	attested := object.AuthData.AttData.CredentialID
	if len(enrolled.CredentialID) == 0 ||
		!bytes.Equal(attested, enrolled.CredentialID) || !bytes.Equal(registration.RawID, enrolled.CredentialID) {
		return nil, fmt.Errorf("%w: the credential ID differs", ErrOtherKey)
	}
	relyingParty := sha256.Sum256([]byte(enrolled.RelyingParty))
	if enrolled.RelyingParty == "" || !bytes.Equal(object.AuthData.RPIDHash, relyingParty[:]) {
		return nil, fmt.Errorf("%w: the relying party differs", ErrOtherKey)
	}
	return result, nil
}

// packedSigners returns the certificates of a packed statement, the signer's
// first. A statement without any is a self-attestation.
func packedSigners(statement map[string]any) ([]*x509.Certificate, error) {
	x5c, present := statement["x5c"]
	if !present {
		return nil, fmt.Errorf("%w: self-attestation", ErrNoMaker)
	}
	entries, ok := x5c.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: x5c is not a list", ErrStatement)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: x5c is empty", ErrNoMaker)
	}
	chain := make([][]byte, 0, len(entries))
	for i, entry := range entries {
		der, ok := entry.([]byte)
		if !ok {
			return nil, fmt.Errorf("%w: x5c entry %d is not a byte string", ErrStatement, i)
		}
		chain = append(chain, der)
	}
	return parseChain(chain)
}
