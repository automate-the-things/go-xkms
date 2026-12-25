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

// Package seedsign re-exports go-xkms's first-boot seed signing for SDK
// consumers: the signer, the verifier of pinned public keys and the scheme
// negotiation. The implementation is pkg/seedsign.
package seedsign

import pkgseedsign "github.com/jeremyhahn/go-xkms/pkg/seedsign"

// PayloadType is the DSSE payload type of a first-boot seed.
const PayloadType = pkgseedsign.PayloadType

// Types.
type (
	// Verifier verifies seeds under pinned public keys.
	Verifier = pkgseedsign.Verifier
	// Pin is a public key a seed may be signed by.
	Pin = pkgseedsign.Pin
	// KeyRef names a signing key and its version.
	KeyRef = pkgseedsign.KeyRef
	// Signature is one signature of an envelope.
	Signature = pkgseedsign.Signature
	// Envelope is the DSSE envelope of a seed.
	Envelope = pkgseedsign.Envelope
	// SignFunc signs a pre-authentication encoding in a key store.
	SignFunc = pkgseedsign.SignFunc
)

// Functions.
var (
	// NewVerifier returns a verifier of pinned public keys.
	NewVerifier = pkgseedsign.NewVerifier
	// ChooseScheme negotiates the signature scheme under a key.
	ChooseScheme = pkgseedsign.ChooseScheme
	// HashFor returns the digest of a scheme.
	HashFor = pkgseedsign.HashFor
	// Sign signs a seed document.
	Sign = pkgseedsign.Sign
	// ParseKeyRef parses a DSSE keyid.
	ParseKeyRef = pkgseedsign.ParseKeyRef
	// Marshal returns the wire form of an envelope.
	Marshal = pkgseedsign.Marshal
	// Unmarshal decodes an envelope and verifies nothing.
	Unmarshal = pkgseedsign.Unmarshal
)

// Errors.
var (
	ErrSchemeRefused     = pkgseedsign.ErrSchemeRefused
	ErrSchemeKeyMismatch = pkgseedsign.ErrSchemeKeyMismatch
	ErrNoPinnedSignature = pkgseedsign.ErrNoPinnedSignature
	ErrSchemeMismatch    = pkgseedsign.ErrSchemeMismatch
	ErrPrivateKeyPin     = pkgseedsign.ErrPrivateKeyPin
	ErrInvalidPin        = pkgseedsign.ErrInvalidPin
	ErrInvalidKeyRef     = pkgseedsign.ErrInvalidKeyRef
	ErrInvalidEnvelope   = pkgseedsign.ErrInvalidEnvelope
	ErrInvalidDocument   = pkgseedsign.ErrInvalidDocument
	ErrSignFailed        = pkgseedsign.ErrSignFailed
)
