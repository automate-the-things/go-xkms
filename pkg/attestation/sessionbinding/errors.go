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

import "errors"

// The errors of a session binding. An algorithm outside the allowed names is
// not among them: it returns cryptoagility.ErrNoAllowedAlgorithm, the one
// name negotiation, key release and this package report it by.
var (
	// ErrSessionNotBound is returned when a TLS session gives nothing to bind
	// to: there is no session, its handshake is not complete, it exports no
	// keying material, or it presented no serving certificate.
	ErrSessionNotBound = errors.New("sessionbinding: TLS session cannot be bound")

	// ErrServingKeyMismatch is returned when the evidence binds another
	// serving key than the one of the caller's session.
	ErrServingKeyMismatch = errors.New("sessionbinding: evidence does not bind the session's serving key")

	// ErrChannelBindingMismatch is returned when an exporter value is not the
	// one of the session it is checked against.
	ErrChannelBindingMismatch = errors.New("sessionbinding: exporter value is not the session's")

	// ErrChannelBindingRequired is returned when the caller requires the
	// channel binding and the answer carries none.
	ErrChannelBindingRequired = errors.New("sessionbinding: channel binding required")

	// ErrInclusionProofInvalid is returned when the inclusion path of a
	// challenge does not lead to the root the evidence binds.
	ErrInclusionProofInvalid = errors.New("sessionbinding: inclusion proof invalid")

	// ErrWindowFull is returned for a challenge above the largest number a
	// window takes.
	ErrWindowFull = errors.New("sessionbinding: challenge window is full")
)

// errInvalidInput is wrapped by the refusal of an input no digest is defined
// for: a missing or over-long nonce or serving key, a tree of no leaves, a
// root of another length than the tree hash gives.
var errInvalidInput = errors.New("sessionbinding: invalid input")
