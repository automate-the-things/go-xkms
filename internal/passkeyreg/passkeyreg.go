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

// Package passkeyreg holds the answer to a passkey registration that a cluster
// follower could not finish. The browser route and the SDK route both give it.
package passkeyreg

import (
	"errors"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

const (
	// NotSaved answers a registration whose passkey was not saved. A public
	// registration has created its account by then, and registration is refused
	// for an account that exists, so its caller has no step to take alone.
	NotSaved = "the passkey was not saved: if you are signed in, add it again; " +
		"if you are registering, an administrator has to delete the new account before you can register again"

	// NoToken answers a registration whose passkey was saved but that issued no
	// token.
	NoToken = "the passkey was saved but no token was issued, sign in with the new passkey"

	// InviteNotSaved answers the passkey of an invitation that was not saved.
	// The invitation can be used again.
	InviteNotSaved = "the passkey was not saved, start again from the first step with the same invitation"

	// InvitePending answers an invitation whose passkey was saved and whose
	// account is known to be pending still. The invitation enrols only an
	// account without a passkey, so it cannot be used again.
	InvitePending = "the passkey was saved but the account was not activated, " +
		"an administrator has to delete the account and invite you again"

	// InviteUnconfirmed answers an invitation whose passkey was saved and whose
	// account may be active.
	InviteUnconfirmed = "the passkey was saved but it is not known whether the account was activated: " +
		"sign in with the new passkey, and if that is refused, ask an administrator to check the account"

	// InviteNotWithdrawn answers an invitation whose account another request
	// activated or disabled, and whose passkey could not be removed again.
	InviteNotWithdrawn = "the account was already activated or disabled and the new passkey could not be removed, " +
		"ask an administrator to check the passkeys of the account"
)

// InviteError marks a failure of an invitation after its passkey was saved. It
// reads as its cause.
type InviteError struct {
	// Answer is what the invited person reads: InvitePending only where a read
	// after the failure confirmed that state, InviteUnconfirmed or
	// InviteNotWithdrawn otherwise.
	Answer string
	// Err is why the invitation failed.
	Err error
}

// Error implements the error interface.
func (e *InviteError) Error() string { return e.Err.Error() }

// Unwrap returns the cause.
func (e *InviteError) Unwrap() error { return e.Err }

// InviteAnswer returns the answer to the passkey of an invitation that failed
// with err because this node is not the leader, and "" for any other error.
func InviteAnswer(err error) string {
	if FollowerAnswer(err) == "" {
		return ""
	}
	var invite *InviteError
	if errors.As(err, &invite) {
		return invite.Answer
	}
	return InviteNotSaved
}

// FollowerAnswer returns the answer to a registration that failed with err
// because this node is not the leader, and "" for any other error. The ceremony
// is used up, so the leader could not finish it.
func FollowerAnswer(err error) string {
	var notLeader *qrdbtransport.NotLeaderError
	if !errors.As(err, &notLeader) {
		return ""
	}
	// webauthn.Service names the step that failed; these two follow the save of
	// the passkey.
	var step *webauthn.WebAuthnError
	if errors.As(err, &step) && (step.Op == "save user" || step.Op == "generate token") {
		return NoToken
	}
	return NotSaved
}
