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
)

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
