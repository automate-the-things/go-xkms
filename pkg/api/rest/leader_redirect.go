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

package rest

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/jeremyhahn/go-xkms/internal/passkeyreg"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend/importtoken"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// leaderEndpointResolver resolves the leader's advertised API endpoint for a
// protocol; *xkms.XKMSService implements it.
type leaderEndpointResolver interface {
	ClusterLeaderEndpoint(ctx context.Context, protocol string) (string, error)
}

// redirectNotLeader answers a request a Raft follower refused with 421 and
// the leader's API endpoint, so the client can retry on the leader. It
// reports whether err was a not-leader error; for any other error it writes
// nothing.
//
// It is the one place the REST surface resolves the leader. The error writers
// receive only the ResponseWriter, so the request and the resolver come from
// the errorLogWriter that errorLogMiddleware installs on both REST mounts.
// writeErrorWithMessage calls it, so only a writer that classifies, replaces
// or withholds err before writeError sees it has to call it first.
func redirectNotLeader(w http.ResponseWriter, err error) bool {
	nl, ok := xkms.AsNotLeader(err)
	if !ok {
		return false
	}
	nl.LeaderAPIAddress = leaderAPIAddress(w)
	writeNotLeader(w, nl)
	return true
}

// errStartAgain is what the client reads when a request that cannot be repeated
// failed on a follower.
var errStartAgain = &errs.Message{Msg: "the request used up its one-time input and was not completed, start again from the first step"}

// refuseSpent answers a not-leader error of a request that has used up an input
// valid once and known to this node alone: a ceremony session, an import token.
// The leader could not serve a repeat, so the answer is 409 and names no
// leader. It reports whether err was a not-leader error; for any other error it
// writes nothing.
func refuseSpent(w http.ResponseWriter, err error) bool {
	if _, ok := xkms.AsNotLeader(err); !ok {
		return false
	}
	writeSpent(w, err, errStartAgain)
	return true
}

// writeSpent logs err and answers 409 with answer.
func writeSpent(w http.ResponseWriter, err, answer error) {
	logWithheldError(w, err, http.StatusConflict)
	writeError(w, answer, http.StatusConflict)
}

// refuseSpentRegistration is refuseSpent for a passkey registration, whose
// first step refuses the account that it created: the answer names the step
// that is left.
func refuseSpentRegistration(w http.ResponseWriter, err error) bool {
	answer := passkeyreg.FollowerAnswer(err)
	if answer == "" {
		return false
	}
	writeSpent(w, err, &errs.Message{Msg: answer})
	return true
}

// errInviteNotActivated is what the client reads when an invitation saved the
// passkey and did not activate the account. The invitation enrols only an
// account without a passkey, so it cannot be used again.
var errInviteNotActivated = &errs.Message{Msg: "the passkey was saved but the account was not activated, an administrator has to delete the account and invite you again"}

// refuseSpentInvite is refuseSpent for the passkey of an invitation, which
// starts again only while the passkey is not saved.
func refuseSpentInvite(w http.ResponseWriter, err error) bool {
	var activation *xkms.ErrUserOperation
	answer := passkeyreg.FollowerAnswer(err)
	if answer == passkeyreg.NoToken || (answer != "" && errors.As(err, &activation)) {
		writeSpent(w, err, errInviteNotActivated)
		return true
	}
	return refuseSpent(w, err)
}

// refuseSpentImport is refuseSpent for a request that carries an import token.
// Only the backend knows whether the failure used the token up: where it did
// not, the leader may serve the repeat, and the caller answers as for any key
// operation.
func refuseSpentImport(w http.ResponseWriter, err error) bool {
	var spent *importtoken.SpentError
	return errors.As(err, &spent) && refuseSpent(w, err)
}

// leaderAPIAddress resolves the leader's REST endpoint. It is empty when w
// carries no resolver or the endpoint is unknown; a failed lookup is logged and
// does not change the 421. It is always empty for a request over HTTP/3: the
// leader serves HTTP/3 only where its rest.http3 is on, and the cluster does
// not publish that setting.
func leaderAPIAddress(w http.ResponseWriter) string {
	ew := findErrorLogWriter(w)
	if ew == nil || ew.leader == nil || ew.request.ProtoMajor == 3 {
		return ""
	}
	ctx := ew.request.Context()
	addr, err := ew.leader.ClusterLeaderEndpoint(ctx, transport.APIProtocolREST)
	if err != nil {
		logger := ew.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(ctx, "rest: leader endpoint not resolved for a not-leader response",
			slog.Any("error", err))
		return ""
	}
	return addr
}
