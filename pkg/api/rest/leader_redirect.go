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
	"log/slog"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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

// leaderAPIAddress resolves the leader's endpoint for the protocol the
// request arrived on: QUIC is HTTP/3 on these handlers, REST otherwise. It is
// empty when w carries no resolver or the endpoint is unknown; a failed
// lookup is logged and does not change the 421.
func leaderAPIAddress(w http.ResponseWriter) string {
	ew := findErrorLogWriter(w)
	if ew == nil || ew.leader == nil {
		return ""
	}
	protocol := transport.APIProtocolREST
	if ew.request.ProtoMajor == 3 {
		protocol = transport.APIProtocolQUIC
	}
	ctx := ew.request.Context()
	addr, err := ew.leader.ClusterLeaderEndpoint(ctx, protocol)
	if err != nil {
		logger := ew.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(ctx, "rest: leader endpoint not resolved for a not-leader response",
			slog.String("protocol", protocol), slog.Any("error", err))
		return ""
	}
	return addr
}
