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

package server

import (
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// leaderEndpointSource is the one call the adapter makes on the embedded
// node's cluster client; *qrdbsdk.ClusterClient implements it.
type leaderEndpointSource interface {
	LeaderEndpoint(ctx context.Context, shardID uint64, p qrdbsdk.APIProtocol) (string, error)
}

// clusterClientAdapter bridges the embedded go-qrdb node's *ClusterClient to
// the xkms.ClusterClient contract the servicer depends on. It performs only
// shape translation; every decision (validation, authorization, standalone
// handling) stays in the layers that own it.
type clusterClientAdapter struct {
	cluster leaderEndpointSource

	// callContext binds the lookup to the node's service principal. Naming
	// the leader completes a refusal the caller has already been given; run
	// as the caller, go-qrdb would refuse it to every role that may write a
	// key but may not list the cluster's peers.
	callContext func(context.Context) (context.Context, error)
}

var _ xkms.ClusterClient = (*clusterClientAdapter)(nil)

// LeaderEndpoint resolves the address to dial to reach the shard leader over
// the named API protocol. An unknown protocol name is rejected by the qrdb SDK
// with a typed error rather than silently returning no endpoint.
//
// A QUIC caller is given no address. xkmsd's QUIC API is HTTP/3 on the REST
// port, which a member turns off with rest.http3, and go-qrdb does not publish
// that setting: the leader's REST endpoint may not answer HTTP/3. go-qrdb's own
// "quic" endpoint is its native binary transport, which xkmsd does not serve.
func (a *clusterClientAdapter) LeaderEndpoint(ctx context.Context, shardID uint64, protocol string) (string, error) {
	p := qrdbsdk.APIProtocol(protocol)
	if p == qrdbsdk.APIProtocolQUIC {
		return "", nil
	}
	ctx, err := a.callContext(ctx)
	if err != nil {
		return "", &errs.Wrapped{Msg: "bind the leader lookup to the node's service principal", Err: err}
	}
	return a.cluster.LeaderEndpoint(ctx, shardID, p)
}
