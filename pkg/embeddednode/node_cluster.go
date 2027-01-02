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

//go:build raft

package embeddednode

import (
	"context"
	"slices"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
)

// newStandaloneNode and newClusteredNode are the go-qrdb constructors NewNode
// calls. Only tests replace them, to record the final option list.
var (
	newStandaloneNode = qrdbnode.NewStandaloneNode
	newClusteredNode  = qrdbnode.NewClusteredNode
)

// NewNode hosts a clustered go-qrdb engine when clustering is enabled,
// replicating all datastore state (keys, users, RBAC, custodian records,
// shares, CA serials/revocations, …) across the cluster via Raft. When
// clustering is not enabled it builds a standalone node, so a raft-built
// binary still runs single-node.
//
// Raft mTLS is consulted only for multi-node clusters: a single-node cluster
// uses an in-process transport that needs no peer certificates. For multi-node
// the material comes from [NodeOptions.RaftMTLSResolver], which is required
// ([ErrNilRaftMTLSResolver]): the Raft QUIC transport mandates mTLS between
// peers, and there is no built-in path that would generate a cluster CA key
// on disk.
func NewNode(ctx context.Context, opts *NodeOptions) (*NodeResult, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}

	if !opts.Cluster.Enabled {
		nodeOpts := append(slices.Clone(opts.NodeOptions), serviceprincipal.Option())
		opts.Logger.Info("Hosting qrdb engine in-process via NewStandaloneNode")
		node, err := newStandaloneNode(ctx, opts.QRDB, opts.ServerOptions, nodeOpts...)
		if err != nil {
			return nil, err
		}
		return &NodeResult{Node: node}, nil
	}

	members, err := opts.Cluster.Members()
	if err != nil {
		return nil, err
	}
	nodeOpts := append(slices.Clone(opts.NodeOptions), serviceprincipal.ClusteredOption())

	result := &NodeResult{}
	// A failed build gives the caller no result to stop the advertiser
	// through. Stop accepts a nil advertiser.
	defer func() {
		if result.Node == nil {
			result.Advertiser.Stop()
		}
	}()

	if len(members) > 1 {
		if opts.RaftMTLSResolver == nil {
			return nil, ErrNilRaftMTLSResolver
		}
		mtls, adv, resolveErr := opts.RaftMTLSResolver(ctx, members)
		// Kept before the check: a resolver may fail after starting it.
		result.Advertiser = adv
		if resolveErr != nil {
			return nil, resolveErr
		}
		nodeOpts = append(nodeOpts, qrdbnode.WithRaftMTLS(mtls))

		deliveryOpts, deliveryErr := keyDeliveryOptions(ctx, opts.KeyDeliveryResolver, mtls)
		if deliveryErr != nil {
			return nil, deliveryErr
		}
		nodeOpts = append(nodeOpts, deliveryOpts...)
	}

	opts.Logger.Info("Hosting clustered qrdb engine via NewClusteredNode",
		"node_id", opts.Cluster.NodeID,
		"shard_id", opts.QRDB.Raft.ShardID,
		"raft_address", opts.Cluster.RaftAddress,
		"members", len(members),
		"join", opts.Cluster.Join)

	node, err := newClusteredNode(ctx, opts.QRDB, members, opts.ServerOptions, nodeOpts...)
	if err != nil {
		return nil, err
	}
	result.Node = node
	return result, nil
}
