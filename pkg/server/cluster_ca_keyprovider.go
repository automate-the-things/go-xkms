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
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	clustercapkg "github.com/jeremyhahn/go-xkms/pkg/trust/clusterca"
)

// trustedCAIsClusterCA reports whether the TrustedCA is go-qrdb's cluster CA
// (Key A): a CA is configured and no other CA owns the cluster identity. A
// standalone node, and a clustered node whose Raft leaf the TrustedCA issues
// (ACME or local-CA mode, any key backend), qualify. Operator-supplied Raft
// TLS is BYO-TLS with no Key A.
func (s *Server) trustedCAIsClusterCA() bool {
	if s.config.CA == nil {
		return false
	}
	cluster := s.config.Cluster
	return !cluster.Enabled || !cluster.RaftTLS.Enabled()
}

// clusterCAKeyProviderOptions returns the node option that makes the TrustedCA
// go-qrdb's cluster CA through WithClusterCAKeyProvider (go-xkms#1381): every
// Key A signature goes through the TrustedCA's crypto.Signer and no CA key
// bytes reach the node. The provider is bound in initializeCA; nil when the
// TrustedCA is not the cluster CA.
func (s *Server) clusterCAKeyProviderOptions() []qrdbnode.NodeOption {
	if !s.trustedCAIsClusterCA() {
		return nil
	}
	s.clusterCAKeyProvider = clustercapkg.NewKeyProvider(s.config.Cluster.RaftEnrollment.ClusterCACN)
	return []qrdbnode.NodeOption{qrdbnode.WithClusterCAKeyProvider(s.clusterCAKeyProvider)}
}

// headSignerProviderOptions returns the node option that makes the CA key
// sign every verifiable log's checkpoints (docs/SPEC.md transparency log):
// without it go-qrdb falls back to its software head-signing key. The
// provider is bound to the TrustedCA once the CA is built (initCA).
func (s *Server) headSignerProviderOptions() []qrdbnode.NodeOption {
	s.headSignerProvider = tlog.NewHeadSignerProvider()
	return []qrdbnode.NodeOption{qrdbnode.WithHeadSignerProvider(s.headSignerProvider)}
}

// bindCAProviders binds the cluster CA key provider and the
// transparency-log head signer to the TrustedCA once it is built. The head
// signer signs with the cluster CA identity (docs/SPEC.md): the same
// identity-resolving provider as Key A, so IssuerForIdentity(ClusterCACN)
// when that is set and the selected CA otherwise.
func (s *Server) bindCAProviders(trustedCA clustercapkg.SigningCA) error {
	if s.clusterCAKeyProvider != nil {
		if err := s.clusterCAKeyProvider.Bind(trustedCA); err != nil {
			return &ErrCAInit{Operation: "bind cluster CA", Err: err}
		}
	}
	if s.headSignerProvider == nil {
		return nil
	}
	identity := s.clusterCAKeyProvider
	if identity == nil {
		cn := ""
		if s.config != nil {
			cn = s.config.Cluster.RaftEnrollment.ClusterCACN
		}
		identity = clustercapkg.NewKeyProvider(cn)
		if err := identity.Bind(trustedCA); err != nil {
			return &ErrCAInit{Operation: "bind transparency-log head signer", Err: err}
		}
	}
	if err := s.headSignerProvider.Bind(identity); err != nil {
		return &ErrCAInit{Operation: "bind transparency-log head signer", Err: err}
	}
	// A CA key no log checkpoint can be signed with turns the CA's log off
	// (tlog.NodeAppender appends nothing): say so once at startup, and for
	// as long as the node runs in its health output, as a degraded check.
	if _, err := s.headSignerProvider.KeyType(context.Background()); tlog.IsUnsupportedKey(err) {
		if s.logger != nil {
			s.logger.Warn("Transparency log off: the CA key cannot sign a log checkpoint; the CA issues without log entries", "error", err)
		}
		if s.healthChecker != nil {
			s.healthChecker.RegisterCheck(transparencyLogHealthCheck, transparencyLogOffCheck(err))
		}
	}
	return nil
}

// transparencyLogHealthCheck names the health check that reports a
// transparency log the CA key cannot sign.
const transparencyLogHealthCheck = "transparency-log"

// transparencyLogOffCheck reports the CA's transparency log as off, degraded:
// every issuance, revocation and image signature goes unlogged.
func transparencyLogOffCheck(cause error) func(context.Context) qrdbsdk.HealthCheckResult {
	return func(context.Context) qrdbsdk.HealthCheckResult {
		return qrdbsdk.HealthCheckResult{
			Name:    transparencyLogHealthCheck,
			Status:  qrdbsdk.HealthCheckStatusDegraded,
			Message: "Transparency log off: the CA key cannot sign a log checkpoint; issuance, revocation and image signing are not logged",
			Error:   cause.Error(),
		}
	}
}
