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
	"errors"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// refuseBackendsNotCompiledIn returns the *xkms.FeatureNotCompiledError of
// the first backend cfg uses that this binary was built without, or nil. It
// reads only the configuration and the backend registry, so New calls it
// before anything starts.
//
// Only a name that a build tag compiles in is refused here. Any other name
// that is not a registered backend (a strategy such as "passphrase", a
// misspelled default_backend) is left to the step that reads the setting,
// which knows what the name may be.
//
// `xkmsd init` makes the same refusal before it writes anything, in
// cmd/xkmsd's function of this name; a setting added here belongs there too.
func refuseBackendsNotCompiledIn(cfg *config.Config) error {
	for _, name := range configuredBackendNames(cfg) {
		name = strings.ToLower(strings.TrimSpace(name))
		_, err := xkms.RequireBackend(xkms.BackendType(name))
		var notCompiled *xkms.FeatureNotCompiledError
		if errors.As(err, &notCompiled) && notCompiled.Tag != "" {
			return notCompiled
		}
	}
	return nil
}

// configuredBackendNames lists the names cfg uses where a backend can be
// named. A setting that is not in use is left out: a disabled block, the
// secret_backend of a disabled frost block, barrier.strategy when no embedded
// node seals with it, and cluster.raft_enrollment.key_backend when the node
// enrolls no Raft transport key. frost comes after the backend that holds its
// shares, as it does at start.
func configuredBackendNames(cfg *config.Config) []string {
	var names []string
	add := func(name xkms.BackendType, enabled bool) {
		if enabled {
			names = append(names, string(name))
		}
	}
	b := &cfg.Backends
	add(xkms.BackendSoftware, b.Software != nil && b.Software.Enabled)
	add(xkms.BackendPKCS8, b.PKCS8 != nil && b.PKCS8.Enabled)
	add(xkms.BackendTPM2, b.TPM2 != nil && b.TPM2.Enabled)
	add(xkms.BackendPKCS11, b.PKCS11 != nil && b.PKCS11.Enabled)
	add(xkms.BackendAWSKMS, b.AWSKMS != nil && b.AWSKMS.Enabled)
	add(xkms.BackendGCPKMS, b.GCPKMS != nil && b.GCPKMS.Enabled)
	add(xkms.BackendAzureKV, b.AzureKV != nil && b.AzureKV.Enabled)
	add(xkms.BackendVault, b.Vault != nil && b.Vault.Enabled)
	if b.Frost != nil && b.Frost.Enabled {
		names = append(names, b.Frost.SecretBackend, string(xkms.BackendFROST))
	}

	names = append(names, string(cfg.Default), cfg.Credentials.SealStrategy)
	// The condition under which the embedded node seals with
	// barrier.strategy: a remote datastore or a disabled barrier ignores it.
	if cfg.CredentialsBarrierStrategySupported() {
		names = append(names, cfg.Barrier.SealStrategy())
	}
	if raftNodeKeyBackendUsed(&cfg.Cluster) {
		names = append(names, cfg.Cluster.RaftEnrollment.KeyBackend)
	}
	return names
}

// raftNodeKeyBackendUsed reports whether the node's Raft transport key comes
// from cluster.raft_enrollment.key_backend: only a cluster of more than one
// member needs Raft mTLS, and operator-supplied raft_tls files replace the
// enrolled key (resolveRaftMTLS). A malformed peer list is left to the step
// that builds the node.
func raftNodeKeyBackendUsed(cluster *config.ClusterConfig) bool {
	if !cluster.Enabled || cluster.RaftTLS.Enabled() {
		return false
	}
	members, err := cluster.Members()
	return err == nil && len(members) > 1
}
