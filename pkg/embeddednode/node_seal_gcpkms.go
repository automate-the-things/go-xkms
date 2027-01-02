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

//go:build gcpkms

package embeddednode

import (
	"context"
	"log/slog"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	registerCloudNodeSeal(seal.StrategyGCPKMS, types.StoreGCPKMS, buildGCPKMSNodeSealBackend)
}

// buildGCPKMSNodeSealBackend builds the GCP Cloud KMS backend the gcpkms
// node seal seals through.
func buildGCPKMSNodeSealBackend(ctx context.Context, cfg *config.Config, metadata storage.Backend, _ *slog.Logger, read presealRead) (types.KeyProvider, error) {
	backendCfg, err := gcpKMSNodeSealConfig(cfg, metadata, read)
	if err != nil {
		return nil, err
	}
	return gcpkms.NewBackend(ctx, backendCfg)
}

// gcpKMSNodeSealConfig maps backends.gcpkms onto the node seal's backend
// configuration. The node seal authenticates with the credential of the source
// backends.gcpkms.credential_source names and with no other: the section's
// credentials_file is the ordinary backend's.
func gcpKMSNodeSealConfig(cfg *config.Config, metadata storage.Backend, read presealRead) (*gcpkms.Config, error) {
	gcpCfg := cfg.Backends.GCPKMS
	if gcpCfg == nil {
		return nil, &NodeSealError{
			Reason: "strategy gcpkms configured for the node seal but backends.gcpkms is not set",
		}
	}
	source, err := cloudNodeSealSource(seal.StrategyGCPKMS, cloudidentity.ProviderGCP, gcpCfg.CredentialSource, read)
	if err != nil {
		return nil, err
	}
	return &gcpkms.Config{
		ProjectID:   gcpCfg.ProjectID,
		LocationID:  gcpCfg.Location,
		KeyRingID:   gcpCfg.KeyRing,
		Credentials: source,
		KeyStorage:  metadata,
		CertStorage: metadata,
	}, nil
}
