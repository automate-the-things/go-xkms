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

//go:build azurekv

package server

import (
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// buildAzureKVPlatformSealer resolves the types.Sealer for the azurekv
// credential strategy. It authenticates with the credential of the source
// backends.azurekv.credential_source names and with no other
// (platformSealerSource); the section's service principal is the ordinary
// backend's. See buildAWSKMSPlatformSealer for the metadata-storage and
// shared-wrapping-key rationale, which applies identically here.
func (s *Server) buildAzureKVPlatformSealer() (types.Sealer, error) {
	backendCfg, err := s.azureKVPlatformSealerConfig()
	if err != nil {
		return nil, err
	}

	metadataStorage, err := s.createStorage("platform-store-azurekv")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "platform store azurekv storage", Err: err}
	}
	backendCfg.KeyStorage = metadataStorage
	backendCfg.CertStorage = metadataStorage

	backend, err := azurekv.NewBackend(backendCfg)
	if err != nil {
		return nil, err
	}

	keyAttrs := sealKeyAttributesFor(types.StoreAzureKV)
	if err := s.ensureSealKey(seal.StrategyAzureKV, backend, keyAttrs); err != nil {
		return nil, err
	}

	return &fixedKeyAttrsSealer{inner: backend, attrs: keyAttrs}, nil
}

// azureKVPlatformSealerConfig maps backends.azurekv and the credential source it
// names onto the platform sealer's backend configuration, but for the metadata
// storage.
func (s *Server) azureKVPlatformSealerConfig() (*azurekv.Config, error) {
	section := s.config.Backends.AzureKV
	if section == nil {
		return nil, &ErrPlatformStoreStrategyUnavailable{
			Strategy: "azurekv",
			Reason:   "backends.azurekv is not configured",
		}
	}
	source, err := s.platformSealerSource(seal.StrategyAzureKV, cloudidentity.ProviderAzure, section.CredentialSource)
	if err != nil {
		return nil, err
	}
	return &azurekv.Config{
		VaultURL:           section.VaultURL,
		AllowLocalVaultURL: section.AllowLocalVaultURL,
		Credentials:        source,
	}, nil
}
