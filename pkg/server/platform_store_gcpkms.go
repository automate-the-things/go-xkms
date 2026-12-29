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

//go:build gcpkms

package server

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// buildGCPKMSPlatformSealer resolves the types.Sealer for the gcpkms
// credential strategy. It authenticates with the credential of the source
// backends.gcpkms.credential_source names and with no other
// (platformSealerSource); the section's credentials_file is the ordinary
// backend's. See buildAWSKMSPlatformSealer for the metadata-storage and
// shared-wrapping-key rationale, which applies identically here.
func (s *Server) buildGCPKMSPlatformSealer() (types.Sealer, error) {
	backendCfg, err := s.gcpKMSPlatformSealerConfig()
	if err != nil {
		return nil, err
	}

	metadataStorage, err := s.createStorage("platform-store-gcpkms")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "platform store gcpkms storage", Err: err}
	}
	backendCfg.KeyStorage = metadataStorage
	backendCfg.CertStorage = metadataStorage

	backend, err := gcpkms.NewBackend(context.Background(), backendCfg)
	if err != nil {
		return nil, err
	}

	keyAttrs := sealKeyAttributesFor(types.StoreGCPKMS)
	if err := s.ensureSealKey(seal.StrategyGCPKMS, backend, keyAttrs); err != nil {
		return nil, err
	}

	return &fixedKeyAttrsSealer{inner: backend, attrs: keyAttrs}, nil
}

// gcpKMSPlatformSealerConfig maps backends.gcpkms and the credential source it
// names onto the platform sealer's backend configuration, but for the metadata
// storage.
func (s *Server) gcpKMSPlatformSealerConfig() (*gcpkms.Config, error) {
	section := s.config.Backends.GCPKMS
	if section == nil {
		return nil, &ErrPlatformStoreStrategyUnavailable{
			Strategy: "gcpkms",
			Reason:   "backends.gcpkms is not configured",
		}
	}
	source, err := s.platformSealerSource(seal.StrategyGCPKMS, cloudidentity.ProviderGCP, section.CredentialSource)
	if err != nil {
		return nil, err
	}
	return &gcpkms.Config{
		ProjectID:   section.ProjectID,
		LocationID:  section.Location,
		KeyRingID:   section.KeyRing,
		Credentials: source,
	}, nil
}
