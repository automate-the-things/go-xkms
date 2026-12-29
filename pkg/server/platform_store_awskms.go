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

//go:build awskms

package server

import (
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// buildAWSKMSPlatformSealer resolves the types.Sealer for the awskms
// credential strategy. It authenticates with the credential of the source
// backends.awskms.credential_source names and with no other
// (platformSealerSource). The section's static keys are the ordinary
// backend's: this call runs before resolveConfigSecrets, so secret_key is not
// resolved yet.
//
// The backend gets its own dedicated metadata storage (separate from the
// general "awskms" backend's, initAWSKMSBackend/backend_awskms.go), but
// resolves the SAME self-provisioned wrapping key
// (seal_strategies.go's sealKeyAttributesFor/ensureSealKey, sealKeyCN) the
// barrier's own awskms strategy uses when configured: a CMK is not a
// per-purpose object, so sharing one is deliberate reuse.
func (s *Server) buildAWSKMSPlatformSealer() (types.Sealer, error) {
	backendCfg, err := s.awsKMSPlatformSealerConfig()
	if err != nil {
		return nil, err
	}

	metadataStorage, err := s.createStorage("platform-store-awskms")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "platform store awskms storage", Err: err}
	}
	backendCfg.KeyStorage = metadataStorage
	backendCfg.CertStorage = metadataStorage
	backendCfg.Leases, err = s.clusterLeases()
	if err != nil {
		return nil, err
	}

	backend, err := awskms.NewBackend(backendCfg)
	if err != nil {
		return nil, err
	}

	keyAttrs := sealKeyAttributesFor(types.StoreAWSKMS)
	if err := s.ensureSealKey(seal.StrategyAWSKMS, backend, keyAttrs); err != nil {
		return nil, err
	}

	return &fixedKeyAttrsSealer{inner: backend, attrs: keyAttrs}, nil
}

// awsKMSPlatformSealerConfig maps backends.awskms and the credential source it
// names onto the platform sealer's backend configuration, but for the metadata
// storage.
func (s *Server) awsKMSPlatformSealerConfig() (*awskms.Config, error) {
	section := s.config.Backends.AWSKMS
	if section == nil {
		return nil, &ErrPlatformStoreStrategyUnavailable{
			Strategy: "awskms",
			Reason:   "backends.awskms is not configured",
		}
	}
	source, err := s.platformSealerSource(seal.StrategyAWSKMS, cloudidentity.ProviderAWS, section.CredentialSource)
	if err != nil {
		return nil, err
	}
	return &awskms.Config{
		Region:      section.Region,
		Endpoint:    section.Endpoint,
		KeyID:       section.KeyID,
		Credentials: source,
	}, nil
}
