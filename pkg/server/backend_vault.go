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

//go:build vault

package server

import (
	"github.com/jeremyhahn/go-xkms/pkg/backend/vault"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// initVaultBackend initializes the HashiCorp Vault backend if enabled in configuration
func (s *Server) initVaultBackend() error {
	if s.config.Backends.Vault == nil || !s.config.Backends.Vault.Enabled {
		return nil
	}

	cfg, err := s.vaultBackendConfig()
	if err != nil {
		return err
	}

	vaultBackend, err := vault.NewBackend(cfg)
	if err != nil {
		return &ErrBackendCreate{Backend: "Vault", Err: err}
	}

	s.keyProviders["vault"] = vaultBackend
	s.logger.Info("Vault backend initialized", "backend", "vault", "address", s.config.Backends.Vault.Address)
	return nil
}

// vaultBackendConfig builds the Vault backend's configuration from
// backends.vault and the server's shared storage.
func (s *Server) vaultBackendConfig() (*vault.Config, error) {
	// Create storage for Vault metadata
	storage, err := s.createStorage("vault")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "Vault storage", Err: err}
	}
	certStorage, err := s.createStorage("vault-certs")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "Vault certificate storage", Err: err}
	}

	transitPath := s.config.Backends.Vault.MountPath
	if transitPath == "" {
		transitPath = "transit"
	}

	// vault.Config.Token takes a plain string, the shape the Vault client's
	// SetToken requires; the plaintext leaves Token's enclave only for this
	// assignment.
	token, err := types.SecretValueBytes(s.ctx, s.config.Backends.Vault.Token)
	if err != nil {
		return nil, &ErrBackendCreate{Backend: "Vault", Err: err}
	}

	return &vault.Config{
		Address:     s.config.Backends.Vault.Address,
		Token:       string(token),
		TransitPath: transitPath,
		Namespace:   s.config.Backends.Vault.Namespace,
		KeyStorage:  storage,
		CertStorage: certStorage,
	}, nil
}
