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
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// initAWSKMSBackend initializes the AWS KMS backend if enabled in configuration
func (s *Server) initAWSKMSBackend() error {
	if s.config.Backends.AWSKMS == nil || !s.config.Backends.AWSKMS.Enabled {
		return nil
	}

	cfg, err := s.awsKMSBackendConfig()
	if err != nil {
		return err
	}

	awsBackend, err := awskms.NewBackend(cfg)
	if err != nil {
		return &ErrBackendCreate{Backend: "AWS KMS", Err: err}
	}

	s.keyProviders["awskms"] = awsBackend
	s.logger.Info("AWS KMS backend initialized", "backend", "awskms", "region", s.config.Backends.AWSKMS.Region)
	return nil
}

// awsKMSBackendConfig builds the AWS KMS backend's configuration from
// backends.awskms, the server's shared storage and the cluster's leases.
func (s *Server) awsKMSBackendConfig() (*awskms.Config, error) {
	// Create storage for AWS KMS metadata
	storage, err := s.createStorage("awskms")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "AWS KMS storage", Err: err}
	}
	certStorage, err := s.createStorage("awskms-certs")
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "AWS KMS certificate storage", Err: err}
	}

	// awskms.Config.SecretAccessKey takes a plain string, the shape the AWS
	// SDK's static credentials provider requires; the plaintext leaves
	// SecretKey's enclave only for this assignment.
	secretAccessKey, err := types.SecretValueBytes(s.ctx, s.config.Backends.AWSKMS.SecretKey)
	if err != nil {
		return nil, &ErrBackendCreate{Backend: "AWS KMS", Err: err}
	}

	// Alias and metadata changes are serialized across nodes by go-qrdb's
	// lease; without a cluster, by a process mutex.
	leases, err := s.clusterLeases()
	if err != nil {
		return nil, &ErrBackendCreate{Backend: "AWS KMS", Err: err}
	}

	return &awskms.Config{
		Region:          s.config.Backends.AWSKMS.Region,
		AccessKeyID:     s.config.Backends.AWSKMS.AccessKey,
		SecretAccessKey: string(secretAccessKey),
		Endpoint:        s.config.Backends.AWSKMS.Endpoint,
		KeyID:           s.config.Backends.AWSKMS.KeyID,
		MLDSAProbeKeys:  s.config.Backends.AWSKMS.MLDSAProbeKeys,
		KeyStorage:      storage,
		CertStorage:     certStorage,
		Leases:          leases,
	}, nil
}
