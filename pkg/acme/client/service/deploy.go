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

package service

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// Deployer writes issued certificates and private keys to filesystem paths
// and executes post-deployment hooks.
type Deployer struct {
	logger *slog.Logger
}

// NewDeployer creates a new Deployer.
func NewDeployer(logger *slog.Logger) *Deployer {
	return &Deployer{
		logger: logger,
	}
}

// Deploy writes the certificate and private key PEM data to the paths specified
// in the DeployConfig, then executes the post-deployment hook if configured.
func (d *Deployer) Deploy(ctx context.Context, certPEM []byte, keyPEM []byte, cfg *DeployConfig) error {
	return d.deploy(ctx, certPEM, keyPEM, cfg, func(write func() error) error { return write() })
}

// deploy is Deploy with a guard. Each file is replaced by a call that guarded
// makes, or not at all when guarded refuses, and then the deployment ends there.
// The hook runs after guarded has let an empty call pass, and never inside it: a
// hook may take long, and guarded may hold a lock.
func (d *Deployer) deploy(ctx context.Context, certPEM []byte, keyPEM []byte, cfg *DeployConfig, guarded func(write func() error) error) error {
	if cfg == nil {
		return ErrDeployFailed{
			CertName: "unknown",
			Err:      ErrDeployConfigNil,
		}
	}
	if len(certPEM) == 0 {
		return ErrDeployFailed{
			CertName: cfg.CertPath,
			Err:      ErrDeployCertPEMEmpty,
		}
	}
	if cfg.CertPath == "" {
		return ErrDeployFailed{
			CertName: cfg.CertPath,
			Err:      ErrDeployCertPathEmpty,
		}
	}
	if cfg.KeyPath == "" {
		return ErrDeployFailed{
			CertName: cfg.KeyPath,
			Err:      ErrDeployKeyPathEmpty,
		}
	}
	if len(keyPEM) == 0 {
		return ErrDeployFailed{
			CertName: cfg.KeyPath,
			Err:      ErrDeployKeyPEMEmpty,
		}
	}

	// Create parent directories for certificate and key paths.
	// Perms are 0750 (owner+group, no world): the private-key directory must
	// never be world-traversable, and cert/key are commonly siblings in one
	// dir, so a single hardened mode covers both. The 0644 cert file stays
	// readable by the owning service account and its group; only world (other)
	// traversal is removed (gosec G301 / CWE-276).
	if err := os.MkdirAll(filepath.Dir(cfg.CertPath), 0750); err != nil {
		return ErrDeployFailed{CertName: cfg.CertPath, Err: err}
	}
	if err := os.MkdirAll(filepath.Dir(cfg.KeyPath), 0750); err != nil {
		return ErrDeployFailed{CertName: cfg.KeyPath, Err: err}
	}

	// Write certificate PEM (public data, world-readable)
	if err := guarded(func() error {
		return fsutil.WriteFileAtomic(cfg.CertPath, certPEM, 0644) // #nosec G306 - certificate PEM is public data, world-readable
	}); err != nil {
		return ErrDeployFailed{CertName: cfg.CertPath, Err: err}
	}
	d.logger.Info("certificate deployed", slog.String("path", cfg.CertPath))

	// Write private key PEM (restricted permissions)
	if err := guarded(func() error {
		return fsutil.WriteFileAtomic(cfg.KeyPath, keyPEM, 0600)
	}); err != nil {
		return ErrDeployFailed{CertName: cfg.KeyPath, Err: err}
	}
	d.logger.Info("private key deployed", slog.String("path", cfg.KeyPath))

	return d.runHook(ctx, cfg, guarded)
}

// runHook executes the post-deployment hook if configured, unless guarded refuses
// an empty call.
func (d *Deployer) runHook(ctx context.Context, cfg *DeployConfig, guarded func(write func() error) error) error {
	if cfg.PostHook != "" {
		if err := guarded(func() error { return nil }); err != nil {
			return ErrDeployFailed{CertName: cfg.CertPath, Err: err}
		}
		cmd := exec.CommandContext(ctx, "sh", "-c", cfg.PostHook) // #nosec G204 -- PostHook is user-configured, not tainted input
		output, err := cmd.CombinedOutput()
		if err != nil {
			return ErrPostHookFailed{Hook: cfg.PostHook, Err: err}
		}
		d.logger.Info("post-deployment hook executed",
			slog.String("hook", cfg.PostHook),
			slog.String("output", string(output)))
	}

	return nil
}
