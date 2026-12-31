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

package embeddednode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// CloudNodeSealSubdir is the fixed subdirectory, under the configured
// datastore path, where each cloud node seal keeps its KMS key metadata (one
// directory per strategy). The metadata must outlive the process: AWS KMS
// records there the identifier of the key it created on first boot.
const CloudNodeSealSubdir = "node-seal"

// cloudNodeSealBackend builds the KMS backend a cloud node seal seals
// through, keeping the backend's key metadata in metadata. It runs before
// the node, and so before the credential service, exists: a backend
// authenticates with the identity its provider gives the machine, or with a
// secret released from the pre-barrier store (OpenPreseal). read reads that
// store for as long as the backend serves.
type cloudNodeSealBackend func(ctx context.Context, cfg *config.Config, metadata storage.Backend, logger *slog.Logger, read presealRead) (types.KeyProvider, error)

// presealRead releases the secret sealed under name from the pre-barrier
// store.
type presealRead func(ctx context.Context, name string) (*secure.Buffer, error)

// cloudNodeSeal is one cloud strategy's node seal: the key store its seal
// key lives in and the backend it seals through.
type cloudNodeSeal struct {
	store   types.StoreType
	backend cloudNodeSealBackend
}

// cloudNodeSeals holds every cloud node seal compiled into this binary. Each
// provider registers itself from a file built under its own tag (awskms,
// gcpkms, azurekv, vault), the tag that compiles its backend in.
var cloudNodeSeals = map[seal.StrategyID]cloudNodeSeal{}

// registerCloudNodeSeal adds the node seal for strategy id.
func registerCloudNodeSeal(id seal.StrategyID, store types.StoreType, backend cloudNodeSealBackend) {
	cloudNodeSeals[id] = cloudNodeSeal{store: store, backend: backend}
}

// The values of backends.<awskms|gcpkms|azurekv>.credential_source.
const (
	cloudSealInstance = "instance"
	cloudSealPreseal  = "preseal"
)

// The two origins of a cloud seal's credential, replaced in tests.
var (
	newCloudSealInstance = cloudidentity.NewInstanceSource
	readCloudSealPreseal = readPresealed
)

// cloudNodeSealSource returns the credential source that setting, the
// credential_source of strategy id's backends section, names for provider.
// There is no default: any other value refuses the seal.
func cloudNodeSealSource(id seal.StrategyID, provider cloudidentity.Provider, setting string, read presealRead) (cloudidentity.Source, error) {
	section := "backends." + string(id)
	switch setting {
	case cloudSealInstance:
		return newCloudSealInstance(provider, section)
	case cloudSealPreseal:
		return cloudidentity.NewStoreSource(&cloudSealPresealReader{read: read},
			provider, section, "platform/"+string(id)+"-credential")
	default:
		return nil, &NodeSealError{
			Reason: fmt.Sprintf("%s.credential_source must be %q or %q for the %s seal, got %q",
				section, cloudSealInstance, cloudSealPreseal, id, setting),
		}
	}
}

// cloudSealPresealReader reads a cloud seal's credential from the pre-barrier
// store, once for each request, and keeps nothing of it.
type cloudSealPresealReader struct {
	read presealRead
}

// RetrieveCredentialBuffer implements cloudidentity.CredentialReader.
func (r *cloudSealPresealReader) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	secret, err := r.read(ctx, name)
	if err != nil {
		return nil, &NodeSealError{
			Reason: "releasing " + strconv.Quote(name) + " from the pre-barrier secret store",
			Err:    err,
		}
	}
	return secret, nil
}

// ownPresealRead returns a presealRead that opens the TPM for each read. It
// is for a process in which nothing else holds the TPM.
func ownPresealRead(cfg *config.Config, logger *slog.Logger) presealRead {
	return func(ctx context.Context, name string) (*secure.Buffer, error) {
		secret, err := readCloudSealPreseal(ctx, cfg, name, logger)
		defer secure.Wipe(secret)
		if err != nil {
			return nil, err
		}
		return secure.NewBufferFromBytes(secret)
	}
}

// readPresealed releases the secret sealed under name from the pre-barrier
// store, over a TPM connection of its own.
func readPresealed(ctx context.Context, cfg *config.Config, name string, logger *slog.Logger) ([]byte, error) {
	store, closeStore, err := OpenPreseal(cfg, logger)
	if err != nil {
		return nil, err
	}
	secret, err := store.Get(ctx, name)
	if closeErr := closeStore(); closeErr != nil {
		logger.Warn("node barrier: closing the pre-barrier secret store failed", "error", closeErr)
	}
	return secret, err
}

// cloudNodeSealFailure reports cause as a failure of the node seal. A
// NodeSealError prints its reason only, so the reason takes up what an
// operator has to correct: the setting, or the account that was refused.
func cloudNodeSealFailure(reason string, cause, closeErr error) *NodeSealError {
	var inner *NodeSealError
	var refused *cloudidentity.AuthError
	if errors.As(cause, &inner) {
		reason += ": " + inner.Reason
	} else if errors.As(cause, &refused) {
		reason += ": " + refused.Error()
	}
	return &NodeSealError{Reason: reason, Err: errors.Join(cause, closeErr)}
}

// resolveCloudNodeSeal builds the node seal for a cloud strategy: the
// provider's backend over persistent key metadata, and the seal key
// provisioned on it. The result's Close releases the backend and the
// metadata.
func resolveCloudNodeSeal(ctx context.Context, cfg *config.Config, strategy string, logger *slog.Logger, read presealRead) (ResolvedNodeSeal, error) {
	id := seal.StrategyID(strategy)
	if !seal.IsCloudSealStrategy(id) {
		return ResolvedNodeSeal{}, &NodeSealError{Reason: "unknown barrier strategy " + strconv.Quote(strategy)}
	}
	cloud, ok := cloudNodeSeals[id]
	if !ok {
		return ResolvedNodeSeal{}, &NodeSealError{
			Reason: "barrier strategy " + strconv.Quote(strategy) +
				" is not compiled into this binary (build tag " + strategy + ")",
		}
	}
	if cfg.Datastore.Path == "" {
		return ResolvedNodeSeal{}, &ErrDatastorePathRequired{Reason: "the cloud seal key metadata"}
	}
	metadata, err := storage.NewFile(filepath.Join(cfg.Datastore.Path, CloudNodeSealSubdir, strategy))
	if err != nil {
		return ResolvedNodeSeal{}, &NodeSealError{Reason: "opening the " + strategy + " seal key metadata", Err: err}
	}
	provider, err := cloud.backend(ctx, cfg, metadata, logger, read)
	if err != nil {
		return ResolvedNodeSeal{}, cloudNodeSealFailure("building the "+strategy+" seal backend", err, metadata.Close())
	}
	return cloudNodeSealFromProvider(ctx, id, cloud.store, provider, metadata)
}

// cloudNodeSealFromProvider provisions the seal key on provider (creating it
// on first boot, reusing it on every boot after) and wraps provider as the
// node's sealing strategy. The result's Close releases provider and
// metadata; on error both are already released.
func cloudNodeSealFromProvider(ctx context.Context, id seal.StrategyID, store types.StoreType, provider types.KeyProvider, metadata storage.Backend) (ResolvedNodeSeal, error) {
	closeAll := func() error {
		return errors.Join(provider.Close(), metadata.Close())
	}
	strategy, err := seal.BuildCloudKMSStrategy(ctx, id, store, provider)
	if err != nil {
		return ResolvedNodeSeal{}, cloudNodeSealFailure("provisioning the "+string(id)+" seal key", err, closeAll())
	}
	return ResolvedNodeSeal{Enabled: true, Strategy: strategy, Close: closeAll}, nil
}
