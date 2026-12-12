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

// Package credentials manages sealed backend credentials (PKCS#11 user PIN,
// cloud-KMS secrets, and the like) under a configurable strategy.
//
// The manual and barrier strategies are go-qrdb's versioned credential
// service, used as is. What xkms adds are the hardware platform strategies
// (TPM 2.0, PKCS#11, cloud KMS, Vault, passphrase), which keep credentials in
// the sealed seal.PlatformStore; go-qrdb has no equivalent.
package credentials

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const (
	// StrategyManual is the strategy ID for operator-submitted credentials.
	StrategyManual = qrdbsdk.CredentialStrategyManual

	// StrategyBarrier is the strategy ID for credentials stored in the barrier.
	StrategyBarrier = qrdbsdk.CredentialStrategyBarrier
)

// credentialPrefix namespaces credential keys within the platform store,
// which holds more than credentials.
const credentialPrefix = "credentials/"

// InNamespace reports whether a platform-store secret name falls inside the
// credential namespace. The platform-secrets API refuses such names
// (go-xkms#1465): a credential's value is write-only, and this service is its
// only reader. The name is cleaned first so a dot-segment spelling of the
// same key ("x/../credentials/db") is caught too.
func InNamespace(name string) bool {
	return strings.HasPrefix(path.Clean("/"+name), "/"+credentialPrefix)
}

// InternalPrefix starts the names the server reserves for its own
// credential records (for example the backend PIN TPM custody journal).
// Operators cannot submit a credential under it (SubmitCredential refuses
// it with ErrReservedCredentialName); the server writes it through
// StoreCredential. It holds neither "#" (go-qrdb's barrier listing drops
// every name containing "#") nor "/" (nested barrier keys are not known to
// list like flat names).
const InternalPrefix = "xkms-internal."

// Internal reports whether name lies in the reserved internal namespace.
func Internal(name string) bool {
	return strings.HasPrefix(strings.TrimSpace(name), InternalPrefix)
}

// validStrategies maps all supported strategy names to true for O(1) validation.
// The cloud-KMS names match the seal layer's StrategyID constants
// (awskms/gcpkms/azurekv, no underscores); there is no underscored alias.
var validStrategies = map[string]bool{
	StrategyManual:  true,
	StrategyBarrier: true,
	"tpm2":          true,
	"pkcs11":        true,
	// Cloud-KMS names (align with pkg/seal StrategyAWSKMS/GCPKMS/AzureKV).
	"awskms":  true,
	"gcpkms":  true,
	"azurekv": true,
	"vault":   true,
	// "passphrase" is the name for password/software-derived sealing
	// (aligns with the seal layer's StrategyPassphrase and qrdb's naming).
	"passphrase": true,
}

// Config holds credential service configuration.
type Config struct {
	// Strategy determines how backend credentials are sealed at rest.
	// Valid values: "manual", "barrier", "tpm2", "pkcs11", "awskms",
	// "gcpkms", "azurekv", "vault", "passphrase".
	// Default: "manual" -- operator enters credentials at each startup.
	Strategy string
}

// credentialStore is the operation set every strategy provides. go-qrdb's
// *qrdbsdk.VersionedCredentialService satisfies it for manual and barrier;
// platformCredentials satisfies it for the hardware strategies.
type credentialStore interface {
	StoreCredential(ctx context.Context, name string, value []byte) error
	RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error)
	SubmitCredential(ctx context.Context, name string, value []byte) error
	DeleteCredential(ctx context.Context, name string) error
	ListCredentials(ctx context.Context) ([]string, error)
}

// Service manages sealed backend credentials using the configured strategy.
type Service struct {
	store    credentialStore
	strategy string
	// barrier is set under the barrier strategy: DeleteCredential reads the
	// version metadata from it so a delete never leaves history behind.
	barrier *seal.Barrier
	// submitGuard, when set, may refuse an operator submission by name.
	submitGuard atomic.Pointer[func(name string) error]
}

// SetSubmitGuard installs a check SubmitCredential runs on each name; a
// non-nil error refuses the submission. nil removes the check.
func (s *Service) SetSubmitGuard(guard func(name string) error) {
	if guard == nil {
		s.submitGuard.Store(nil)
		return
	}
	s.submitGuard.Store(&guard)
}

// go-qrdb's barrier credential key layout: the current value at
// credentials/<name>, the version metadata at <that>#meta and each
// historical version at <that>#v<n>.
const (
	barrierMetaSuffix    = "#meta"
	barrierVersionPrefix = "#v"
)

// New creates a credential service for cfg.Strategy (default "manual").
// The barrier strategy requires barrier; the platform strategies require
// platformStore.
func New(cfg *Config, platformStore seal.PlatformStore, barrier *seal.Barrier, logger *slog.Logger) (*Service, error) {
	strategy := cfg.Strategy
	if strategy == "" {
		strategy = StrategyManual
	}

	if !validStrategies[strategy] {
		return nil, ErrInvalidStrategy
	}

	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("component", "credential_service")

	if isPlatformStrategy(strategy) {
		if platformStore == nil {
			return nil, ErrNilPlatformStore
		}
		return &Service{
			store:    &platformCredentials{store: platformStore, strategy: strategy, logger: logger},
			strategy: strategy,
		}, nil
	}

	if strategy == StrategyBarrier && barrier == nil {
		return nil, ErrNilBarrier
	}
	// go-qrdb refuses a typed-nil store, so the manual strategy, which keeps
	// no records, gets no store at all rather than a nil *seal.Barrier.
	credCfg := &qrdbsdk.CredentialConfig{Strategy: strategy}
	var (
		store *qrdbsdk.VersionedCredentialService
		err   error
	)
	if barrier == nil {
		store, err = qrdbsdk.NewVersionedCredentialService(credCfg, nil, logger)
	} else {
		store, err = qrdbsdk.NewVersionedCredentialService(credCfg, barrier, logger)
	}
	if err != nil {
		return nil, err
	}
	svc := &Service{store: store, strategy: strategy}
	if strategy == StrategyBarrier {
		svc.barrier = barrier
	}
	return svc, nil
}

// NewNodeBacked returns a barrier-strategy Service over the embedded go-qrdb
// node's own credential service. The node binds its barrier-strategy records
// to the system shard's replicated store and, at every boot, moves any
// record it finds under the replicated layout in the system seal barrier
// into that store and deletes it from the barrier (BindStoreFrom). A
// service that wrote to the system barrier itself would therefore lose
// every credential at the next boot; going through the node's service keeps
// one store for both. node must use the barrier strategy.
func NewNodeBacked(ctx context.Context, node qrdbsdk.ServiceCredentialServicer) (*Service, error) {
	if node == nil {
		return nil, ErrNilBarrier
	}
	strategy, err := node.CredentialStrategy(ctx)
	if err != nil {
		return nil, err
	}
	if strategy != StrategyBarrier {
		return nil, ErrInvalidStrategy
	}
	return &Service{store: nodeCredentials{svc: node}, strategy: StrategyBarrier}, nil
}

// nodeCredentials adapts the node's service-layer credential API to
// credentialStore.
type nodeCredentials struct {
	svc qrdbsdk.ServiceCredentialServicer
}

func (n nodeCredentials) StoreCredential(ctx context.Context, name string, value []byte) error {
	return n.svc.CredentialStore(ctx, name, value)
}

func (n nodeCredentials) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	return n.svc.CredentialRetrieveBuffer(ctx, name)
}

func (n nodeCredentials) SubmitCredential(ctx context.Context, name string, value []byte) error {
	return n.svc.CredentialSubmit(ctx, name, value)
}

func (n nodeCredentials) DeleteCredential(ctx context.Context, name string) error {
	return n.svc.CredentialDelete(ctx, name)
}

func (n nodeCredentials) ListCredentials(ctx context.Context) ([]string, error) {
	return n.svc.CredentialList(ctx)
}

// StoreCredential seals a named credential using the configured strategy.
func (s *Service) StoreCredential(ctx context.Context, name string, value []byte) error {
	if err := validateInput(name, value); err != nil {
		return err
	}
	return s.store.StoreCredential(ctx, name, value)
}

// RetrieveCredentialBuffer unseals a named credential into protected memory.
// Under the manual strategy it blocks until the credential is submitted or ctx
// is cancelled. The caller owns the returned buffer and must Destroy it.
func (s *Service) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	if strings.TrimSpace(name) == "" {
		return nil, ErrEmptyCredentialName
	}
	return s.store.RetrieveCredentialBuffer(ctx, name)
}

// SubmitCredential is used by operators to submit a credential. Under the
// manual strategy a credential is submitted once, and a second submission
// returns ErrCredentialAlreadySubmitted; the other strategies store it.
func (s *Service) SubmitCredential(ctx context.Context, name string, value []byte) error {
	if err := validateInput(name, value); err != nil {
		return err
	}
	if Internal(name) {
		return ErrReservedCredentialName
	}
	if guard := s.submitGuard.Load(); guard != nil {
		if err := (*guard)(name); err != nil {
			return err
		}
	}
	if s.strategy == StrategyManual {
		names, err := s.store.ListCredentials(ctx)
		if err != nil {
			return err
		}
		if slices.Contains(names, name) {
			return ErrCredentialAlreadySubmitted
		}
	}
	return s.store.SubmitCredential(ctx, name, value)
}

// DeleteCredential removes a stored credential.
func (s *Service) DeleteCredential(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return ErrEmptyCredentialName
	}
	if s.barrier == nil {
		return s.store.DeleteCredential(ctx, name)
	}
	// The store treats any metadata read error as absent metadata and would
	// then keep the history: read it here first and fail closed instead.
	history, err := s.barrierHistory(ctx, name)
	if err != nil {
		return err
	}
	// Delete the historical versions while their index (the metadata and
	// the current value) still exists: an interruption then leaves the
	// credential present, so a retry or restart re-reads the same history
	// instead of finding the credential absent with versions orphaned.
	for _, version := range history {
		key := credentialPrefix + name + barrierVersionPrefix + strconv.FormatUint(version, 10)
		if err := s.barrier.Delete(ctx, key); err != nil && !barrierNotFound(err) {
			return fmt.Errorf("credentials: delete version %d of %q: %w", version, name, err)
		}
	}
	if err := s.store.DeleteCredential(ctx, name); err != nil {
		if !barrierNotFound(err) {
			return err
		}
		// The store stops at a key the backend reports absent: finish here.
		current := credentialPrefix + name
		for _, key := range []string{current + barrierMetaSuffix, current} {
			if err := s.barrier.Delete(ctx, key); err != nil {
				if !barrierNotFound(err) {
					return fmt.Errorf("credentials: delete %q: %w", name, err)
				}
				if key == current && history == nil {
					return fmt.Errorf("credentials: delete %q: %w", name, ErrCredentialNotFound)
				}
			}
		}
	}
	return nil
}

// barrierNotFound reports a barrier or storage error for an absent key.
func barrierNotFound(err error) bool {
	return errors.Is(err, seal.ErrSecretNotFound) || errors.Is(err, storage.ErrNotFound)
}

// barrierHistory returns the historical versions recorded in name's
// barrier metadata, nil when there is no metadata; any read error other
// than not-found is returned.
func (s *Service) barrierHistory(ctx context.Context, name string) ([]uint64, error) {
	raw, err := s.barrier.Get(ctx, credentialPrefix+name+barrierMetaSuffix)
	if barrierNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("credentials: read version metadata of %q: %w", name, err)
	}
	var meta struct {
		History []struct {
			Version uint64 `json:"version"`
		} `json:"history"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("credentials: decode version metadata of %q: %w", name, err)
	}
	versions := make([]uint64, 0, len(meta.History))
	for _, h := range meta.History {
		versions = append(versions, h.Version)
	}
	return versions, nil
}

// ListCredentials returns the names of the stored credentials, sorted.
//
// Names only: a credential's value never leaves the seal boundary through
// this call, and there is no read path that returns one to an operator. The
// question this answers is "which credentials has this server been given?",
// which an operator needs in order to know what is still outstanding before
// a backend can unseal.
func (s *Service) ListCredentials(ctx context.Context) ([]string, error) {
	names, err := s.store.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

// AutoUnsealAvailable reports whether credentials can be retrieved without
// operator intervention, which every strategy but manual allows.
func (s *Service) AutoUnsealAvailable() bool {
	return s.strategy != StrategyManual
}

// Strategy returns the configured strategy name.
func (s *Service) Strategy() string {
	return s.strategy
}

// platformCredentials keeps credentials in the hardware-sealed platform
// store, namespaced under credentialPrefix.
type platformCredentials struct {
	store    seal.PlatformStore
	strategy string
	logger   *slog.Logger
}

// StoreCredential seals value into the platform store.
func (p *platformCredentials) StoreCredential(ctx context.Context, name string, value []byte) error {
	if err := p.store.Put(ctx, credentialPrefix+name, value); err != nil {
		return err
	}
	p.logger.Debug("credential stored in platform store", "name", name, "strategy", p.strategy)
	return nil
}

// RetrieveCredentialBuffer unseals a credential from the platform store and
// moves it into protected memory; the plaintext slice is wiped on every path.
func (p *platformCredentials) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	value, err := p.store.Get(ctx, credentialPrefix+name)
	if errors.Is(err, seal.ErrSecretNotFound) {
		return nil, ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	return secure.NewBufferFromBytes(value)
}

// SubmitCredential stores the credential; only the manual strategy
// distinguishes submission from storage.
func (p *platformCredentials) SubmitCredential(ctx context.Context, name string, value []byte) error {
	return p.StoreCredential(ctx, name, value)
}

// DeleteCredential removes a credential from the platform store.
func (p *platformCredentials) DeleteCredential(ctx context.Context, name string) error {
	err := p.store.Delete(ctx, credentialPrefix+name)
	if errors.Is(err, seal.ErrSecretNotFound) {
		return ErrCredentialNotFound
	}
	if err != nil {
		return err
	}
	p.logger.Debug("credential deleted from platform store", "name", name, "strategy", p.strategy)
	return nil
}

// ListCredentials returns the credential names held in the platform store.
// Entries outside the credential namespace are not credentials and are
// skipped.
func (p *platformCredentials) ListCredentials(ctx context.Context) ([]string, error) {
	keys, err := p.store.List(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		if name, ok := strings.CutPrefix(key, credentialPrefix); ok {
			names = append(names, name)
		}
	}
	return names, nil
}

// isPlatformStrategy reports whether strategy keeps credentials in the
// platform store rather than go-qrdb's credential service.
func isPlatformStrategy(strategy string) bool {
	return strategy != StrategyManual && strategy != StrategyBarrier
}

// validateInput checks that name and value are non-empty.
func validateInput(name string, value []byte) error {
	if strings.TrimSpace(name) == "" {
		return ErrEmptyCredentialName
	}
	if len(value) == 0 {
		return ErrEmptyCredentialValue
	}
	return nil
}
