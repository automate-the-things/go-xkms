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

package awskms

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/wrapping"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Backend implements the types.KeyProvider interface for AWS KMS.
// It provides secure key management operations using AWS Key Management
// Service. Key metadata (the CN -> AWS-assigned key ID mapping) is
// persisted through Config.KeyStorage, never cached in process memory: a
// process that lost that mapping on restart would either recreate a key it
// already has (orphaning the old one) or address AWS KMS with an identifier
// that was never its own (go-xkms#839). storage.Backend implementations are
// required to be thread-safe (see pkg/storage.Backend), so no additional
// locking wraps metadata reads/writes here.
type Backend struct {
	config  *Config
	client  KMSClient
	tracker types.AEADSafetyTracker // AEAD safety tracker for nonce/bytes tracking
	mu      sync.RWMutex            // guards client initialization only

	// locks is the lifecycle Locker over Config.Leases (processLocks when
	// nil); leaseWait overrides the wait for another holder (default when
	// zero).
	locks     *leaselock.Locker
	leaseWait time.Duration

	// mldsaSets are the ML-DSA parameter sets of the Config.MLDSAProbeKeys
	// that passed the probe. The constructor sets it; nothing changes it
	// afterwards.
	mldsaSets []types.QuantumAlgorithm
}

// kmsSigner implements the crypto.Signer interface using AWS KMS.
type kmsSigner struct {
	backend   *Backend
	attrs     *types.KeyAttributes
	publicKey crypto.PublicKey
	keyID     string
}

// KeyStore names the store that holds the key, AWS KMS, so pkg/image
// (image.KMSSigner) accepts this signer as a KMS key.
func (s *kmsSigner) KeyStore() types.StoreType {
	return types.StoreAWSKMS
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *kmsSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

// kmsDecrypter implements the crypto.Decrypter interface using AWS KMS.
type kmsDecrypter struct {
	backend   *Backend
	attrs     *types.KeyAttributes
	publicKey crypto.PublicKey
	keyID     string
}

// NewBackend creates a new AWS KMS backend instance.
// It initializes the AWS KMS client with the provided configuration.
// With Config.MLDSAProbeKeys set it calls AWS KMS to probe them, and a key
// that fails stops it with a *MLDSAProbeError.
func NewBackend(config *Config) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "config validation failed", Err: err}
	}

	// Create default tracker if none provided
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	b := &Backend{
		config:  config,
		tracker: tracker,
	}
	if config.Leases != nil {
		b.locks = leaselock.New(config.Leases, lifecycleLockPrefix, 0)
	}
	if err := b.probeMLDSA(context.Background()); err != nil {
		return nil, err
	}

	return b, nil
}

// NewBackendWithClient creates a new AWS KMS backend with a custom client.
// This is primarily used for testing with mock clients.
func NewBackendWithClient(config *Config, client KMSClient) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "config validation failed", Err: err}
	}

	// Create default tracker if none provided
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	b := &Backend{
		config:  config,
		client:  client,
		tracker: tracker,
	}
	if config.Leases != nil {
		b.locks = leaselock.New(config.Leases, lifecycleLockPrefix, 0)
	}
	if err := b.probeMLDSA(context.Background()); err != nil {
		return nil, err
	}

	return b, nil
}

// initClient initializes the AWS KMS client if not already initialized.
// Uses double-checked locking pattern to minimize contention.
func (b *Backend) initClient(ctx context.Context) error {
	// Fast path: check if client is already initialized with read lock
	b.mu.RLock()
	if b.client != nil {
		b.mu.RUnlock()
		return nil
	}
	b.mu.RUnlock()

	// Slow path: acquire write lock and double-check
	b.mu.Lock()
	defer b.mu.Unlock()

	// Double-check after acquiring write lock
	if b.client != nil {
		return nil
	}

	// Build AWS config
	var opts []func(*awsconfig.LoadOptions) error

	opts = append(opts, awsconfig.WithRegion(b.config.Region))

	// The credential source, when set, is the only credential used; static
	// credentials are used without one
	var source aws.CredentialsProvider
	if b.config.Credentials != nil {
		source = &sourceProvider{source: b.config.Credentials}
		opts = append(opts, awsconfig.WithCredentialsProvider(source))
	} else if b.config.AccessKeyID != "" && b.config.SecretAccessKey != "" {
		creds := credentials.NewStaticCredentialsProvider(
			b.config.AccessKeyID,
			b.config.SecretAccessKey,
			b.config.SessionToken,
		)
		opts = append(opts, awsconfig.WithCredentialsProvider(creds))
	}

	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to load AWS config", Err: err}
	}
	if source != nil {
		// LoadDefaultConfig put a cache around the source that keeps a
		// credential without an expiry for ever, also after it was replaced
		cfg.Credentials = source
	}

	// Create KMS client with optional endpoint override
	var clientOpts []func(*kms.Options)
	if b.config.Endpoint != "" {
		clientOpts = append(clientOpts, func(o *kms.Options) {
			o.BaseEndpoint = aws.String(b.config.Endpoint)
		})
	}

	b.client = kms.NewFromConfig(cfg, clientOpts...)

	return nil
}

// Get retrieves data for a key with the specified attributes and extension.
// For AWS KMS, this retrieves the public key or metadata associated with the key.
func (b *Backend) Get(attrs *types.KeyAttributes, extension types.FSExtension) ([]byte, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// For metadata/blob extensions, return stored metadata. Only a genuine
	// storage.ErrNotFound is reported as ErrFileNotFound; any other failure
	// from the metadata store must not be conflated with "no record yet"
	// (go-xkms#1119, matching getKeyID's classification below).
	if extension == backend.FSEXT_PRIVATE_BLOB || extension == backend.FSEXT_PUBLIC_BLOB {
		ref, err := newKeyRef(attrs)
		if err != nil {
			return nil, err
		}
		// readRecord applies the tenant's ownership check and
		// Config.LegacyTenantKeys, as every other lookup does.
		_, data, _, found, err := b.readRecord(ctx, ref)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, &errs.Detail{Err: backend.ErrFileNotFound, Detail: ref.String()}
		}
		return data, nil
	}

	// For public key extensions, retrieve from KMS
	if extension == backend.FSEXT_PUBLIC_PKCS1 || extension == backend.FSEXT_PUBLIC_PEM {
		keyID, err := b.getKeyID(ctx, attrs)
		if err != nil {
			return nil, err
		}
		output, err := b.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: aws.String(keyID),
		})
		if err != nil {
			return nil, &errs.Detail{Err: backend.ErrFileNotFound, Detail: fmt.Sprintf("failed to get public key: %v", err)}
		}
		return output.PublicKey, nil
	}

	return nil, &errs.Detail{Err: backend.ErrInvalidExtension, Detail: "extension not supported for AWS KMS"}
}

// Save stores data for a key with the specified attributes and extension.
// For AWS KMS, this creates a new key or stores metadata.
func (b *Backend) Save(attrs *types.KeyAttributes, data []byte, extension types.FSExtension, overwrite bool) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return err
	}
	ref, err := newKeyRef(attrs)
	if err != nil {
		return err
	}
	// A tenant's metadata record names the KMS key the tenant's operations
	// use, so only this backend's own lifecycle writes it: a record a caller
	// saved could point a tenant at another tenant's key.
	if ref.tenant != "" {
		return &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("save of key metadata for tenant key %s", ref)}
	}
	lease, err := b.lockLifecycle(ctx, ref.id())
	if err != nil {
		return err
	}
	defer func() { _ = lease.Unlock(ctx) }()

	// Check if metadata already exists
	if !overwrite {
		exists, err := storage.KeyExists(ctx, b.config.KeyStorage, ref.id())
		if err != nil {
			return &errs.Wrapped{Msg: "failed to check key existence", Err: err}
		}
		if exists {
			return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: ref.String()}
		}
	}

	// Store metadata
	if err := storage.SaveKey(ctx, b.config.KeyStorage, ref.id(), data); err != nil {
		return &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	return nil
}

// Delete removes all data associated with a key identified by its attributes.
// For AWS KMS, this schedules the key for deletion and removes metadata.
func (b *Backend) Delete(attrs *types.KeyAttributes) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return err
	}
	ref, err := newKeyRef(attrs)
	if err != nil {
		return err
	}
	lease, err := b.lockLifecycle(ctx, ref.id())
	if err != nil {
		return err
	}
	defer func() { _ = lease.Unlock(ctx) }()
	// A key created before tenant binding and assigned to this tenant
	// (Config.LegacyTenantKeys) lives at its bare CN: lock that ID too,
	// before reading, so this Delete holds the lock every other lifecycle
	// call on that record takes. Locks are taken scoped ID first, bare CN
	// second, the one order any call takes both in.
	recLease := lease
	if legacy, ok := b.legacyRef(ref); ok {
		legacyLease, err := b.lockLifecycle(ctx, legacy.id())
		if err != nil {
			return err
		}
		defer func() { _ = legacyLease.Unlock(ctx) }()
		recLease = legacyLease
	}

	// The metadata record this Delete resolves the key from; only this
	// record is removed at the end, never one a replacement wrote.
	rec, observed, _, _, err := b.readRecord(ctx, ref)
	if err != nil {
		return err
	}
	if rec.id() == ref.id() {
		recLease = lease
	}
	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return err
	}

	// Resolve the alias target first, but release the alias only after the
	// key is pending deletion: for a CN without metadata the alias is the
	// key's only reference, so deleting it before a scheduling failure (or
	// a stop between the two calls) would orphan a still-enabled key.
	// rec.id() names the alias: alias/{id} is rec.alias().
	keyID, ownsAlias, err := b.resolveAlias(ctx, rec.id(), keyID)
	if err != nil {
		return err
	}
	// Releasing the alias needs DeleteAlias, which the exported KMSClient
	// contract does not list. Refuse before scheduling anything when the
	// client cannot release it, so no key is left half deleted.
	deleter, canRelease := b.client.(aliasDeleter)
	if ownsAlias && !canRelease {
		return fmt.Errorf("awskms: delete %q: releasing %s needs a KMS client with DeleteAlias: %w", ref, rec.alias(), errors.ErrUnsupported)
	}

	// Schedule key deletion in KMS (7 day minimum waiting period).
	// Only "already gone" outcomes (the key does not exist, or it is
	// already pending deletion) count as success; any other failure
	// (access denial, outage) is returned and the metadata is kept, so the
	// still-enabled key stays discoverable through ListKeys.
	pendingWindowInDays := int32(7)

	_, err = b.client.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{
		KeyId:               aws.String(keyID),
		PendingWindowInDays: &pendingWindowInDays,
	})
	if err != nil && !isKeyAlreadyGone(err) {
		return &errs.Wrapped{Msg: "failed to schedule KMS key deletion", Err: err}
	}

	// KMS keeps an alias pointing at a pending-deletion key, and getKeyID
	// resolves a CN without metadata through it, so a reused CN would hit
	// KMSInvalidStateException for the whole waiting period: release it.
	if ownsAlias {
		// The lease must stay this Delete's for the whole release: once
		// it expired, another node may have deleted the key and given the
		// CN a replacement, whose alias this would remove. Hold runs the
		// re-check and DeleteAlias under the lease, cancelling the call
		// when the lease is lost.
		if err := recLease.Hold(ctx, func(ctx context.Context) error {
			// Re-check the target: never release an alias that moved
			// to another key while this one was being scheduled.
			_, still, err := b.resolveAlias(ctx, rec.id(), keyID)
			if err != nil || !still {
				return err
			}
			return deleteAlias(ctx, deleter, rec.id())
		}); err != nil {
			return err
		}
	}

	// Remove metadata. A missing entry is not an error here (Delete is
	// idempotent), and a record other than the one this Delete read
	// belongs to a replacement and is kept.
	if observed == nil {
		return nil
	}
	// Ask the lease service, not only the renewer: a lease that expired
	// since its last renewal must not remove metadata.
	if err := recLease.Confirm(ctx); err != nil {
		return err
	}
	if err := b.removeMetadata(ctx, rec.id(), observed); err != nil {
		return &errs.Wrapped{Msg: "failed to remove key metadata", Err: err}
	}

	return nil
}

// isKeyAlreadyGone reports whether a ScheduleKeyDeletion error means the key
// no longer needs deleting: it does not exist, or it is already pending
// deletion.
func isKeyAlreadyGone(err error) bool {
	var notFound *awstypes.NotFoundException
	if errors.As(err, &notFound) {
		return true
	}
	var invalidState *awstypes.KMSInvalidStateException
	if errors.As(err, &invalidState) {
		return strings.Contains(strings.ToLower(invalidState.ErrorMessage()), "pending deletion")
	}
	return false
}

// resolveAlias reports whether alias/<id> (id is a record's keyRef.id())
// targets keyID, the key Delete is
// about to schedule for deletion, and returns the key ID to schedule (the
// alias's target when keyID is the alias itself). An alias that targets
// another key (a newer generation's) is not owned and is left in place. A
// missing alias is not owned; any other lookup failure is returned.
func (b *Backend) resolveAlias(ctx context.Context, id, keyID string) (string, bool, error) {
	target, arn, found, err := b.describeAlias(ctx, id)
	if err != nil || !found {
		return keyID, false, err
	}
	if keyID == fmt.Sprintf("alias/%s", id) {
		return target, true, nil
	}
	return keyID, keyID == target || keyID == arn, nil
}

// describeAlias resolves alias/<id> (id is a record's keyRef.id()) to its target key ID and ARN. found is
// false when the alias does not exist.
func (b *Backend) describeAlias(ctx context.Context, id string) (target, arn string, found bool, err error) {
	aliasName := fmt.Sprintf("alias/%s", id)
	described, err := b.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(aliasName)})
	if err != nil {
		var notFound *awstypes.NotFoundException
		if errors.As(err, &notFound) {
			return "", "", false, nil
		}
		return "", "", false, &errs.Wrapped{Msg: "failed to resolve KMS key alias", Err: err}
	}
	if described == nil || described.KeyMetadata == nil || described.KeyMetadata.KeyId == nil {
		return "", "", false, nil
	}
	return aws.ToString(described.KeyMetadata.KeyId), aws.ToString(described.KeyMetadata.Arn), true, nil
}

// aliasDeleter is the alias release Delete needs. It is not part of the
// exported KMSClient contract: the AWS SDK client and MockKMSClient provide
// it, and Delete refuses with errors.ErrUnsupported for a custom client that
// does not.
type aliasDeleter interface {
	DeleteAlias(ctx context.Context, params *kms.DeleteAliasInput, optFns ...func(*kms.Options)) (*kms.DeleteAliasOutput, error)
}

// The SDK client NewBackend builds releases aliases.
var _ aliasDeleter = (*kms.Client)(nil)

// deleteAlias deletes alias/<id> (id is a record's keyRef.id()) after its key went pending deletion. A
// missing alias is success; any other failure is returned, since a kept
// alias blocks the CN.
func deleteAlias(ctx context.Context, client aliasDeleter, id string) error {
	if _, err := client.DeleteAlias(ctx, &kms.DeleteAliasInput{AliasName: aws.String(fmt.Sprintf("alias/%s", id))}); err != nil {
		var notFound *awstypes.NotFoundException
		if !errors.As(err, &notFound) {
			return &errs.Wrapped{Msg: "failed to delete KMS key alias", Err: err}
		}
	}
	return nil
}

// A key's alias and metadata are shared by every node that points at the
// same KMS account and key store, so alias and metadata changes for a CN run
// under one lifecycle lock: a lock over go-qrdb's lease (Config.Leases)
// through internal/leaselock. A node that stops while holding it blocks the
// CN only until the lease expires, and a holder whose lease was lost refuses
// its next alias or metadata change instead of acting on the next holder's
// key. Without a lease service the lock is a process mutex shared by every
// Backend of the process.
const lifecycleLockPrefix = "awskms/lifecycle/"

// defaultLifecycleWait bounds the wait for another holder's lifecycle lock.
var defaultLifecycleWait = time.Minute

// processLocks is the lifecycle lock of Backends without a lease service.
var processLocks = leaselock.New(nil, lifecycleLockPrefix, 0)

// errLifecycleBusy is returned when another holder keeps a CN's lifecycle
// lock for longer than the backend waits for it.
var errLifecycleBusy = errors.New("awskms: key lifecycle is held by another node")

// lifecycleLocks returns the Backend's lifecycle Locker.
func (b *Backend) lifecycleLocks() *leaselock.Locker {
	if b.locks != nil {
		return b.locks
	}
	return processLocks
}

// lockLifecycle takes the lifecycle lock of id (a record's keyRef.id()),
// waiting at most leaseWait for another holder.
func (b *Backend) lockLifecycle(ctx context.Context, id string) (*leaselock.Held, error) {
	wait := b.leaseWait
	if wait <= 0 {
		wait = defaultLifecycleWait
	}
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	held, err := b.lifecycleLocks().Lock(waitCtx, id)
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("%w: %q", errLifecycleBusy, id)
	}
	if err != nil {
		return nil, fmt.Errorf("awskms: lifecycle lock for %q: %w", id, err)
	}
	return held, nil
}

// removeMetadata deletes the metadata record at id (a keyRef.id()) only
// while it still holds observed, the record this Delete resolved the key
// from; a replacement's record is kept. Without guarded writes it falls back to a plain delete under the
// lifecycle lock.
func (b *Backend) removeMetadata(ctx context.Context, id string, observed []byte) error {
	store := b.config.KeyStorage
	if deleter, ok := store.(storage.CompareAndDeleter); ok && storage.GuardedWritesUsable(store) {
		if _, err := deleter.CompareAndDelete(ctx, storage.KeyPath(id), observed); err != nil {
			return err
		}
		return nil
	}
	if err := storage.DeleteKey(ctx, store, id); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	return nil
}

// Close releases any resources held by the backend. Config.KeyStorage's
// lifecycle belongs to the caller that constructed it (it may be shared, or
// outlive this backend across a restart), so Close never closes it -- only
// the AWS client handle is released here.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.client = nil

	return nil
}

// CreateKey creates a new KMS key with the specified attributes.
// Returns the key ID of the created key.
//
// Attributes that name a post-quantum parameter set Capabilities does not
// declare are refused with backend.ErrNotSupported before anything is created
// in KMS, whatever classical KeyAlgorithm they also carry.
func (b *Backend) CreateKey(attrs *types.KeyAttributes) (string, error) {
	if attrs == nil {
		return "", backend.ErrInvalidAttributes
	}
	if attrs.QuantumAttributes != nil && !slices.Contains(b.mldsaSets, attrs.QuantumAttributes.Algorithm) {
		return "", &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("post-quantum key generation: %s", attrs.QuantumAttributes.Algorithm)}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return "", err
	}
	// Bind the key to its tenant before anything is created in KMS.
	ref, err := newKeyRef(attrs)
	if err != nil {
		return "", err
	}
	lease, err := b.lockLifecycle(ctx, ref.id())
	if err != nil {
		return "", err
	}
	defer func() { _ = lease.Unlock(ctx) }()
	// Never hide a key created before tenant binding behind a new one: one
	// Config.LegacyTenantKeys assigns to this tenant already exists, and
	// one it assigns to no tenant is refused with ErrUnassignedLegacyKey.
	// The symmetric path (GenerateSymmetricKey) refuses the same way.
	if legacy, ok := b.legacyRef(ref); ok {
		legacyLease, err := b.lockLifecycle(ctx, legacy.id())
		if err != nil {
			return "", err
		}
		defer func() { _ = legacyLease.Unlock(ctx) }()
	}
	if ref.tenant != "" {
		rec, _, _, found, err := b.readRecord(ctx, ref)
		if err != nil {
			return "", err
		}
		if found && rec.id() != ref.id() {
			return "", &errs.Detail{Err: ErrKeyAlreadyExists, Detail: fmt.Sprintf("%s (created before tenant binding)", ref)}
		}
	}

	keySpec, err := b.getKeySpec(attrs)
	if err != nil {
		return "", err
	}

	keyUsage := b.getKeyUsage(attrs.KeyType)

	if err := b.settleCreateIntent(ctx, ref); err != nil {
		return "", err
	}

	// Create the KMS key
	input := &kms.CreateKeyInput{
		KeySpec:  keySpec,
		KeyUsage: keyUsage,
		Description: aws.String(fmt.Sprintf("Key for %s (%s)",
			ref, attrs.KeyType)),
		Tags: ref.tags(),
	}
	// A key in external custody must get its alias. Until it has one, the
	// intent stored here is what leads back to it.
	named := attrs.Custody.IsExternal()
	var intent createIntent
	var options []func(*kms.Options)
	if named {
		intent = createIntent{Token: rand.Text(), Started: time.Now().UTC()}
		if err := b.storeCreateIntent(ctx, ref, intent); err != nil {
			return "", err
		}
		input.Description = aws.String(aws.ToString(input.Description) + intent.mark())
		// One request per intent: the client's own retry after a lost
		// response would make a second key and report only that one.
		options = append(options, func(o *kms.Options) { o.Retryer = aws.NopRetryer{} })
	}
	output, err := b.client.CreateKey(ctx, input, options...)
	if err != nil {
		var failed error = &errs.Wrapped{Msg: "failed to create KMS key", Err: err}
		if named && isRequestRefused(err) {
			// The service answered that it made no key.
			failed = errors.Join(failed, b.clearCreateIntent(ctx, ref))
		}
		return "", failed
	}

	if output == nil || output.KeyMetadata == nil || output.KeyMetadata.KeyId == nil {
		return "", &errs.Detail{Err: ErrMalformedResponse, Detail: "CreateKey returned no key metadata"}
	}
	keyID := aws.ToString(output.KeyMetadata.KeyId)
	var unrecorded error
	if named {
		// Without the key ID the intent still leads to the key, by the mark
		// in the key's description, so the create goes on.
		intent.KeyID = keyID
		unrecorded = b.storeCreateIntent(ctx, ref, intent)
	}

	// Create an alias for easier reference
	aliasName := ref.alias()
	if _, err := b.client.CreateAlias(ctx, &kms.CreateAliasInput{
		AliasName:   aws.String(aliasName),
		TargetKeyId: aws.String(keyID),
	}); err != nil {
		// A key in external custody is found again by its alias after its
		// record is lost (AdoptKey); without the alias it could never be,
		// so the create fails and the unnamed key, which this call made, is
		// scheduled for deletion.
		if named {
			var failed error = &errs.Wrapped{Msg: fmt.Sprintf("failed to create alias %s for a key in external custody", aliasName), Err: err}
			var taken *awstypes.AlreadyExistsException
			if errors.As(err, &taken) {
				// Another deployment was first: the name is its key's.
				failed = &errs.Joined{Lead: ErrKeyAlreadyExists, Detail: fmt.Sprintf("alias %s is taken", aliasName), Cause: err}
			}
			if left := b.scheduleOrphanDeletion(ctx, keyID); left != nil {
				// The next create for this name tries the deletion again.
				return "", errors.Join(failed, left, unrecorded)
			}
			return "", errors.Join(failed, b.clearCreateIntent(ctx, ref))
		}
		// Log warning but continue - alias is optional for key functionality
		// Alias might already exist or there may be permission issues
		fmt.Printf("warning: failed to create alias %s for key %s: %v\n", aliasName, keyID, err)
	}

	if err := b.writeKeyRecord(ctx, ref, attrs, keyID, aliasName, keySpec, keyUsage); err != nil {
		return keyID, err
	}
	if named {
		if err := b.clearCreateIntent(ctx, ref); err != nil {
			// The key is complete. The next create for this name finds the
			// record of the key and drops the intent.
			fmt.Printf("warning: key %s was created: %v\n", keyID, err)
		}
	}
	return keyID, nil
}

// createIntent says that CreateKey is about to make, or has made, a key that
// has no alias yet. It is stored before the request to the service and
// removed once the key has its alias and its record, or is scheduled for
// deletion.
type createIntent struct {
	// Token is unique to one request. The description of the key holds it, so
	// the key can be found while KeyID is not known.
	Token   string    `json:"token"`
	Started time.Time `json:"started"`
	KeyID   string    `json:"key_id,omitempty"`
}

// mark is what the description of the intent's key ends in.
func (i createIntent) mark() string { return ", create " + i.Token }

// intentWait is the age at which an intent whose key the service does
// not list is taken for one whose request was never made. A new key can be
// missing from the listing for some minutes.
const intentWait = 5 * time.Minute

// orphanPrefix leads the storage key, ending in a keyRef.id(), that holds a
// createIntent. An earlier release stored the bare KMS key ID there, of a key
// it could neither name nor schedule for deletion.
const orphanPrefix = "awskms/orphan/"

// scheduleOrphanDeletion schedules the deletion of a key CreateKey made but
// could not name. The error names the key: no record or alias points to it.
func (b *Backend) scheduleOrphanDeletion(ctx context.Context, keyID string) error {
	if _, err := b.client.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{
		KeyId:               aws.String(keyID),
		PendingWindowInDays: aws.Int32(7),
	}); err != nil && !isKeyAlreadyGone(err) {
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to schedule the deletion of KMS key %s, which was left without an alias", keyID), Err: err}
	}
	return nil
}

// storeCreateIntent stores intent for ref.
func (b *Backend) storeCreateIntent(ctx context.Context, ref keyRef, intent createIntent) error {
	data, err := json.Marshal(intent)
	if err == nil {
		err = b.config.KeyStorage.Put(ctx, orphanPrefix+ref.id(), data)
	}
	if err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: "the intent to create a KMS key for " + ref.String(), Cause: err}
	}
	return nil
}

// clearCreateIntent removes the intent of ref.
func (b *Backend) clearCreateIntent(ctx context.Context, ref keyRef) error {
	if err := b.config.KeyStorage.Delete(ctx, orphanPrefix+ref.id()); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: "removing the intent to create a KMS key for " + ref.String(), Cause: err}
	}
	return nil
}

// settleCreateIntent closes the intent an earlier create for ref left open. It
// schedules the deletion of the unnamed key the intent leads to; while that
// fails no further key is made, or each attempt could leave one more. A key
// that got its alias or its record is never deleted. The caller holds the
// lifecycle lock of ref.
func (b *Backend) settleCreateIntent(ctx context.Context, ref keyRef) error {
	data, err := b.config.KeyStorage.Get(ctx, orphanPrefix+ref.id())
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: "the intent to create a KMS key for " + ref.String(), Cause: err}
	}
	intent := createIntent{KeyID: string(data)}
	if strings.HasPrefix(intent.KeyID, "{") {
		intent = createIntent{}
		if err := json.Unmarshal(data, &intent); err != nil {
			return &errs.Joined{Lead: ErrMetadataStorage, Detail: "the intent to create a KMS key for " + ref.String(), Cause: err}
		}
	}
	keyIDs := []string{intent.KeyID}
	if intent.KeyID == "" {
		if keyIDs, err = b.keysOfIntent(ctx, intent); err != nil {
			return err
		}
	}
	for _, keyID := range keyIDs {
		recorded, err := b.isRecordedKey(ctx, ref, keyID)
		if err != nil {
			return err
		}
		if recorded {
			continue
		}
		target, _, found, err := b.describeAlias(ctx, ref.id())
		if err != nil {
			return err
		}
		if found && target == keyID {
			// Only the record is missing: AdoptKey takes the key back.
			return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: fmt.Sprintf("%s names KMS key %s, which has no record", ref.alias(), keyID)}
		}
		if err := b.scheduleOrphanDeletion(ctx, keyID); err != nil {
			return err
		}
	}
	return b.clearCreateIntent(ctx, ref)
}

// isRecordedKey reports whether the metadata record of ref names keyID.
func (b *Backend) isRecordedKey(ctx context.Context, ref keyRef, keyID string) (bool, error) {
	_, record, found, err := b.readRecordAt(ctx, ref)
	if err != nil || !found {
		return false, err
	}
	recorded, _ := record["key_id"].(string)
	return recorded == keyID, nil
}

// keyLister finds the key of an intent that does not know its key ID. Like
// aliasDeleter it is not part of the exported KMSClient contract, and a
// custom client without it is refused with errors.ErrUnsupported.
type keyLister interface {
	ListKeys(ctx context.Context, params *kms.ListKeysInput, optFns ...func(*kms.Options)) (*kms.ListKeysOutput, error)
}

// The SDK client NewBackend builds lists keys.
var _ keyLister = (*kms.Client)(nil)

// keysOfIntent returns the keys whose description ends in the mark of intent.
// None means that the request of the intent made no key. As the service may
// not list a new key yet, that answer is an error until the intent is
// intentWait old.
func (b *Backend) keysOfIntent(ctx context.Context, intent createIntent) ([]string, error) {
	const msg = "failed to look for the KMS key of an interrupted create"
	if intent.Token == "" {
		return nil, &errs.Detail{Err: ErrMetadataStorage, Detail: "an intent to create a KMS key names neither a key nor a request"}
	}
	lister, ok := b.client.(keyLister)
	if !ok {
		return nil, &errs.Wrapped{Msg: msg + ": the KMS client lists no keys", Err: errors.ErrUnsupported}
	}
	var keyIDs []string
	for marker := (*string)(nil); ; {
		page, err := lister.ListKeys(ctx, &kms.ListKeysInput{Marker: marker})
		if err != nil {
			return nil, &errs.Wrapped{Msg: msg, Err: err}
		}
		if page == nil {
			return nil, &errs.Detail{Err: ErrMalformedResponse, Detail: "ListKeys returned no page"}
		}
		for _, key := range page.Keys {
			described, err := b.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: key.KeyId})
			var notFound *awstypes.NotFoundException
			if errors.As(err, &notFound) || isAccessDenied(err) {
				// A key made by this backend's credentials has the default
				// key policy, so they can describe it: this one is another's.
				continue
			}
			if err != nil {
				return nil, &errs.Wrapped{Msg: msg, Err: err}
			}
			if described != nil && described.KeyMetadata != nil && strings.HasSuffix(aws.ToString(described.KeyMetadata.Description), intent.mark()) {
				keyIDs = append(keyIDs, aws.ToString(key.KeyId))
			}
		}
		if !page.Truncated {
			break
		}
		if marker = page.NextMarker; marker == nil {
			return nil, &errs.Detail{Err: ErrMalformedResponse, Detail: "ListKeys returned a truncated page without a marker"}
		}
	}
	if len(keyIDs) == 0 && time.Since(intent.Started).Abs() < intentWait {
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("a create interrupted at %s may have made a KMS key that is not listed yet; try again after %s",
			intent.Started.Format(time.RFC3339), intent.Started.Add(intentWait).Format(time.RFC3339))}
	}
	return keyIDs, nil
}

// isRequestRefused reports whether the service answered a request with a
// client error, so that it did nothing. After any other failure, such as a
// lost response, it may have acted.
func isRequestRefused(err error) bool {
	var answered interface{ HTTPStatusCode() int }
	return errors.As(err, &answered) && answered.HTTPStatusCode() >= 400 && answered.HTTPStatusCode() < 500
}

// isAccessDenied reports whether the service denied a request.
func isAccessDenied(err error) bool {
	var coded interface{ ErrorCode() string }
	return errors.As(err, &coded) && coded.ErrorCode() == "AccessDeniedException"
}

// writeKeyRecord stores the metadata record of an asymmetric key, the one
// CreateKey writes and AdoptKey writes back.
func (b *Backend) writeKeyRecord(ctx context.Context, ref keyRef, attrs *types.KeyAttributes, keyID, aliasName string, keySpec awstypes.KeySpec, keyUsage awstypes.KeyUsageType) error {
	// Store metadata. key_type is serialized through its String() form (not
	// the raw uint8) so ListKeys can read it back with types.ParseKeyType,
	// the same convention GenerateSymmetricKey uses (go-xkms#705).
	metadata := map[string]interface{}{
		"key_id":    keyID,
		"alias":     aliasName,
		"key_spec":  keySpec,
		"key_usage": keyUsage,
		"cn":        attrs.CN,
		"key_type":  attrs.KeyType.String(),

		tenantBoundField: true,
	}
	if ref.tenant != "" {
		metadata["tenant_id"] = ref.tenant
	}

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, ref.id(), metadataBytes); err != nil {
		return &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}
	return nil
}

var _ types.KeyAdopter = (*Backend)(nil)

// AdoptKey takes back the KMS key of attrs after its metadata record is
// lost (row ca-continuity, #3061). The key is found by its fixed alias, the
// name CreateKey gave it; it must be enabled and have the spec and usage
// attrs ask for, else ErrAdoptedKeyMismatch and no record is written. With
// no key under the alias it returns ErrKeyNotFound. A key whose record is
// still present needs no adoption. An ML-DSA key of a set Capabilities does
// not declare is refused with backend.ErrNotSupported, with a record or
// without. AdoptKey never creates a KMS key.
func (b *Backend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.initClient(ctx); err != nil {
		return err
	}
	ref, err := newKeyRef(attrs)
	if err != nil {
		return err
	}
	lease, err := b.lockLifecycle(ctx, ref.id())
	if err != nil {
		return err
	}
	defer func() { _ = lease.Unlock(ctx) }()
	_, _, _, found, err := b.readRecord(ctx, ref)
	if err != nil {
		return err
	}
	if found {
		_, err = b.signatureKeyID(ctx, attrs)
		return err
	}

	wantSpec, err := b.getKeySpec(attrs)
	if err != nil {
		return err
	}
	wantUsage := b.getKeyUsage(attrs.KeyType)

	aliasName := ref.alias()
	described, err := b.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(aliasName)})
	if err != nil {
		var notFound *awstypes.NotFoundException
		if errors.As(err, &notFound) {
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: aliasName}
		}
		return &errs.Wrapped{Msg: "failed to describe KMS key " + aliasName, Err: err}
	}
	if described == nil || described.KeyMetadata == nil || described.KeyMetadata.KeyId == nil {
		return &errs.Detail{Err: ErrMalformedResponse, Detail: "DescribeKey returned no key metadata"}
	}
	md := described.KeyMetadata
	switch {
	case md.KeyState != awstypes.KeyStateEnabled:
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s is %s, not enabled", aliasName, md.KeyState)}
	case md.KeySpec != wantSpec:
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s has spec %s, want %s", aliasName, md.KeySpec, wantSpec)}
	case md.KeyUsage != wantUsage:
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s has usage %s, want %s", aliasName, md.KeyUsage, wantUsage)}
	}
	if err := b.checkMLDSASet(attrs, mldsaSetOfSpec(md.KeySpec)); err != nil {
		return err
	}
	return b.writeKeyRecord(ctx, ref, attrs, aws.ToString(md.KeyId), aliasName, wantSpec, wantUsage)
}

// Sign signs a digest using the KMS key. An ML-DSA key signs the message
// itself: digest is then the message, of at most mldsaMaxMessageSize bytes.
// It is refused with backend.ErrNotSupported when Capabilities does not
// declare its set, and with backend.ErrInvalidKeyType when attrs name another.
func (b *Backend) Sign(attrs *types.KeyAttributes, digest []byte) ([]byte, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	keyID, err := b.signatureKeyID(ctx, attrs)
	if err != nil {
		return nil, err
	}
	signingAlgorithm, err := b.getSigningAlgorithm(attrs)
	if err != nil {
		return nil, err
	}
	messageType, err := signedMessageType(signingAlgorithm, digest)
	if err != nil {
		return nil, err
	}

	output, err := b.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(keyID),
		Message:          digest,
		MessageType:      messageType,
		SigningAlgorithm: signingAlgorithm,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "KMS sign operation failed", Err: err}
	}

	return output.Signature, nil
}

// Verify verifies a signature using the KMS key. For an ML-DSA key digest is
// the message itself, of at most mldsaMaxMessageSize bytes. It refuses the
// ML-DSA keys Sign refuses.
func (b *Backend) Verify(attrs *types.KeyAttributes, digest, signature []byte) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return err
	}

	keyID, err := b.signatureKeyID(ctx, attrs)
	if err != nil {
		return err
	}
	signingAlgorithm, err := b.getSigningAlgorithm(attrs)
	if err != nil {
		return err
	}
	messageType, err := signedMessageType(signingAlgorithm, digest)
	if err != nil {
		return err
	}

	output, err := b.client.Verify(ctx, &kms.VerifyInput{
		KeyId:            aws.String(keyID),
		Message:          digest,
		MessageType:      messageType,
		Signature:        signature,
		SigningAlgorithm: signingAlgorithm,
	})
	if err != nil {
		// AWS KMS answers a signature that does not verify with
		// KMSInvalidSignatureException rather than SignatureValid=false:
		// that is a completed check, every other error a fault.
		var invalid *awstypes.KMSInvalidSignatureException
		if errors.As(err, &invalid) {
			return backend.RejectSignature(ErrSignatureFailed)
		}
		return &errs.Wrapped{Msg: "KMS verify operation failed", Err: err}
	}

	if !output.SignatureValid {
		return backend.RejectSignature(ErrSignatureFailed)
	}

	return nil
}

// OperatorSealKeyID returns the operator-configured KMS key identifier
// (Config.KeyID: a key ID, ARN, or alias) that pkg/seal's EnsureSealKey
// should resolve the barrier's seal key from instead of creating a new CMK,
// or "" when the operator configured none. It satisfies
// pkg/seal.SealOperatorKeyProvider via structural typing (pkg/backend/awskms
// does not import pkg/seal).
func (b *Backend) OperatorSealKeyID() string {
	return b.config.KeyID
}

// getKeyID resolves the AWS KMS key ID for attrs' CN within attrs' tenant
// (keyRef) from persisted metadata. The same CN in two tenants resolves
// through two metadata records to two KMS keys, and a record not bound to
// the caller's tenant is refused (go-xkms#2636).
//
// Config.KeyStorage is this backend's sole source of truth for which AWS
// key a CN maps to (go-xkms#839), so only ONE failure mode falls back
// silently: storage.ErrNotFound, meaning no metadata record was ever
// written for the key. That is safe to resolve as the key's tenant-scoped
// alias (keyRef.alias: "alias/{cn}" or "alias/xkms-tenant/{tenant}/{cn}") because
// every key-creation path in this backend -- CreateKey (asymmetric) and
// GenerateSymmetricKey -- attempts to create that exact alias alongside the
// key (best-effort in AWS terms: a failed CreateAlias does not fail key
// creation, but it is always attempted). A key that was never created has
// no alias either, so AWS KMS itself reports "alias not found" on the
// caller's next API call -- an honest failure, not a masked one.
//
// Every OTHER failure -- a storage.Backend error that is not "not found", a
// corrupt (non-JSON) record, or a record missing key_id -- returns a typed
// error instead of falling back. Silently addressing "alias/{cn}" on a
// transient storage failure would risk every caller talking to a different
// KMS key than the one actually recorded, with nothing surfaced to say so.
func (b *Backend) getKeyID(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	keyID, _, err := b.getKeyIDAndSpec(ctx, attrs)
	return keyID, err
}

// getKeyIDAndSpec is getKeyID that also returns the key spec of the record,
// empty when there is no record or the record names none.
func (b *Backend) getKeyIDAndSpec(ctx context.Context, attrs *types.KeyAttributes) (string, awstypes.KeySpec, error) {
	ref, err := newKeyRef(attrs)
	if err != nil {
		return "", "", err
	}
	_, _, metadata, found, err := b.readRecord(ctx, ref)
	if err != nil {
		return "", "", err
	}
	if !found {
		return ref.alias(), "", nil
	}

	keyID, ok := metadata["key_id"].(string)
	if !ok {
		return "", "", &errs.Detail{Err: ErrMetadataStorage, Detail: fmt.Sprintf("metadata record for %s is missing key_id", ref)}
	}
	spec, _ := metadata["key_spec"].(string)

	return keyID, awstypes.KeySpec(spec), nil
}

// tenantKeySegment is the reserved leading segment under which this backend
// names every tenant-scoped key, both its metadata record and its KMS alias:
// "xkms-tenant/{tenant}/{cn}" and "alias/xkms-tenant/{tenant}/{cn}". A
// single-tenant common name may not begin with it, so the unscoped namespace
// can never name, create or resolve a tenant's key (go-xkms#2636).
const tenantKeySegment = "xkms-tenant"

// keyRef names one key in this backend's namespace: the tenant that owns it
// ("" for a single-tenant key, the unscoped namespace this backend has
// always used) and its common name. A common name is unique per tenant: the
// same CN in two tenants is two keys, with two metadata records and two
// aliases.
type keyRef struct {
	tenant string
	cn     string
}

// newKeyRef binds attrs to the tenant attrs.TenantID names. It refuses nil
// attributes, a tenant ID that cannot be a namespace segment, and a
// single-tenant common name inside the reserved tenant namespace.
func newKeyRef(attrs *types.KeyAttributes) (keyRef, error) {
	if attrs == nil {
		return keyRef{}, backend.ErrInvalidAttributes
	}
	if err := storage.ValidateTenantID(attrs.TenantID); err != nil {
		return keyRef{}, &errs.Joined{Lead: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("tenant of key %s", attrs.CN), Cause: err}
	}
	if err := validateKeyCN(attrs.CN, attrs.TenantID != ""); err != nil {
		return keyRef{}, err
	}
	if attrs.TenantID == "" && inReservedNamespace(attrs.CN) {
		return keyRef{}, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("key name %s is in the reserved tenant namespace %s/", attrs.CN, tenantKeySegment)}
	}
	return keyRef{tenant: attrs.TenantID, cn: attrs.CN}, nil
}

// inReservedNamespace reports whether an unscoped CN names the tenant
// namespace, compared case-insensitively so a storage backend that folds
// case cannot map it onto a tenant's record.
func inReservedNamespace(cn string) bool {
	if strings.EqualFold(cn, tenantKeySegment) {
		return true
	}
	prefix := tenantKeySegment + "/"
	return len(cn) >= len(prefix) && strings.EqualFold(cn[:len(prefix)], prefix)
}

// validateKeyCN refuses a CN that a storage backend or KMS could read as a
// path leaving its namespace: a "." or ".." segment, a backslash or a NUL.
// A tenant's CN must also be non-empty with no empty segment (a leading,
// trailing or doubled "/"), so the scoped ID always names one record
// inside xkms-tenant/{tenant}/.
func validateKeyCN(cn string, scoped bool) error {
	if strings.ContainsAny(cn, "\\\x00") {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("key name %q contains a backslash or NUL", cn)}
	}
	if scoped && cn == "" {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "a tenant key needs a name"}
	}
	if cn == "" {
		return nil
	}
	for _, seg := range strings.Split(cn, "/") {
		if seg == "." || seg == ".." || seg == "" {
			return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("key name %q has an empty, \".\" or \"..\" path segment", cn)}
		}
	}
	return nil
}

// id is the key's metadata record ID in Config.KeyStorage. An empty CN
// yields "" so storage refuses it with storage.ErrInvalidID.
func (r keyRef) id() string {
	if r.tenant == "" || r.cn == "" {
		return r.cn
	}
	return tenantKeySegment + "/" + r.tenant + "/" + r.cn
}

// alias is the KMS alias this backend creates for the key and resolves it
// by when no metadata record exists.
func (r keyRef) alias() string {
	if r.tenant == "" {
		return "alias/" + r.cn
	}
	return "alias/" + tenantKeySegment + "/" + r.tenant + "/" + r.cn
}

// String names the key in errors: "{tenant}/{cn}", or the CN alone for a
// single-tenant key.
func (r keyRef) String() string {
	if r.tenant == "" {
		return r.cn
	}
	return r.tenant + "/" + r.cn
}

// tags are the KMS tags that bind a created key to its name and tenant.
func (r keyRef) tags() []awstypes.Tag {
	tags := []awstypes.Tag{{TagKey: aws.String("CN"), TagValue: aws.String(r.cn)}}
	if r.tenant != "" {
		tags = append(tags, awstypes.Tag{TagKey: aws.String("TenantID"), TagValue: aws.String(r.tenant)})
	}
	return tags
}

// checkOwner refuses a metadata record that is not bound to r's tenant: its
// "tenant_id" (absent = single-tenant) must equal r.tenant exactly, so a
// record copied or written under another tenant's ID never resolves.
func (r keyRef) checkOwner(metadata map[string]interface{}) error {
	owner := ""
	if v, present := metadata["tenant_id"]; present {
		s, ok := v.(string)
		if !ok {
			return &errs.Detail{Err: ErrMetadataStorage, Detail: fmt.Sprintf("metadata record for %s has a non-string tenant_id", r)}
		}
		owner = s
	}
	if owner != r.tenant {
		return &errs.Detail{Err: ErrMetadataStorage, Detail: fmt.Sprintf("metadata record for %s is bound to tenant %q", r, owner)}
	}
	return nil
}

// tenantBoundField marks a metadata record written by this backend since
// keys are bound to their tenant (go-xkms#2636). Only a record without it
// was written before, when a tenant's key was stored under its bare CN.
const tenantBoundField = "tenant_bound"

// legacyRef returns the bare-CN ref a tenant's key created before tenant
// binding was stored under, when Config.LegacyTenantKeys assigns that CN to
// ref's tenant; ok is false for every other ref.
func (b *Backend) legacyRef(ref keyRef) (keyRef, bool) {
	if ref.tenant == "" || b.config == nil || b.config.LegacyTenantKeys[ref.cn] != ref.tenant {
		return keyRef{}, false
	}
	return keyRef{cn: ref.cn}, true
}

// readRecord reads ref's metadata record and returns the ref it was found
// under, its raw bytes and its fields; found is false when there is none.
//
// A tenant's key resolves from its scoped record. A record stored under a
// bare CN (an unscoped key, or one created before tenant binding) is never
// resolved for a tenant implicitly, so no tenant can use, rotate or delete
// a key another tenant or the operator created under that name. The one
// exception is opt-in: when Config.LegacyTenantKeys assigns the CN to this
// tenant and the tenant has no scoped record, the bare record is resolved
// for it alone, provided it carries neither tenant_id nor tenant_bound (a
// record written before binding).
func (b *Backend) readRecord(ctx context.Context, ref keyRef) (keyRef, []byte, map[string]interface{}, bool, error) {
	data, md, found, err := b.readRecordAt(ctx, ref)
	if err != nil || found {
		return ref, data, md, found, err
	}
	legacy, ok := b.legacyRef(ref)
	if !ok {
		return ref, nil, nil, false, b.checkUnassignedLegacy(ctx, ref)
	}
	// readRecordAt refuses a record carrying a tenant_id here with
	// ErrMetadataStorage, never resolving it: legacy is unscoped, so only a
	// record with no owner passes checkOwner.
	data, md, found, err = b.readRecordAt(ctx, legacy)
	if err != nil || !found {
		return ref, nil, nil, false, err
	}
	if _, bound := md[tenantBoundField]; bound {
		return ref, nil, nil, false, nil
	}
	return legacy, data, md, true, nil
}

// checkUnassignedLegacy returns ErrUnassignedLegacyKey when tenant ref has
// no scoped record but its CN has a record written before tenant binding
// (one without tenant_bound) that Config.LegacyTenantKeys assigns to no
// tenant. That record may be this tenant's key from before the upgrade:
// reporting the CN as missing would let a get-or-create caller replace it
// with a new key that hides it. A CN assigned to another tenant is that
// tenant's key and stays missing here; an unscoped ref has no fallback.
func (b *Backend) checkUnassignedLegacy(ctx context.Context, ref keyRef) error {
	if ref.tenant == "" {
		return nil
	}
	if _, assigned := b.config.LegacyTenantKeys[ref.cn]; assigned {
		return nil
	}
	if slices.Contains(b.config.OperatorKeys, ref.cn) {
		return nil // The operator's key: never the tenant's, so not found
	}
	bare := keyRef{cn: ref.cn}
	data, err := storage.GetKey(ctx, b.config.KeyStorage, bare.id())
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil
		}
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read key metadata for %s", bare), Cause: err}
	}
	var md map[string]interface{}
	if err := json.Unmarshal(data, &md); err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("corrupt metadata record for %s", bare), Cause: err}
	}
	if _, bound := md[tenantBoundField]; bound {
		return nil
	}
	return &errs.Detail{Err: ErrUnassignedLegacyKey, Detail: fmt.Sprintf("%s has a record at %s", ref, bare)}
}

// legacyShadowed reports whether the tenant owning an assigned legacy record
// (scoped) has since created its own key of that name, so the record at the
// bare CN (bare) is no longer that tenant's key. It holds the lifecycle
// locks of both IDs, scoped first and bare second as every lifecycle call
// takes them, so a concurrent create or delete cannot change the answer
// while it is read.
func (b *Backend) legacyShadowed(ctx context.Context, scoped, bare keyRef) (bool, error) {
	lease, err := b.lockLifecycle(ctx, scoped.id())
	if err != nil {
		return false, err
	}
	defer func() { _ = lease.Unlock(ctx) }()
	bareLease, err := b.lockLifecycle(ctx, bare.id())
	if err != nil {
		return false, err
	}
	defer func() { _ = bareLease.Unlock(ctx) }()
	shadowed, err := storage.KeyExists(ctx, b.config.KeyStorage, scoped.id())
	if err != nil {
		return false, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to check key metadata for %s", scoped), Cause: err}
	}
	return shadowed, nil
}

// readRecordAt reads and parses the record stored at ref.id() and checks
// that it belongs to ref's tenant.
func (b *Backend) readRecordAt(ctx context.Context, ref keyRef) ([]byte, map[string]interface{}, bool, error) {
	data, err := storage.GetKey(ctx, b.config.KeyStorage, ref.id())
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil, false, nil
		}
		return nil, nil, false, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read key metadata for %s", ref), Cause: err}
	}
	var md map[string]interface{}
	if err := json.Unmarshal(data, &md); err != nil {
		return nil, nil, false, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("corrupt metadata record for %s", ref), Cause: err}
	}
	if err := ref.checkOwner(md); err != nil {
		return nil, nil, false, err
	}
	return data, md, true, nil
}

// parseKeyRecordID is the inverse of keyRef.id for ListKeys: it splits a
// metadata record ID into tenant and CN. ok is false for a malformed ID in
// the reserved tenant namespace.
func parseKeyRecordID(id string) (ref keyRef, ok bool) {
	rest, scoped := strings.CutPrefix(id, tenantKeySegment+"/")
	if !scoped {
		return keyRef{cn: id}, id != tenantKeySegment
	}
	tenant, cn, found := strings.Cut(rest, "/")
	if !found || tenant == "" || cn == "" {
		return keyRef{}, false
	}
	return keyRef{tenant: tenant, cn: cn}, true
}

// rsaKeySpecs maps an RSA modulus size to the CreateKey KeySpec AWS KMS
// documents for it.
var rsaKeySpecs = map[int]awstypes.KeySpec{
	types.RSAKeySize2048: awstypes.KeySpecRsa2048,
	types.RSAKeySize3072: awstypes.KeySpecRsa3072,
	types.RSAKeySize4096: awstypes.KeySpecRsa4096,
}

// eccKeySpecs maps a NIST curve name to the CreateKey KeySpec AWS KMS
// documents for it.
var eccKeySpecs = map[string]awstypes.KeySpec{
	"P-256": awstypes.KeySpecEccNistP256,
	"P-384": awstypes.KeySpecEccNistP384,
	"P-521": awstypes.KeySpecEccNistP521,
}

// mldsaKeySpecs maps the ML-DSA parameter sets to AWS KMS key specs.
var mldsaKeySpecs = map[types.QuantumAlgorithm]awstypes.KeySpec{
	types.QuantumAlgorithmMLDSA44: awstypes.KeySpecMlDsa44,
	types.QuantumAlgorithmMLDSA65: awstypes.KeySpecMlDsa65,
	types.QuantumAlgorithmMLDSA87: awstypes.KeySpecMlDsa87,
}

// getKeySpec converts types.KeyAttributes to AWS KMS KeySpec: symmetric key
// types get SYMMETRIC_DEFAULT and RSA, ECDSA or ML-DSA keys get
// asymmetricKeySpec. An ML-DSA key only signs, so a key type that encrypts is
// refused for it.
func (b *Backend) getKeySpec(attrs *types.KeyAttributes) (awstypes.KeySpec, error) {
	if attrs.QuantumAttributes != nil {
		if b.getKeyUsage(attrs.KeyType) != awstypes.KeyUsageTypeSignVerify {
			return "", &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("%s key of type %s", attrs.QuantumAttributes.Algorithm, attrs.KeyType)}
		}
		return asymmetricKeySpec(attrs)
	}
	// Check if this is a symmetric key request
	// KEY_TYPE_SIGNING can be used for HMAC symmetric keys
	if attrs.KeyType == backend.KEY_TYPE_SECRET ||
		attrs.KeyType == backend.KEY_TYPE_ENCRYPTION ||
		attrs.KeyType == backend.KEY_TYPE_HMAC ||
		(attrs.KeyType == backend.KEY_TYPE_SIGNING && attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm) {
		// For symmetric keys, use SYMMETRIC_DEFAULT (AES-256-GCM)
		return awstypes.KeySpecSymmetricDefault, nil
	}
	return asymmetricKeySpec(attrs)
}

// asymmetricKeySpec returns the CreateKey KeySpec for an RSA or ECDSA key.
// RSA keys take their size from RSAAttributes and ECDSA keys their curve from
// ECCAttributes, defaulting to RSA_2048 and ECC_NIST_P256 when unset; a size
// or curve AWS KMS does not offer returns ErrInvalidKeySpec.
func asymmetricKeySpec(attrs *types.KeyAttributes) (awstypes.KeySpec, error) {
	if attrs.QuantumAttributes != nil {
		spec, ok := mldsaKeySpecs[attrs.QuantumAttributes.Algorithm]
		if !ok {
			return "", &errs.Detail{Err: ErrInvalidKeySpec, Detail: string(attrs.QuantumAttributes.Algorithm)}
		}
		return spec, nil
	}
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		keySize := types.RSAKeySize2048
		if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 {
			keySize = attrs.RSAAttributes.KeySize
		}
		spec, ok := rsaKeySpecs[keySize]
		if !ok {
			return "", &errs.Detail{Err: ErrInvalidKeySpec, Detail: fmt.Sprintf("RSA key size %d", keySize)}
		}
		return spec, nil
	case x509.ECDSA:
		curveName := "P-256"
		if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
			curveName = types.CurveName(attrs.ECCAttributes.Curve)
		}
		spec, ok := eccKeySpecs[curveName]
		if !ok {
			return "", &errs.Detail{Err: ErrInvalidKeySpec, Detail: "ECDSA curve " + curveName}
		}
		return spec, nil
	default:
		return "", &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: attrs.KeyAlgorithm.String()}
	}
}

// getKeyUsage converts types.KeyType to AWS KMS KeyUsageType.
func (b *Backend) getKeyUsage(keyType types.KeyType) awstypes.KeyUsageType {
	switch keyType {
	case backend.KEY_TYPE_ENCRYPTION, backend.KEY_TYPE_SECRET, backend.KEY_TYPE_HMAC:
		return awstypes.KeyUsageTypeEncryptDecrypt
	default:
		// Most key types use sign/verify
		return awstypes.KeyUsageTypeSignVerify
	}
}

// getSigningAlgorithm returns the appropriate KMS signing algorithm for the key attributes.
func (b *Backend) getSigningAlgorithm(attrs *types.KeyAttributes) (awstypes.SigningAlgorithmSpec, error) {
	if attrs.QuantumAttributes != nil {
		if _, ok := mldsaKeySpecs[attrs.QuantumAttributes.Algorithm]; !ok {
			return "", &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: string(attrs.QuantumAttributes.Algorithm)}
		}
		return awstypes.SigningAlgorithmSpecMlDsaShake256, nil
	}

	// Determine hash algorithm (default to SHA256 if not specified)
	hash := attrs.Hash
	if hash == 0 {
		hash = crypto.SHA256
	}

	switch attrs.KeyAlgorithm {
	case x509.RSA:
		// Map hash to RSA signing algorithm (using PSS padding)
		switch hash {
		case crypto.SHA256:
			return awstypes.SigningAlgorithmSpecRsassaPssSha256, nil
		case crypto.SHA384:
			return awstypes.SigningAlgorithmSpecRsassaPssSha384, nil
		case crypto.SHA512:
			return awstypes.SigningAlgorithmSpecRsassaPssSha512, nil
		default:
			return "", &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("unsupported hash algorithm for RSA: %s", hash)}
		}
	case x509.ECDSA:
		// Map hash to ECDSA signing algorithm
		switch hash {
		case crypto.SHA256:
			return awstypes.SigningAlgorithmSpecEcdsaSha256, nil
		case crypto.SHA384:
			return awstypes.SigningAlgorithmSpecEcdsaSha384, nil
		case crypto.SHA512:
			return awstypes.SigningAlgorithmSpecEcdsaSha512, nil
		default:
			return "", &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("unsupported hash algorithm for ECDSA: %s", hash)}
		}
	default:
		return "", &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: attrs.KeyAlgorithm.String()}
	}
}

// Type returns the backend type identifier.
func (b *Backend) Type() types.BackendType {
	return backend.BackendTypeAWSKMS
}

// Capabilities returns what features this backend supports.
// SecurityLevel is Medium - keys are protected by cloud HSMs but network-dependent.
func (b *Backend) Capabilities() types.Capabilities {
	return types.Capabilities{
		Keys:                true,
		HardwareBacked:      true, // AWS KMS uses hardware security modules
		Signing:             true,
		Decryption:          true,
		KeyRotation:         true,
		SymmetricEncryption: true,  // AWS KMS supports symmetric encryption (AES-256-GCM)
		Import:              true,  // AWS KMS supports key import via wrapping
		Export:              false, // AWS KMS does not allow key extraction
		SecurityLevel:       types.SecurityLevelMedium,
		QuantumSigning:      len(b.mldsaSets) > 0,
		// getKeySpec creates every RSA size and NIST curve in rsaKeySpecs and
		// eccKeySpecs, plus SYMMETRIC_DEFAULT (AES-256-GCM) keys. ML-DSA is
		// declared only for the sets the probe proved (probeMLDSA).
		KeyAlgorithms: types.KeyAlgorithms{
			RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
			ECDSACurves: []string{"P-256", "P-384", "P-521"},
			Symmetric:   []types.SymmetricAlgorithm{types.SymmetricAES256GCM},
			MLDSA:       slices.Clone(b.mldsaSets),
		},
	}
}

// GenerateKey generates a new private key with the given attributes.
// For AWS KMS, this creates a new KMS key and stores metadata.
func (b *Backend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	// Create the KMS key
	_, err := b.CreateKey(attrs)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create KMS key", Err: err}
	}

	// Return nil for private key since it's not extractable from KMS
	// Callers should use Signer() or Decrypter() instead
	return nil, nil
}

// GetKey retrieves an existing private key by its attributes.
// For AWS KMS, this verifies the key exists and returns a reference.
func (b *Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	ref, err := newKeyRef(attrs)
	if err != nil {
		return nil, err
	}

	// Check if metadata exists in the key's tenant
	_, _, _, exists, err := b.readRecord(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: ref.String()}
	}

	// Verify key exists in KMS. Only a genuine NotFoundException -- KMS's
	// signal that the key ID/ARN names no key it has ever heard of -- is
	// reported as ErrKeyNotFound. Any other failure (throttling, a network
	// fault, an IAM/authorization denial) must not be conflated with "no
	// key yet": getOrGenerateCAKey relies on that distinction to decide
	// whether generating a replacement key is safe.
	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return nil, err
	}
	_, err = b.client.DescribeKey(ctx, &kms.DescribeKeyInput{
		KeyId: aws.String(keyID),
	})
	if err != nil {
		var notFound *awstypes.NotFoundException
		if errors.As(err, &notFound) {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("failed to describe key: %v", err)}
		}
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to describe key: %v", err)}
	}

	// Return nil for private key since it's not extractable from KMS
	// Callers should use Signer() or Decrypter() instead
	return nil, nil
}

// GetSignerByID retrieves a crypto.Signer for the specified key by name.
func (b *Backend) GetSignerByID(keyID string) (crypto.Signer, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_AWSKMS,
	}
	key, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key %s does not implement crypto.Signer", keyID)}
	}
	return signer, nil
}

// GetDecrypterByID retrieves a crypto.Decrypter for the specified key by name.
func (b *Backend) GetDecrypterByID(keyID string) (crypto.Decrypter, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_ENCRYPTION,
		StoreType: backend.STORE_AWSKMS,
	}
	key, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	decrypter, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key %s does not implement crypto.Decrypter", keyID)}
	}
	return decrypter, nil
}

// DeleteKey removes a key identified by its attributes.
func (b *Backend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	return b.Delete(attrs)
}

// ListKeys returns attributes for all keys managed by this backend.
func (b *Backend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	var allKeys []*types.KeyAttributes

	// List all key CNs from persisted metadata.
	cns, err := storage.ListKeys(ctx, b.config.KeyStorage)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to list keys", Err: err}
	}

	// Reconstruct KeyAttributes from each key's metadata. Only a genuine
	// storage.ErrNotFound is treated as the benign List/Get race the comment
	// below describes; any other failure must not be silently dropped from
	// the result, which would return an incomplete list with nothing to say
	// so (go-xkms#1119).
	//
	// Each record ID names its tenant (keyRef.id), and every listed key
	// carries that TenantID so a tenant-scoped view lists only its own keys;
	// a record whose ID or tenant_id does not name one tenant is skipped like
	// invalid metadata (go-xkms#2636).
	for _, id := range cns {
		ref, ok := parseKeyRecordID(id)
		if !ok {
			continue // Skip a malformed record ID in the tenant namespace
		}
		metadataBytes, err := storage.GetKey(ctx, b.config.KeyStorage, id)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				continue // Skip a CN whose metadata disappeared between List and Get
			}
			return nil, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read key metadata for %s", ref), Cause: err}
		}

		var metadata map[string]interface{}
		if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
			continue // Skip invalid metadata
		}
		if ref.checkOwner(metadata) != nil {
			continue // Skip a record not bound to the tenant its ID names
		}

		// A record created before tenant binding that
		// Config.LegacyTenantKeys assigns to a tenant is that tenant's key,
		// unless the tenant has since created one of that name.
		if owner := b.config.LegacyTenantKeys[ref.cn]; ref.tenant == "" && owner != "" {
			if _, bound := metadata[tenantBoundField]; !bound {
				scoped := keyRef{tenant: owner, cn: ref.cn}
				shadowed, err := b.legacyShadowed(ctx, scoped, ref)
				if err != nil {
					return nil, err
				}
				if shadowed {
					continue
				}
				ref = scoped
			}
		}

		attrs := &types.KeyAttributes{
			CN:       ref.cn,
			TenantID: ref.tenant,
		}

		// Extract key type. Both CreateKey and GenerateSymmetricKey persist
		// key_type through KeyType.String() (see the CreateKey comment
		// above), so ParseKeyType is the single read-back path; an
		// unrecognized or missing value leaves KeyType at its zero value,
		// matching the azurekv and gcpkms ListKeys implementations
		// (go-xkms#705).
		if keyTypeStr, ok := metadata["key_type"].(string); ok {
			attrs.KeyType = types.ParseKeyType(keyTypeStr)
		}

		// Extract key algorithm from key_spec
		if keySpecStr, ok := metadata["key_spec"].(string); ok {
			switch awstypes.KeySpec(keySpecStr) {
			case awstypes.KeySpecRsa2048, awstypes.KeySpecRsa3072, awstypes.KeySpecRsa4096:
				attrs.KeyAlgorithm = x509.RSA
			case awstypes.KeySpecEccNistP256, awstypes.KeySpecEccNistP384, awstypes.KeySpecEccNistP521:
				attrs.KeyAlgorithm = x509.ECDSA
			case awstypes.KeySpecMlDsa44:
				attrs.QuantumAttributes = &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA44}
			case awstypes.KeySpecMlDsa65:
				attrs.QuantumAttributes = &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65}
			case awstypes.KeySpecMlDsa87:
				attrs.QuantumAttributes = &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA87}
			case awstypes.KeySpecSymmetricDefault:
				// Without an algorithm the key reads as asymmetric, and a
				// rotation would look for a public key it has none of. A
				// SYMMETRIC_DEFAULT key is AES-256-GCM whatever name its
				// record stores: GenerateSymmetricKey once accepted the
				// ChaCha20 names, and reporting one would lift the AES-GCM
				// invocation limit from the key (go-xkms#3266).
				attrs.SymmetricAlgorithm = types.SymmetricAES256GCM
			}
		}

		// Set store type
		attrs.StoreType = backend.STORE_AWSKMS

		// Exportable is unconditionally false and Sensitive is unconditionally
		// true for every key this backend enumerates, truthfully reporting
		// what this backend's API surface can ever do rather than leaving
		// the types.KeyAttributes zero value in place by coincidence
		// (go-xkms#932). Capabilities().Export is false unconditionally, and
		// ExportKey/ExportKeyMaterial (awskms.go) both refuse every key --
		// generated or BYOK-imported -- with backend.ErrExportNotSupported
		// once the (dead, since Export is always false) Exportable policy
		// check passes: AWS KMS never releases key material outside the
		// service boundary for any key this backend can create, so
		// Exportable=true would be a promise this backend cannot keep.
		attrs.Exportable = false
		attrs.Sensitive = true

		allKeys = append(allKeys, attrs)
	}

	return allKeys, nil
}

// Signer returns a crypto.Signer for the key identified by attrs. It refuses
// the ML-DSA keys Backend.Sign refuses.
func (b *Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Get the public key
	pubKeyOutput, err := b.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: aws.String(keyID),
	})
	if err != nil {
		// Only KMS's NotFoundException (no key behind the alias or ID) is
		// absence; any other failure stays a lookup failure, so a caller
		// that provisions on absence never generates over a key it could
		// not read.
		var notFound *awstypes.NotFoundException
		if errors.As(err, &notFound) {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("failed to get public key: %v", err)}
		}
		return nil, &errs.Wrapped{Msg: "failed to get public key", Err: err}
	}

	// Parse the public key
	publicKey, err := x509.ParsePKIXPublicKey(pubKeyOutput.PublicKey)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}
	set, _ := mldsaParameterSet(publicKey)
	if err := b.checkMLDSASet(attrs, set); err != nil {
		return nil, err
	}

	return &kmsSigner{
		backend:   b,
		attrs:     attrs,
		publicKey: publicKey,
		keyID:     keyID,
	}, nil
}

// Decrypter returns a crypto.Decrypter for the key identified by attrs.
func (b *Backend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	// Only RSA keys with ENCRYPT_DECRYPT usage support decryption
	if attrs.KeyAlgorithm != x509.RSA {
		return nil, &errs.Detail{Err: backend.ErrNotSupported, Detail: "only RSA keys support decryption"}
	}

	if attrs.KeyType != backend.KEY_TYPE_ENCRYPTION {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: "key must be of type encryption"}
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Get the public key
	pubKeyOutput, err := b.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: aws.String(keyID),
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get public key", Err: err}
	}

	// Parse the public key
	publicKey, err := x509.ParsePKIXPublicKey(pubKeyOutput.PublicKey)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return &kmsDecrypter{
		backend:   b,
		attrs:     attrs,
		publicKey: publicKey,
		keyID:     keyID,
	}, nil
}

// RotateKey rotates/updates a key identified by attrs.
// For AWS KMS, this uses the RotateKeyOnDemand API to create a new key version.
func (b *Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}

	if err := b.initClient(ctx); err != nil {
		return err
	}

	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return err
	}

	// Rotate the key using on-demand rotation
	_, err = b.client.RotateKeyOnDemand(ctx, &kms.RotateKeyOnDemandInput{
		KeyId: aws.String(keyID),
	})
	if err != nil {
		return &errs.Wrapped{Msg: "failed to rotate key", Err: err}
	}

	// Reset AEAD tracking after successful rotation
	if b.tracker != nil && attrs.IsSymmetric() {
		// Log but don't fail the rotation - tracking reset is not critical
		// The rotation has already succeeded in AWS KMS
		if err := b.resetTracking(ctx, attrs); err != nil {
			fmt.Printf("warning: failed to reset AEAD tracking after key rotation: %v\n", err)
		}
	}

	return nil
}

// resetTracking restarts the AEAD safety count of the symmetric key of attrs.
func (b *Backend) resetTracking(ctx context.Context, attrs *types.KeyAttributes) error {
	ref, err := newKeyRef(attrs)
	if err != nil {
		return err
	}
	_, _, metadata, _, err := b.readRecord(ctx, ref)
	if err != nil {
		return err
	}
	return b.tracker.ResetTracking(trackingKeyID(attrs, metadata))
}

// Public returns the public key corresponding to the KMS signing key, a
// *mldsa.PublicKey for an ML-DSA key.
func (s *kmsSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the given digest using AWS KMS.
// The digest must be pre-hashed according to the key's hash algorithm.
// Unlike the fixed algorithm captured at Signer construction, Sign honors the
// hash and padding requested by opts on every call: an *rsa.PSSOptions
// selects RSASSA-PSS, any other crypto.SignerOpts on an RSA key selects
// RSASSA-PKCS1-v1_5, and the hash is taken from opts.HashFunc() in both
// cases. This lets a single Signer correctly serve callers that request
// different padding/hash combinations, and rejects combinations AWS KMS
// cannot serve instead of silently signing with the wrong algorithm.
//
// An ML-DSA key signs the message itself: digest is then the message, of at
// most mldsaMaxMessageSize bytes, and opts names no hash and no context.
func (s *kmsSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()
	if err := s.backend.initClient(ctx); err != nil {
		return nil, err
	}

	signingAlg, err := s.signingAlgorithm(opts)
	if err != nil {
		return nil, err
	}
	messageType, err := signedMessageType(signingAlg, digest)
	if err != nil {
		return nil, err
	}

	output, err := s.backend.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      messageType,
		SigningAlgorithm: signingAlg,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "KMS sign operation failed", Err: err}
	}

	return output.Signature, nil
}

// awsSigningAlgorithm resolves the AWS KMS signing algorithm for a signing
// key algorithm and a per-call crypto.SignerOpts, honoring the requested
// hash and padding instead of an algorithm fixed at construction time.
//
// For RSA keys, an *rsa.PSSOptions selects RSASSA-PSS at its Hash; any other
// SignerOpts (including a bare crypto.Hash, which is how PKCS#1 v1.5 is
// conventionally requested) selects RSASSA-PKCS1-v1_5 at opts.HashFunc().
// For ECDSA keys, only the hash varies. AWS KMS serves SHA-256, SHA-384, and
// SHA-512 for every combination; any other hash, or an unsupported key
// algorithm, is a typed error rather than a silently wrong signature.
func awsSigningAlgorithm(keyAlgorithm x509.PublicKeyAlgorithm, opts crypto.SignerOpts) (awstypes.SigningAlgorithmSpec, error) {
	if opts == nil {
		return "", &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "signer options are required"}
	}

	switch keyAlgorithm {
	case x509.RSA:
		if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
			switch pssOpts.Hash {
			case crypto.SHA256:
				return awstypes.SigningAlgorithmSpecRsassaPssSha256, nil
			case crypto.SHA384:
				return awstypes.SigningAlgorithmSpecRsassaPssSha384, nil
			case crypto.SHA512:
				return awstypes.SigningAlgorithmSpecRsassaPssSha512, nil
			default:
				return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: fmt.Sprintf("AWS KMS does not support RSASSA-PSS with hash %s", pssOpts.Hash)}
			}
		}
		switch opts.HashFunc() {
		case crypto.SHA256:
			return awstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256, nil
		case crypto.SHA384:
			return awstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha384, nil
		case crypto.SHA512:
			return awstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha512, nil
		default:
			return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: fmt.Sprintf("AWS KMS does not support RSASSA-PKCS1-v1_5 with hash %s", opts.HashFunc())}
		}
	case x509.ECDSA:
		switch opts.HashFunc() {
		case crypto.SHA256:
			return awstypes.SigningAlgorithmSpecEcdsaSha256, nil
		case crypto.SHA384:
			return awstypes.SigningAlgorithmSpecEcdsaSha384, nil
		case crypto.SHA512:
			return awstypes.SigningAlgorithmSpecEcdsaSha512, nil
		default:
			return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: fmt.Sprintf("AWS KMS does not support ECDSA with hash %s", opts.HashFunc())}
		}
	default:
		return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: keyAlgorithm.String()}
	}
}

// Public returns the public key corresponding to the KMS decryption key.
func (d *kmsDecrypter) Public() crypto.PublicKey {
	return d.publicKey
}

// Decrypt decrypts the given ciphertext using AWS KMS.
// The opts parameter specifies the decryption options (e.g., OAEP padding).
func (d *kmsDecrypter) Decrypt(rand io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	ctx := context.Background()
	if err := d.backend.initClient(ctx); err != nil {
		return nil, err
	}

	// Determine encryption algorithm based on opts. AWS KMS only offers two
	// asymmetric decrypt algorithms (no PKCS#1 v1.5 option, unlike Azure Key
	// Vault's azurekvDecrypter.Decrypt): default to RSAES_OAEP_SHA_256, and
	// honor an explicit SHA-1 request via *rsa.OAEPOptions.
	encryptionAlgorithm := awstypes.EncryptionAlgorithmSpecRsaesOaepSha256
	if oaepOpts, ok := opts.(*rsa.OAEPOptions); ok && oaepOpts != nil {
		switch oaepOpts.Hash {
		case crypto.SHA1:
			encryptionAlgorithm = awstypes.EncryptionAlgorithmSpecRsaesOaepSha1
		case crypto.SHA256:
			encryptionAlgorithm = awstypes.EncryptionAlgorithmSpecRsaesOaepSha256
		default:
			return nil, &errs.Detail{Err: ErrInvalidAlgorithm, Detail: fmt.Sprintf("AWS KMS does not support OAEP hash %s", oaepOpts.Hash)}
		}
	}

	output, err := d.backend.client.Decrypt(ctx, &kms.DecryptInput{
		KeyId:               aws.String(d.keyID),
		CiphertextBlob:      ciphertext,
		EncryptionAlgorithm: encryptionAlgorithm,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "KMS decrypt operation failed", Err: err}
	}

	return output.Plaintext, nil
}

// GetImportParameters retrieves parameters needed to import key material into AWS KMS.
// This operation calls the AWS KMS GetParametersForImport API and returns:
//   - A wrapping public key (RSA-2048) generated by AWS HSM
//   - An import token that associates this import with the wrapping key
//   - Expiration time (24 hours from AWS ParametersValidTo)
//
// The returned parameters must be used with WrapKey to encrypt the key material
// before calling ImportKey.
func (b *Backend) GetImportParameters(ctx context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// Map backend wrapping algorithm to AWS wrapping key spec
	wrappingKeySpec, err := b.mapWrappingAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}

	// Get the key ID
	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Call AWS KMS GetParametersForImport
	output, err := b.client.GetParametersForImport(ctx, &kms.GetParametersForImportInput{
		KeyId:             aws.String(keyID),
		WrappingAlgorithm: wrappingKeySpec,
		WrappingKeySpec:   awstypes.WrappingKeySpecRsa2048, // AWS KMS uses RSA-2048 for wrapping keys
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get import parameters from AWS KMS", Err: err}
	}

	// Parse the wrapping public key (DER-encoded SPKI format)
	publicKey, err := x509.ParsePKIXPublicKey(output.PublicKey)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse wrapping public key", Err: err}
	}

	// Calculate expiration time (AWS provides ParametersValidTo)
	var expiresAt *time.Time
	if output.ParametersValidTo != nil {
		expiresAt = output.ParametersValidTo
	}

	// Determine key spec from attributes
	keySpec := ""
	if attrs.KeyAlgorithm == x509.RSA || attrs.KeyAlgorithm == x509.ECDSA {
		spec, err := asymmetricKeySpec(attrs)
		if err != nil {
			return nil, err
		}
		keySpec = string(spec)
	}

	return &backend.ImportParameters{
		WrappingPublicKey: publicKey,
		ImportToken:       output.ImportToken,
		Algorithm:         algorithm,
		ExpiresAt:         expiresAt,
		KeySpec:           keySpec,
	}, nil
}

// WrapKey wraps key material for secure transport to AWS KMS.
// This operation uses the wrapping public key from GetImportParameters to encrypt
// the key material locally (client-side) using the pkg/crypto/wrapping functions.
//
// The wrapping is performed locally to ensure the plaintext key material is never
// transmitted to AWS over the network. Only the encrypted (wrapped) key material
// is sent during the ImportKey operation.
func (b *Backend) WrapKey(ctx context.Context, keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if len(keyMaterial) == 0 {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "key material cannot be empty"}
	}
	if params == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "import parameters cannot be nil"}
	}
	if params.WrappingPublicKey == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "wrapping public key cannot be nil"}
	}

	// Determine which wrapping function to use based on algorithm
	// Extract the RSA public key from the interface
	rsaPubKey, ok := params.WrappingPublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: "wrapping public key must be an *rsa.PublicKey"}
	}

	var wrappedKey []byte
	var err error

	switch params.Algorithm {
	case backend.WrappingAlgorithmRSAES_OAEP_SHA_1,
		backend.WrappingAlgorithmRSAES_OAEP_SHA_256:
		// Use simple RSA-OAEP wrapping
		wrappedKey, err = wrapping.WrapRSAOAEP(keyMaterial, rsaPubKey, params.Algorithm)

	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1,
		backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256:
		// Use hybrid RSA + AES-KWP wrapping for large keys
		wrappedKey, err = wrapping.WrapRSAAES(keyMaterial, rsaPubKey, params.Algorithm)

	default:
		return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: params.Algorithm.String()}
	}

	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to wrap key material", Err: err}
	}

	return &backend.WrappedKeyMaterial{
		WrappedKey:  wrappedKey,
		Algorithm:   params.Algorithm,
		ImportToken: params.ImportToken,
		Metadata:    make(map[string]string),
	}, nil
}

// UnwrapKey is not supported for AWS KMS as unwrapping happens securely within the AWS HSM.
// The private unwrapping key never leaves the HSM, so client-side unwrapping is not possible
// or necessary. This method returns an error indicating the operation is not supported.
//
// For AWS KMS, key material is unwrapped automatically during the ImportKey operation
// within the secure hardware boundary.
func (b *Backend) UnwrapKey(ctx context.Context, wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error) {
	return nil, &errs.Detail{Err: backend.ErrNotSupported, Detail: "AWS KMS performs unwrapping internally within the HSM"}
}

// ImportKey imports externally generated key material into AWS KMS.
// This operation calls the AWS KMS ImportKeyMaterial API with:
//   - The key ID (from attrs)
//   - The import token (from wrapped key material)
//   - The encrypted key material
//
// The key must have been created with OriginType=EXTERNAL before calling this method.
// After successful import, the key can be used for cryptographic operations like any
// other KMS key.
//
// Important: The import token has a 24-hour validity period. If expired, new parameters
// must be obtained via GetImportParameters.
func (b *Backend) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}
	if wrapped == nil {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "wrapped key material cannot be nil"}
	}
	if len(wrapped.ImportToken) == 0 {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "import token is required"}
	}
	if len(wrapped.WrappedKey) == 0 {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "wrapped key material is empty"}
	}

	if err := b.initClient(ctx); err != nil {
		return err
	}

	// Get the key ID
	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return err
	}

	// Call AWS KMS ImportKeyMaterial
	// Note: The wrapping algorithm was already specified in GetParametersForImport,
	// so we don't need to specify it again here. AWS KMS uses the algorithm from
	// the import token to determine how to unwrap the key material.
	_, err = b.client.ImportKeyMaterial(ctx, &kms.ImportKeyMaterialInput{
		KeyId:                aws.String(keyID),
		ImportToken:          wrapped.ImportToken,
		EncryptedKeyMaterial: wrapped.WrappedKey,
		ExpirationModel:      awstypes.ExpirationModelTypeKeyMaterialDoesNotExpire,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "failed to import key material into AWS KMS", Err: err}
	}

	return nil
}

// ExportKey is not supported by AWS KMS.
// AWS KMS does not allow exporting key material from the HSM for security reasons.
// This ensures that keys remain protected within the AWS hardware security modules.
//
// Capabilities().Export is unconditionally false for this backend, so there
// is no attrs.Exportable branch to check here: unlike azurekv and gcpkms
// (which genuinely support export for a key marked exportable), AWS KMS
// refuses every export unconditionally, matching vault's ExportKey.
//
// Returns ErrExportNotSupported to indicate this operation is not available.
func (b *Backend) ExportKey(ctx context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}
	return nil, backend.ErrExportNotSupported
}

// ExportKeyTo is not supported by AWS KMS for the same reason ExportKey is
// not: AWS KMS never releases key material -- imported or generated --
// outside the service boundary, so there is no plaintext for this backend to
// wrap for a destination's parameters in the first place.
func (b *Backend) ExportKeyTo(ctx context.Context, attrs *types.KeyAttributes, dstParams *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}
	if dstParams == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "destination import parameters cannot be nil"}
	}
	return nil, &errs.Detail{Err: backend.ErrExportToUnsupported, Detail: "AWS KMS never releases key material outside the service boundary"}
}

// ExportKeyMaterial is not supported by AWS KMS, for the same reason as
// ExportKey: AWS KMS never releases plaintext key material -- imported or
// generated -- outside the service boundary, so there is no raw-bytes
// equivalent of ExportKey to offer either.
//
// This method exists so *Backend fully satisfies backend.ImportExportBackend
// (it already implements every ImportBackend method for real, since AWS KMS
// genuinely supports the BYOK import ceremony). Before this method existed,
// the missing method made the interface assertion
// `provider.(backend.ImportExportBackend)` fail outright, which blocked the
// working import path along with the always-absent export one: the same API
// call that succeeded on a backend supporting both directions returned a
// generic 400/500 on AWS KMS. See backend.ExportBackend, which now lets a
// caller that only needs the import half reach it directly instead of
// depending on this refusal succeeding as a method call.
func (b *Backend) ExportKeyMaterial(ctx context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}
	if !attrs.IsSymmetric() {
		return nil, backend.ErrAsymmetricKeyExportNotAllowed
	}
	return nil, backend.ErrExportNotSupported
}

// Verify interface compliance at compile time. *Backend implements the full
// ImportBackend ceremony genuinely; the ExportBackend half above always
// refuses with a typed, correctly classified error, which is what a hardware
// security boundary that admits import but not export looks like -- not a
// stub, since there is no incomplete-but-someday version of "extract key
// material AWS KMS's HSM will never release."
var _ backend.ImportBackend = (*Backend)(nil)
var _ backend.ImportExportBackend = (*Backend)(nil)

// mapWrappingAlgorithm maps backend.WrappingAlgorithm to AWS types.AlgorithmSpec.
// AWS KMS uses AlgorithmSpec to specify the wrapping algorithm for import operations.
func (b *Backend) mapWrappingAlgorithm(algorithm backend.WrappingAlgorithm) (awstypes.AlgorithmSpec, error) {
	switch algorithm {
	case backend.WrappingAlgorithmRSAES_OAEP_SHA_1:
		return awstypes.AlgorithmSpecRsaesOaepSha1, nil
	case backend.WrappingAlgorithmRSAES_OAEP_SHA_256:
		return awstypes.AlgorithmSpecRsaesOaepSha256, nil
	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1:
		return awstypes.AlgorithmSpecRsaAesKeyWrapSha1, nil
	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256:
		return awstypes.AlgorithmSpecRsaAesKeyWrapSha256, nil
	default:
		return "", &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("unsupported wrapping algorithm: %s", algorithm)}
	}
}

// mldsaMaxMessageSize is the longest message, in bytes, the AWS KMS Sign and
// Verify operations take.
const mldsaMaxMessageSize = 4096

// mldsaProbeTimeout bounds the probe of one key, so an AWS KMS that does not
// answer cannot hold the start.
const mldsaProbeTimeout = 30 * time.Second

// mldsaProbeMessage is the message the probe signs.
const mldsaProbeMessage = "go-xkms mldsa_probe_keys round trip"

// signedMessageType returns how message is handed to AWS KMS under algorithm:
// ML-DSA signs the message itself, every other algorithm a digest. An ML-DSA
// message longer than AWS KMS takes is refused with backend.ErrNotSupported;
// hashing it first would make a signature over something else.
func signedMessageType(algorithm awstypes.SigningAlgorithmSpec, message []byte) (awstypes.MessageType, error) {
	if algorithm != awstypes.SigningAlgorithmSpecMlDsaShake256 {
		return awstypes.MessageTypeDigest, nil
	}
	if len(message) > mldsaMaxMessageSize {
		return "", &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("AWS KMS signs an ML-DSA message of at most %d bytes, not %d", mldsaMaxMessageSize, len(message))}
	}
	return awstypes.MessageTypeRaw, nil
}

// signingAlgorithm returns the AWS KMS signing algorithm for the signer's key
// and opts. AWS KMS signs ML-DSA messages under the empty context and has no
// pre-hash form, so options that ask for either are refused.
func (s *kmsSigner) signingAlgorithm(opts crypto.SignerOpts) (awstypes.SigningAlgorithmSpec, error) {
	if _, ok := s.publicKey.(*mldsa.PublicKey); !ok {
		return awsSigningAlgorithm(s.attrs.KeyAlgorithm, opts)
	}
	if o, ok := opts.(*mldsa.Options); ok {
		if o != nil && o.Context != "" {
			return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: "AWS KMS does not support an ML-DSA context"}
		}
	} else if opts != nil && opts.HashFunc() != 0 {
		return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: fmt.Sprintf("ML-DSA signs the message, not a %s digest", opts.HashFunc())}
	}
	return awstypes.SigningAlgorithmSpecMlDsaShake256, nil
}

// mldsaParameterSet returns the parameter set of an ML-DSA public key, and
// false for any other key.
func mldsaParameterSet(publicKey crypto.PublicKey) (types.QuantumAlgorithm, bool) {
	key, ok := publicKey.(*mldsa.PublicKey)
	if !ok {
		return "", false
	}
	switch key.Parameters() {
	case mldsa.MLDSA44():
		return types.QuantumAlgorithmMLDSA44, true
	case mldsa.MLDSA65():
		return types.QuantumAlgorithmMLDSA65, true
	case mldsa.MLDSA87():
		return types.QuantumAlgorithmMLDSA87, true
	default:
		return "", false
	}
}

// mldsaSetOfSpec returns the ML-DSA parameter set of an AWS KMS key spec, and
// the empty set for any other spec.
func mldsaSetOfSpec(spec awstypes.KeySpec) types.QuantumAlgorithm {
	for set, mldsaSpec := range mldsaKeySpecs {
		if mldsaSpec == spec {
			return set
		}
	}
	return ""
}

// checkMLDSASet decides whether a KMS key of the ML-DSA parameter set set,
// empty for a key of another kind, may be used for attrs. A set the probe did
// not prove is refused with backend.ErrNotSupported, also when attrs name
// none; a key of another set than attrs name with backend.ErrInvalidKeyType.
func (b *Backend) checkMLDSASet(attrs *types.KeyAttributes, set types.QuantumAlgorithm) error {
	if set != "" && !slices.Contains(b.mldsaSets, set) {
		return &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("the KMS key is an %s key, and no key in mldsa_probe_keys proved that parameter set", set)}
	}
	if attrs.QuantumAttributes != nil && attrs.QuantumAttributes.Algorithm != set {
		return &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("the KMS key is not an %s key", attrs.QuantumAttributes.Algorithm)}
	}
	return nil
}

// signatureKeyID is getKeyID for a key that signs or verifies: it refuses the
// key checkMLDSASet refuses. The record holds the key's spec, so AWS KMS is
// asked only when attrs name a parameter set and no record tells the key's.
// Without either, AWS KMS itself refuses a classical algorithm for an ML-DSA
// key.
func (b *Backend) signatureKeyID(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	keyID, spec, err := b.getKeyIDAndSpec(ctx, attrs)
	if err != nil {
		return "", err
	}
	if spec == "" && attrs.QuantumAttributes != nil {
		// Signer checks the set of the public key.
		if _, err := b.Signer(ctx, attrs); err != nil {
			return "", err
		}
		return keyID, nil
	}
	if err := b.checkMLDSASet(attrs, mldsaSetOfSpec(spec)); err != nil {
		return "", err
	}
	return keyID, nil
}

// probeMLDSA finds out which ML-DSA parameter sets the account offers: it
// signs with each key of Config.MLDSAProbeKeys and verifies the signature
// under the key's public key. The sets of the keys go into b.mldsaSets. The
// first key that fails ends the probe with a *MLDSAProbeError. It creates no
// key, and with none named it makes no call.
func (b *Backend) probeMLDSA(ctx context.Context) error {
	if len(b.config.MLDSAProbeKeys) == 0 {
		return nil
	}
	if err := b.initClient(ctx); err != nil {
		return err
	}
	for _, keyID := range b.config.MLDSAProbeKeys {
		set, err := b.probeMLDSAKey(ctx, keyID)
		if err != nil {
			return &MLDSAProbeError{KeyID: keyID, Err: err}
		}
		if !slices.Contains(b.mldsaSets, set) {
			b.mldsaSets = append(b.mldsaSets, set)
		}
	}
	slices.Sort(b.mldsaSets)
	return nil
}

// probeMLDSAKey runs the round trip of probeMLDSA with one key and returns
// its parameter set.
func (b *Backend) probeMLDSAKey(ctx context.Context, keyID string) (types.QuantumAlgorithm, error) {
	ctx, cancel := context.WithTimeout(ctx, mldsaProbeTimeout)
	defer cancel()

	described, err := b.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return "", &errs.Joined{Lead: ErrKeyRetrievalFailed, Cause: err}
	}
	if described == nil {
		return "", &errs.Detail{Err: ErrMalformedResponse, Detail: "GetPublicKey returned no public key"}
	}
	publicKey, err := x509.ParsePKIXPublicKey(described.PublicKey)
	if err != nil {
		return "", &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: "failed to parse public key", Cause: err}
	}
	key, ok := publicKey.(*mldsa.PublicKey)
	if !ok {
		return "", &errs.Detail{Err: ErrUnsupportedKeyType, Detail: fmt.Sprintf("a key of spec %s is no ML-DSA key", described.KeySpec)}
	}
	set, ok := mldsaParameterSet(key)
	if !ok {
		return "", &errs.Detail{Err: ErrUnsupportedKeyType, Detail: key.Parameters().String()}
	}

	message := []byte(mldsaProbeMessage)
	signed, err := b.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(keyID),
		Message:          message,
		MessageType:      awstypes.MessageTypeRaw,
		SigningAlgorithm: awstypes.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return "", &errs.Wrapped{Msg: "KMS sign operation failed", Err: err}
	}
	if signed == nil {
		return "", &errs.Detail{Err: ErrMalformedResponse, Detail: "Sign returned no signature"}
	}
	if err := mldsa.Verify(key, message, signed.Signature, nil); err != nil {
		return "", &errs.Joined{Lead: ErrSignatureFailed, Cause: err}
	}
	return set, nil
}
