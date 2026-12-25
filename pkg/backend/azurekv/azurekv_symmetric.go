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

package azurekv

import (
	"context"
	"crypto/aes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Ensure Backend implements types.SymmetricKeyProvider interface
var _ types.SymmetricKeyProvider = (*Backend)(nil)

// GenerateSymmetricKey generates a new AES symmetric key and stores it as an Azure Key Vault secret.
// Azure Key Vault standard tier doesn't support oct (symmetric) keys through the Keys API,
// so we generate the key locally and store it securely as a secret.
func (b *Backend) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if attrs == nil {
		return nil, &errs.Message{Msg: "attributes cannot be nil"}
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "invalid attributes", Err: err}
	}

	if !attrs.IsSymmetric() {
		return nil, &errs.Message{Msg: fmt.Sprintf("attributes specify asymmetric algorithm: %s", attrs.KeyAlgorithm)}
	}

	// Determine key size in bytes
	keySize := attrs.SymmetricAlgorithm.KeySize()
	if keySize == 0 {
		keySize = 256 // Default to 256 bits
	}

	// Validate key size
	if keySize != 128 && keySize != 192 && keySize != 256 {
		return nil, &errs.Message{Msg: fmt.Sprintf("invalid AES key size: %d (supported: 128, 192, or 256 bits)", keySize)}
	}

	keySizeBytes := keySize / 8

	// Generate random AES key
	keyBytes := make([]byte, keySizeBytes)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to generate random key", Err: err}
	}

	// Create is create-only (go-xkms#3292): a key or a secret already under
	// the name is refused, whoever owns it. SetSecret has no create-only
	// form, so the name is first reserved in the metadata store (one record
	// for a key and a secret of the name), then checked in the vault.
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}
	// The secret is written through the client that checked the name.
	// A backend over an injected keys client alone has no secrets client
	// to check with, so it never writes one.
	if err := b.secretsCheckable(); err != nil {
		return nil, err
	}
	release, err := b.reserveName(ctx, attrs)
	if err != nil {
		return nil, err
	}
	if err := b.nameInVault(ctx, attrs); err != nil {
		release()
		return nil, err
	}

	// Store the key as a secret in Azure Key Vault
	if err := b.storeSymmetricKeySecret(ctx, vaultName(attrs), keyBytes, attrs); err != nil {
		release()
		return nil, &errs.Wrapped{Msg: "failed to store symmetric key", Err: err}
	}

	// Store metadata in memory
	metadata := map[string]interface{}{
		"cn":        attrs.CN,
		"algorithm": string(attrs.SymmetricAlgorithm),
		"key_size":  keySize,
		"symmetric": true,
	}
	bindTenant(metadata, attrs.TenantID)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(attrs), metadataBytes); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	// Initialize AEAD tracking options for this key
	keyID := attrs.ID()
	if b.tracker != nil {
		// The caller's policy wins; the default only applies when none was
		// given. Discarding it would silently downgrade a conservative nonce
		// or bytes limit to the default.
		aeadOpts := attrs.AEADOptions
		if aeadOpts == nil {
			aeadOpts = types.DefaultAEADOptions()
		}
		if err := b.tracker.SetAEADOptions(keyID, aeadOpts); err != nil {
			// Log but don't fail key generation
			fmt.Printf("Warning: failed to set AEAD options: %v\n", err)
		}
	}

	return &azureSymmetricKey{
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   keySize,
		backend:   b,
		attrs:     attrs,
		keyData:   keyBytes,
	}, nil
}

// secretsCheckable refuses a secret write on a backend built over an
// injected keys client alone: nameInVault has no secrets client to check the
// name with there, and a secrets client built later to write would append a
// version to a secret nobody checked (go-xkms#3292).
func (b *Backend) secretsCheckable() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.keysOnly && b.secretsClient == nil {
		return &errs.Detail{Err: ErrUnsupportedOperation, Detail: "no secrets client checks the name before a secret is written"}
	}
	return nil
}

// nameInVault refuses with ErrKeyAlreadyExists a name the vault already
// holds as a key or as a secret, whoever owns it, and with ErrKeyNotAdopted
// one it holds without any go-xkms tag.
// Only an HTTP 404 means it holds neither: any other failed lookup is
// ErrKeyRetrievalFailed (go-xkms#3292).
func (b *Backend) nameInVault(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := b.initClient(ctx); err != nil {
		return err
	}
	if err := b.checkKeyFree(ctx, attrs); err != nil {
		return err
	}
	// A key and a secret share one name: every create and import, of a
	// key or a secret, checks both namespaces. A backend over an injected
	// keys client alone cannot check the secrets namespace, so it refuses
	// the write rather than take an unchecked name as free (go-xkms#3292).
	if err := b.secretsCheckable(); err != nil {
		return err
	}
	name, resp, found, err := b.findSecret(ctx, attrs)
	if err != nil {
		return err
	}
	if found {
		return existsError("secret", name, resp.Tags, attrs)
	}
	return nil
}

// findSecret looks up the secret attrs names: the name with the caller's
// owner hash, else the bare CN, the name of a secret made before names
// carried the owner hash or of one AdoptKey tagged under its own name.
// found is false when neither exists; only an HTTP 404 means a name is
// absent.
func (b *Backend) findSecret(ctx context.Context, attrs *types.KeyAttributes) (string, azsecrets.GetSecretResponse, bool, error) {
	if err := b.initSecretsClient(ctx); err != nil {
		return "", azsecrets.GetSecretResponse{}, false, err
	}
	for _, name := range []string{vaultName(attrs), attrs.CN} {
		resp, err := b.secretsClient.GetSecret(ctx, name, "", nil)
		if err == nil {
			return name, resp, true, nil
		}
		if !isNotFound(err) {
			return name, resp, false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to look up secret %q", name), Cause: err}
		}
	}
	return "", azsecrets.GetSecretResponse{}, false, nil
}

// ownedSecret reads the secret attrs names and checks the owner on the
// secret's own tags, as ownedKey does for a key. found is false when no
// secret of the name exists.
func (b *Backend) ownedSecret(ctx context.Context, attrs *types.KeyAttributes) (string, azsecrets.GetSecretResponse, bool, error) {
	name, resp, found, err := b.findSecret(ctx, attrs)
	if err != nil || !found {
		return name, resp, found, err
	}
	return name, resp, true, checkOwnerTags("secret", name, resp.Tags, attrs)
}

// refuseSecretRotation answers a rotation of a symmetric key held by a
// secret. It is refused before anything is written: Unseal reads the latest
// secret version, so a new version would make data sealed under the old one
// unreadable (go-xkms#3292). Only the owner's tenant is told the key exists;
// a missing secret is ErrKeyNotFound.
func (b *Backend) refuseSecretRotation(ctx context.Context, attrs *types.KeyAttributes) error {
	name, _, found, err := b.ownedSecret(ctx, attrs)
	if err != nil {
		return err
	}
	if !found {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}
	return &errs.Detail{Err: ErrUnsupportedOperation, Detail: fmt.Sprintf("secret %q is not rotated: Unseal reads only the latest secret version, so the version that sealed earlier data could not be resolved", name)}
}

// noSecretHeld is the error for reading a symmetric key no secret holds:
// ErrUnsupportedOperation when an oct key of the caller's holds it, the owner
// check's error when that oct key is not the caller's, else ErrKeyNotFound.
func (b *Backend) noSecretHeld(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := b.initClient(ctx); err != nil {
		return err
	}
	name, resp, found, err := b.findKey(ctx, attrs)
	if err != nil {
		return err
	}
	if !found || !isOctKey(resp.Key) {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}
	if err := checkOwnerTags("key", name, resp.Tags, attrs); err != nil {
		return err
	}
	return &errs.Detail{Err: ErrUnsupportedOperation, Detail: fmt.Sprintf("symmetric key %q is held as an oct key: its material does not leave the vault", name)}
}

// GetSymmetricKey reads a symmetric key held in a Key Vault secret. One held
// as an oct key is ErrUnsupportedOperation: its material does not leave the
// vault.
func (b *Backend) GetSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if attrs == nil {
		return nil, &errs.Message{Msg: "attributes cannot be nil"}
	}

	// The owner is read from the secret that holds the key, never from a
	// key or a record (go-xkms#3292).
	_, resp, found, err := b.ownedSecret(ctx, attrs)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, b.noSecretHeld(ctx, attrs)
	}
	// A secret that exists but answered no value is not absent: reporting
	// it as not found would let a get-or-create caller take the existing
	// name as a provisioned key it cannot read (go-xkms#3292).
	if resp.Value == nil {
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("secret %q answered no value", attrs.CN)}
	}
	keyBytes, err := base64.StdEncoding.DecodeString(*resp.Value)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to decode secret", Err: err}
	}
	keySize := len(keyBytes) * 8

	return &azureSymmetricKey{
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   keySize,
		backend:   b,
		attrs:     attrs,
		keyData:   keyBytes,
	}, nil
}

// SymmetricEncrypter returns an encrypter/decrypter for symmetric operations.
func (b *Backend) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	if attrs == nil {
		return nil, &errs.Message{Msg: "attributes cannot be nil"}
	}

	key, err := b.GetSymmetricKey(ctx, attrs)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get symmetric key", Err: err}
	}

	return key.(*azureSymmetricKey), nil
}

// SecretsClient defines the interface for the Azure Key Vault secrets
// operations GenerateSymmetricKey/GetSymmetricKey depend on. Standard-tier
// Key Vault has no oct (symmetric) key type through the Keys API (see the
// package comment above), so symmetric key material is generated locally
// and persisted as a secret instead; this interface lists exactly the two
// azsecrets.Client operations that path calls, mirroring KeyVaultClient's
// role in azurekv.go so both clients can be swapped for a test double the
// same way. *azsecrets.Client already implements this interface, so no
// wrapper type is needed the way realKeyVaultClient wraps *azkeys.Client
// for GetPublicKey.
type SecretsClient interface {
	SetSecret(ctx context.Context, name string, parameters azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error)
	GetSecret(ctx context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}

// secretDeleter is the optional part of a SecretsClient that deletes a
// secret. Delete of a key held in a secret needs it; a client without it is
// refused that delete with backend.ErrNotSupported before anything changes.
type secretDeleter interface {
	DeleteSecret(ctx context.Context, name string, options *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error)
}

// secretTagUpdater is the optional part of a SecretsClient that writes the
// owner tags on a secret AdoptKey takes under go-xkms; it never changes the
// secret's value. A client without it is refused that adoption with
// backend.ErrNotSupported before anything changes.
type secretTagUpdater interface {
	UpdateSecretProperties(ctx context.Context, name string, version string, parameters azsecrets.UpdateSecretPropertiesParameters, options *azsecrets.UpdateSecretPropertiesOptions) (azsecrets.UpdateSecretPropertiesResponse, error)
}

// The secrets client go-xkms builds always deletes secrets and updates
// their tags.
var (
	_ secretDeleter    = (*azsecrets.Client)(nil)
	_ secretTagUpdater = (*azsecrets.Client)(nil)
)

// initSecretsClient initializes the Azure Key Vault secrets client if not
// already initialized. Mirrors initClient's double-checked locking pattern
// (azurekv.go) so a client injected through NewBackendWithClients is never
// overwritten and concurrent first callers of
// GenerateSymmetricKey/GetSymmetricKey converge on a single real client.
// A backend over injected clients never gets a real one: with no injected
// secrets client it refuses with ErrUnsupportedOperation, so no call reaches
// a vault the caller did not name a client for (go-xkms#3292).
func (b *Backend) initSecretsClient(ctx context.Context) error {
	// Fast path: check if the secrets client is already initialized with a
	// read lock.
	b.mu.RLock()
	if b.secretsClient != nil {
		b.mu.RUnlock()
		return nil
	}
	b.mu.RUnlock()

	// Slow path: acquire write lock and double-check.
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.secretsClient != nil {
		return nil
	}
	if b.keysOnly {
		return &errs.Detail{Err: ErrUnsupportedOperation, Detail: "the backend was built over an injected keys client and has no secrets client"}
	}

	var client *azsecrets.Client
	var err error

	if b.hasServicePrincipal() {
		// Use ClientSecretCredential for service principal authentication
		credOptions := &azidentity.ClientSecretCredentialOptions{
			AdditionallyAllowedTenants: []string{"*"},
		}
		cred, credErr := b.newClientSecretCredential(ctx, credOptions)
		if credErr != nil {
			return &errs.Wrapped{Msg: "failed to create client secret credential", Err: credErr}
		}
		client, err = azsecrets.NewClient(b.config.VaultURL, cred, nil)
	} else {
		// Use DefaultAzureCredential for managed identity or other auth methods
		credOptions := &azidentity.DefaultAzureCredentialOptions{
			AdditionallyAllowedTenants: []string{"*"},
		}
		cred, credErr := azidentity.NewDefaultAzureCredential(credOptions)
		if credErr != nil {
			return &errs.Wrapped{Msg: "failed to create Azure credential", Err: credErr}
		}
		client, err = azsecrets.NewClient(b.config.VaultURL, cred, nil)
	}
	if err != nil {
		return &errs.Wrapped{Msg: "failed to create secrets client", Err: err}
	}

	b.secretsClient = client

	return nil
}

// storeSymmetricKeySecret stores a symmetric key as an Azure Key Vault secret
func (b *Backend) storeSymmetricKeySecret(ctx context.Context, name string, keyData []byte, attrs *types.KeyAttributes) error {
	if err := b.secretsCheckable(); err != nil {
		return err
	}
	if err := b.initSecretsClient(ctx); err != nil {
		return err
	}

	// Encode key as base64
	encodedKey := base64.StdEncoding.EncodeToString(keyData)

	// Store as secret with metadata tags
	params := azsecrets.SetSecretParameters{
		Value: &encodedKey,
		SecretAttributes: &azsecrets.SecretAttributes{
			Enabled: ptrBool(true),
		},
		// The owner is written on the secret in the call that creates it.
		Tags: withOwnerTags(map[string]*string{
			"type":      ptrString("symmetric-key"),
			"algorithm": ptrString(string(attrs.SymmetricAlgorithm)),
			"keySize":   ptrString(fmt.Sprintf("%d", attrs.SymmetricAlgorithm.KeySize())),
		}, attrs.TenantID),
	}

	if _, err := b.secretsClient.SetSecret(ctx, name, params, nil); err != nil {
		return &errs.Wrapped{Msg: "failed to set secret", Err: err}
	}

	return nil
}

// azureSymmetricKey implements types.SymmetricKey and types.SymmetricEncrypter
type azureSymmetricKey struct {
	algorithm string
	keySize   int
	backend   *Backend
	attrs     *types.KeyAttributes
	keyData   []byte
}

// claimNonce atomically claims (k.keyData, nonce) against the shared,
// optionally-persistent aead.KeyNonceGuard, in one step, replacing the old
// STEP 3 check / STEP 5 record pair the per-backend AEADSafetyTracker used
// to perform non-atomically (go-xkms#1201).
//
// wasCallerSupplied distinguishes a nonce the immediate caller of Encrypt
// provided (opts.Nonce != nil) from one this key generated itself: a
// generated nonce still encrypts once the guard's bounded in-memory tracker
// is full, because it is fresh by construction and cannot itself be a
// repeat; see backend.ClaimGeneratedAEADNonce.
func (k *azureSymmetricKey) claimNonce(wasCallerSupplied bool, nonce []byte) error {
	claim := backend.ClaimGeneratedAEADNonce
	if wasCallerSupplied {
		claim = backend.ClaimAEADNonce
	}
	if err := claim(context.Background(), k.keyData, nil, k.attrs.ID(), nonce); err != nil {
		return &errs.Affix{Prefix: "AEAD safety check failed: ", Err: err, Suffix: " (CRITICAL: rotate this key immediately)"}
	}
	return nil
}

// Algorithm returns the symmetric algorithm
func (k *azureSymmetricKey) Algorithm() string {
	return k.algorithm
}

// KeySize returns the key size in bits
func (k *azureSymmetricKey) KeySize() int {
	return k.keySize
}

// Raw returns the raw key material. For Azure KV, we have it since we generate locally.
// However, it's sensitive data and should be protected.
func (k *azureSymmetricKey) Raw() ([]byte, error) {
	// Return a copy to prevent modification
	raw := make([]byte, len(k.keyData))
	copy(raw, k.keyData)
	return raw, nil
}

// Encrypt encrypts plaintext using AES-GCM
func (k *azureSymmetricKey) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	if opts == nil {
		opts = &types.EncryptOptions{}
	}

	// Get key ID for tracking
	keyID := k.attrs.ID()

	// STEP 1: Check bytes limit before encryption
	if k.backend.tracker != nil {
		if err := k.backend.tracker.IncrementBytes(keyID, int64(len(plaintext))); err != nil {
			return nil, &errs.Affix{Prefix: "AEAD safety check failed: ", Err: err, Suffix: " (consider rotating this key)"}
		}
	}

	// Create AES cipher
	block, err := aes.NewCipher(k.keyData)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create cipher", Err: err}
	}

	// Create GCM mode. The tag length comes from the request, not from a
	// fixed constant: NIST SP 800-38D section 5.2.1.2 defines a t-bit tag as
	// the leading t bits of the full tag, and a caller that asked for one and
	// got 128 bits back has a ciphertext its peer cannot authenticate.
	//
	// Under GODEBUG=fips140=only, Go refuses every AES-GCM construction that
	// accepts a caller- or process-supplied IV, so when opts.Nonce is unset
	// this substitutes cipher.NewGCMWithRandomNonce (randomNonce true) and
	// reports it via GCMNonceMode so Decrypt reconstructs the same
	// construction later. See pkg/crypto/aead.NewGCMForFreshEncrypt.
	gcm, randomNonce, err := aead.NewGCMForFreshEncrypt(block, opts.TagSize, opts.Nonce != nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create GCM", Err: err}
	}

	// Get additional data if provided
	aad := opts.AdditionalData

	var nonce, ciphertext, tag []byte

	if randomNonce {
		// gcm's NonceSize is 0: it generates the nonce itself and prepends
		// it to Seal's output, so Seal is called with a nil nonce argument
		// and the nonce is not known until this returns.
		sealed := gcm.Seal(nil, nil, plaintext, aad)
		nonce, ciphertext, tag, err = aead.SplitGCMWithRandomNonce(sealed)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to split random-nonce GCM output", Err: err}
		}

		// STEP 3: Claim nonce uniqueness. Unlike the explicit-nonce path,
		// the nonce cannot be claimed before Seal produces it. opts.Nonce
		// is nil on this branch by construction (randomNonce requires it),
		// so the claim always tolerates a full guard; see claimNonce.
		if err := k.claimNonce(false, nonce); err != nil {
			return nil, err
		}
	} else {
		// STEP 2: Generate or use provided nonce
		if opts.Nonce != nil {
			nonce = opts.Nonce
			if len(nonce) != gcm.NonceSize() {
				return nil, &errs.Message{Msg: fmt.Sprintf("invalid nonce size: %d (expected %d)", len(nonce), gcm.NonceSize())}
			}
		} else {
			nonce = make([]byte, gcm.NonceSize())
			if _, err := rand.Read(nonce); err != nil {
				return nil, &errs.Wrapped{Msg: "failed to generate nonce", Err: err}
			}
		}

		// STEP 3: Claim (key, nonce) uniqueness before encryption
		if err := k.claimNonce(opts.Nonce != nil, nonce); err != nil {
			return nil, err
		}

		// STEP 4: Encrypt (GCM appends the tag to the ciphertext)
		ciphertextWithTag := gcm.Seal(nil, nonce, plaintext, aad)

		// The tag is the trailing gcm.Overhead() bytes, which is the
		// requested length rather than a fixed 16.
		tagSize := gcm.Overhead()
		ciphertext = ciphertextWithTag[:len(ciphertextWithTag)-tagSize]
		tag = ciphertextWithTag[len(ciphertextWithTag)-tagSize:]
	}

	nonceMode := types.GCMNonceModeExplicit
	if randomNonce {
		nonceMode = types.GCMNonceModeRandom
	}

	return &types.EncryptedData{
		Ciphertext:   ciphertext,
		Nonce:        nonce,
		Tag:          tag,
		Algorithm:    k.algorithm,
		GCMNonceMode: nonceMode,
	}, nil
}

// Decrypt decrypts ciphertext using AES-GCM
func (k *azureSymmetricKey) Decrypt(encrypted *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	if encrypted == nil {
		return nil, &errs.Message{Msg: "encrypted data cannot be nil"}
	}
	if opts == nil {
		opts = &types.DecryptOptions{}
	}

	// Create AES cipher
	block, err := aes.NewCipher(k.keyData)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create cipher", Err: err}
	}

	// The tag length is taken from the request, never inferred from the tag
	// that arrived: SP 800-38D section 5.2.2 verifies a t-bit tag by
	// recomputing it at t bits, and letting the ciphertext bundle choose t
	// would let an attacker pick how many bits get checked.
	//
	// The construction is selected by encrypted.GCMNonceMode, not by the
	// current process's FIPS posture, so a random-nonce ciphertext a
	// fips140=only process wrote still opens under fips140=on (and a
	// classic explicit-nonce ciphertext still opens on any process that can
	// construct arbitrary-IV GCM). See pkg/crypto/aead.NewGCMForDecrypt.
	randomNonce := encrypted.GCMNonceMode == types.GCMNonceModeRandom
	gcm, err := aead.NewGCMForDecrypt(block, opts.TagSize, randomNonce)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create GCM", Err: err}
	}

	// Get additional data if provided
	aad := opts.AdditionalData

	if randomNonce {
		// gcm is cipher.NewGCMWithRandomNonce: NonceSize is 0 and Overhead
		// is nonce+tag combined, so the wire-carried fields are checked
		// against the fixed random-nonce framing rather than against gcm's
		// own (zero) NonceSize.
		if len(encrypted.Tag) != aead.GCMFullTagSize {
			return nil, &errs.Detail{Err: ErrCiphertextRejected, Detail: fmt.Sprintf(
				"authentication tag is %d bytes, want %d", len(encrypted.Tag), aead.GCMFullTagSize)}
		}
		if len(encrypted.Nonce) != aead.GCMRandomNonceSize {
			return nil, &errs.Detail{Err: ErrCiphertextRejected, Detail: fmt.Sprintf(
				"nonce is %d bytes, want %d", len(encrypted.Nonce), aead.GCMRandomNonceSize)}
		}

		joined := aead.JoinGCMWithRandomNonce(encrypted.Nonce, encrypted.Ciphertext, encrypted.Tag)
		plaintext, err := gcm.Open(nil, nil, joined, aad)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrCiphertextRejected, Detail: "decryption failed", Cause: err}
		}
		return plaintext, nil
	}

	if len(encrypted.Tag) != gcm.Overhead() {
		return nil, &errs.Detail{Err: ErrCiphertextRejected, Detail: fmt.Sprintf(
			"authentication tag is %d bytes, want %d", len(encrypted.Tag), gcm.Overhead())}
	}

	// crypto/cipher panics rather than returning an error when the nonce is
	// not exactly NonceSize bytes. The nonce arrives from the caller, so
	// without this check any request carrying a short nonce takes the whole
	// daemon down.
	if len(encrypted.Nonce) != gcm.NonceSize() {
		return nil, &errs.Detail{Err: ErrCiphertextRejected, Detail: fmt.Sprintf(
			"nonce is %d bytes, want %d", len(encrypted.Nonce), gcm.NonceSize())}
	}

	// Reconstruct ciphertext with tag into a fresh slice -- appending onto
	// encrypted.Ciphertext directly (its caller-owned backing array) would
	// silently write Tag into any spare capacity behind it, exactly the
	// aliasing bug JoinGCMWithRandomNonce above already avoids by allocating
	// its own backing array.
	ciphertextWithTag := make([]byte, 0, len(encrypted.Ciphertext)+len(encrypted.Tag))
	ciphertextWithTag = append(ciphertextWithTag, encrypted.Ciphertext...)
	ciphertextWithTag = append(ciphertextWithTag, encrypted.Tag...)

	// Decrypt
	plaintext, err := gcm.Open(nil, encrypted.Nonce, ciphertextWithTag, aad)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrCiphertextRejected, Detail: "decryption failed", Cause: err}
	}

	return plaintext, nil
}

// Helper functions
func ptrBool(b bool) *bool {
	return &b
}

func ptrString(s string) *string {
	return &s
}

// GetTracker returns the AEAD safety tracker for this backend.
// This allows external code to inspect tracking state and configuration.
func (b *Backend) GetTracker() types.AEADSafetyTracker {
	return b.tracker
}

// Verify interface compliance at compile time
var _ types.SymmetricKeyProviderWithTracking = (*Backend)(nil)
