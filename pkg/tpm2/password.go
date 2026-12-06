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

package tpm2

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"

	"github.com/jeremyhahn/go-enclave"
)

const (
	// DefaultCacheTTLSeconds is the default time-to-live for cached passwords in seconds
	DefaultCacheTTLSeconds = 300 // 5 minutes
)

// PlatformPassword provides just-in-time password retrieval from TPM keyed hash
// (HMAC) objects used for password storage. The password is sealed to the TPM
// and retrieved when the String() or Bytes() method is called, using the platform
// PCR authorization session policy.
//
// When caching is enabled via KeyAttributes.PasswordCache, the unsealed password
// is stored in memory to avoid repeated TPM operations. The cache can be cleared
// manually with Clear() or will expire automatically based on the configured TTL.
type PlatformPassword struct {
	backend  store.KeyBackend
	logger   *slog.Logger
	tpm      TrustedPlatformModule
	keyAttrs *types.KeyAttributes

	// Cache fields protected by mutex
	mu         sync.RWMutex
	cachedData []byte
	cacheTime  time.Time

	types.Password
}

// NewPlatformPassword creates a new PlatformPassword. Caching behavior is
// controlled by the PasswordCache field in the provided KeyAttributes.
//
// Example usage:
//
//	// Without caching (PasswordCache is nil or Enabled=false)
//	attrs := &types.KeyAttributes{CN: "my-key", PlatformPolicy: true}
//	pp := NewPlatformPassword(logger, tpm, attrs, backend)
//
//	// With caching enabled via config
//	attrs := &types.KeyAttributes{
//	    CN:             "my-key",
//	    PlatformPolicy: true,
//	    PasswordCache: &types.PasswordCacheConfig{
//	        Enabled: true,
//	        TTL:     300, // 5 minutes in seconds
//	    },
//	}
//	pp := NewPlatformPassword(logger, tpm, attrs, backend)
func NewPlatformPassword(
	logger *slog.Logger,
	tpm TrustedPlatformModule,
	keyAttrs *types.KeyAttributes,
	backend store.KeyBackend) types.Password {

	return &PlatformPassword{
		backend:  backend,
		logger:   logger,
		tpm:      tpm,
		keyAttrs: keyAttrs,
	}
}

// cacheEnabled returns true if caching is enabled for this password.
func (p *PlatformPassword) cacheEnabled() bool {
	return p.keyAttrs.PasswordCache != nil && p.keyAttrs.PasswordCache.Enabled
}

// cacheTTL returns the cache TTL duration.
func (p *PlatformPassword) cacheTTL() time.Duration {
	if p.keyAttrs.PasswordCache == nil {
		return 0
	}
	ttl := p.keyAttrs.PasswordCache.TTL
	if ttl <= 0 {
		ttl = DefaultCacheTTLSeconds
	}
	return time.Duration(ttl) * time.Second
}

// requireReadable returns the error that makes pw unreadable, or nil when its
// bytes can be borrowed. It lets a caller fail closed on a placeholder such as
// store.RequiredPassword before it proceeds as though the key had no auth
// value.
func requireReadable(pw types.Password) error {
	return pw.WithBytes(func([]byte) error { return nil })
}

// WithBytes lends the platform secret to fn and wipes it afterwards. Returns
// ErrPlatformPasswordUnavailable, without calling fn, when the secret cannot
// be retrieved.
func (p *PlatformPassword) WithBytes(fn func([]byte) error) error {
	secret := p.Bytes()
	if secret == nil {
		return ErrPlatformPasswordUnavailable
	}
	defer secure.Wipe(secret)
	return fn(secret)
}

// String returns types.PasswordRedacted. It never returns the secret: a Go
// string can never be wiped, so the secret is only reachable through Bytes.
func (p *PlatformPassword) String() string {
	return types.PasswordRedacted
}

// Bytes returns the secret as bytes. If caching is enabled and the cache
// is valid, returns the cached value. Otherwise, unseals from the TPM
// and caches the result (if caching is enabled).
func (p *PlatformPassword) Bytes() []byte {
	data, _ := p.read()
	return data
}

// read returns the platform password, from the cache when enabled, else by
// unsealing it, with the unseal's error. A caller that must not treat an
// unavailable password as an empty one (lockSeal) reads through this.
func (p *PlatformPassword) read() ([]byte, error) {
	// Check cache first if enabled (with read lock)
	if p.cacheEnabled() {
		if cached := p.getCached(); cached != nil {
			if p.keyAttrs.Debug {
				p.logger.Debug(
					fmt.Sprintf("keystore/tpm2: returning cached platform password: %s",
						p.keyAttrs.CN))
			}
			return cached, nil
		}

		// Cache miss - need to unseal. Use write lock to ensure only one
		// goroutine performs the unseal operation.
		return p.unsealWithLock()
	}

	// Caching disabled - unseal directly
	return p.unsealDirect()
}

// unsealWithLock performs unseal while holding the write lock to prevent
// concurrent unseal operations when caching is enabled.
func (p *PlatformPassword) unsealWithLock() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Double-check cache after acquiring lock (another goroutine may have populated it)
	if p.cachedData != nil && time.Since(p.cacheTime) <= p.cacheTTL() {
		result := make([]byte, len(p.cachedData))
		copy(result, p.cachedData)
		return result, nil
	}

	// Perform unseal
	data, err := p.unsealDirect()
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}

	// Store in cache (we already hold the lock)
	enclave.Wipe(p.cachedData)
	p.cachedData = make([]byte, len(data))
	copy(p.cachedData, data)
	p.cacheTime = time.Now()

	return data, nil
}

// unsealDirect performs the actual TPM unseal operation without any locking.
func (p *PlatformPassword) unsealDirect() ([]byte, error) {
	if p.keyAttrs.Debug {
		p.logger.Debug(
			fmt.Sprintf("keystore/tpm2: retrieving platform password from TPM: %s",
				p.keyAttrs.CN))
	}

	// Copy the key attributes to a new "secret attributes"
	// object so it can be loaded from the backend using the
	// key type
	secretAttrs := *p.keyAttrs
	secretAttrs.KeyType = types.KeyTypeHMAC
	// Under the platform policy, Create makes this object's password the
	// PlatformPassword itself; the object opens through its policy, so
	// resolving that password again would recurse without end.
	if pp, ok := secretAttrs.Password.(*PlatformPassword); ok && pp == p {
		secretAttrs.Password = nil
	}

	// Always log for tracing - remove after debugging
	p.logger.Info(fmt.Sprintf("keystore/tpm2: attempting unseal for CN=%s, KeyType=%v, Parent=%v",
		secretAttrs.CN, secretAttrs.KeyType, secretAttrs.Parent != nil))

	data, err := p.tpm.UnsealKey(&secretAttrs, p.backend)

	if err != nil {
		// Log at debug level - this is expected during fresh initialization
		// when the sealed key doesn't exist yet. The calling code will handle
		// the nil return by creating/sealing a new key.
		p.logger.Debug(fmt.Sprintf("keystore/tpm2: failed to unseal platform password: %v", err))
		return nil, err
	}

	return data, nil
}

// Clear clears any cached password data from memory.
// This is important for security-sensitive applications that need to
// minimize the time secrets are held in memory.
func (p *PlatformPassword) Clear() {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Zero out the cached data before releasing
	enclave.Wipe(p.cachedData)
	p.cachedData = nil
	p.cacheTime = time.Time{}
}

// IsCached returns true if a valid cached password exists.
func (p *PlatformPassword) IsCached() bool {
	return p.getCached() != nil
}

// CacheExpiry returns the time when the current cache will expire.
// Returns zero time if caching is disabled or no cache exists.
func (p *PlatformPassword) CacheExpiry() time.Time {
	if !p.cacheEnabled() {
		return time.Time{}
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.cachedData == nil {
		return time.Time{}
	}
	return p.cacheTime.Add(p.cacheTTL())
}

// RefreshCache forces a refresh of the cached password by unsealing
// from the TPM, regardless of whether the current cache is still valid.
// Returns the fresh password bytes, or nil on error.
func (p *PlatformPassword) RefreshCache() []byte {
	// Clear existing cache
	p.Clear()

	// Force a fresh unseal
	return p.Bytes()
}

// getCached returns the cached password if it exists and hasn't expired.
// Returns nil if cache is invalid or expired.
func (p *PlatformPassword) getCached() []byte {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.cachedData == nil {
		return nil
	}

	// Check if cache has expired
	if time.Since(p.cacheTime) > p.cacheTTL() {
		return nil
	}

	// Return a copy to prevent external modification
	result := make([]byte, len(p.cachedData))
	copy(result, p.cachedData)
	return result
}

// Create seals a password to the TPM as a keyed hash object. If the key
// attributes have the platform policy defined, a PlatformSecret is
// returned, otherwise, RequiredPassword which returns ErrPasswordRequired
// when its member methods are invoked. If the provided password is the
// default platform password, a random 32 byte (AES-256) key is generated.
func (p *PlatformPassword) Create() error {
	if p.keyAttrs.Password == nil {
		pw, err := store.NewPassword(nil)
		if err != nil {
			return err
		}
		p.keyAttrs.Password = pw
		return nil
	}
	// Check if password is readable (placeholder passwords report why not)
	if err := requireReadable(p.keyAttrs.Password); err != nil {
		return err
	}
	original := p.keyAttrs.Password
	passwd := original.Bytes()
	if string(passwd) == store.DEFAULT_PASSWORD {
		secret := make([]byte, 32) // AES-256 key
		if _, err := p.tpm.RandomSource().Read(secret); err != nil {
			return err
		}
		pw, err := store.NewPassword(secret)
		secure.Wipe(secret)
		if err != nil {
			return err
		}
		// The generated secret only lives until it is sealed: the
		// attributes are re-pointed below, so release its enclave.
		defer pw.Clear()
		p.keyAttrs.Password = pw
	}
	secure.Wipe(passwd)
	if _, err := p.tpm.SealKey(p.keyAttrs, p.backend, false); err != nil {
		p.keyAttrs.Password = original
		return err
	}
	if p.keyAttrs.TPMPolicy == types.TPMPolicyPlatform {
		p.keyAttrs.Password = p
	} else {
		p.keyAttrs.Password = store.NewRequiredPassword()
	}
	return nil
}
