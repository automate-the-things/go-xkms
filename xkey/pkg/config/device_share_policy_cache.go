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

package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// deviceSharePolicyCacheFile is the file, in the config directory, that holds
// the backend's device-share policy for offline use.
const deviceSharePolicyCacheFile = "device-share-policy.json"

// DeviceSharePolicyStatement is the backend's device-share policy as the
// backend signs it: the policy, the tenant it governs and when it was issued.
type DeviceSharePolicyStatement struct {
	Tenant   string            `json:"tenant"`
	IssuedAt time.Time         `json:"issued_at"`
	Policy   DeviceSharePolicy `json:"policy"`
}

// SignedDeviceSharePolicy is a DeviceSharePolicyStatement as the host caches
// it: the statement's JSON exactly as the backend signed it, and the
// backend's Ed25519 signature over those bytes. Keeping the signed bytes,
// not a re-encoding, lets the host verify the cache offline with nothing but
// the backend's public key.
type SignedDeviceSharePolicy struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// DeviceSharePolicyCachePath returns the path of the cached backend
// device-share policy in configDir.
func DeviceSharePolicyCachePath(configDir string) string {
	return filepath.Join(configDir, deviceSharePolicyCacheFile)
}

// Verify checks that the backend's key signed s and that s states a policy
// for tenant, and returns the statement. A wrong or missing signature or key
// is ErrDeviceSharePolicySignature; a statement that does not parse, names
// another tenant or carries no issue time is ErrDeviceSharePolicyCacheInvalid.
func (s SignedDeviceSharePolicy) Verify(backendKey ed25519.PublicKey, tenant string) (DeviceSharePolicyStatement, error) {
	if len(backendKey) != ed25519.PublicKeySize {
		return DeviceSharePolicyStatement{}, fmt.Errorf("%w: backend key is %d bytes, want %d",
			ErrDeviceSharePolicySignature, len(backendKey), ed25519.PublicKeySize)
	}
	if !ed25519.Verify(backendKey, s.Payload, s.Signature) {
		return DeviceSharePolicyStatement{}, ErrDeviceSharePolicySignature
	}

	var stmt DeviceSharePolicyStatement
	dec := json.NewDecoder(bytes.NewReader(s.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stmt); err != nil {
		return DeviceSharePolicyStatement{}, errors.Join(ErrDeviceSharePolicyCacheInvalid, err)
	}
	switch {
	case tenant == "":
		return DeviceSharePolicyStatement{}, fmt.Errorf("%w: no tenant to check the statement against",
			ErrDeviceSharePolicyCacheInvalid)
	case stmt.Tenant != tenant:
		return DeviceSharePolicyStatement{}, fmt.Errorf("%w: statement is for tenant %q, not %q",
			ErrDeviceSharePolicyCacheInvalid, stmt.Tenant, tenant)
	case stmt.IssuedAt.IsZero():
		return DeviceSharePolicyStatement{}, fmt.Errorf("%w: statement has no issue time",
			ErrDeviceSharePolicyCacheInvalid)
	}
	return stmt, nil
}

// SaveDeviceSharePolicyCache writes signed to path for offline use, once it
// verifies against backendKey for tenant. It never replaces a cached
// statement that still verifies and was issued later (ErrDeviceSharePolicyRollback),
// so an older, possibly looser, policy cannot displace a newer one; a cache
// that no longer verifies (a rotated backend key, a corrupt file) is
// replaced. Nothing is written when the statement is refused.
func SaveDeviceSharePolicyCache(path string, signed SignedDeviceSharePolicy, backendKey ed25519.PublicKey, tenant string) error {
	stmt, err := signed.Verify(backendKey, tenant)
	if err != nil {
		return err
	}
	if cached, err := LoadDeviceSharePolicyCache(path, backendKey, tenant); err == nil &&
		cached.IssuedAt.After(stmt.IssuedAt) {
		return fmt.Errorf("%w: cached statement issued %s, this one %s", ErrDeviceSharePolicyRollback,
			cached.IssuedAt.UTC().Format(time.RFC3339), stmt.IssuedAt.UTC().Format(time.RFC3339))
	}

	data, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return errors.Join(ErrConfigSaveFailed, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return errors.Join(ErrConfigSaveFailed, err)
	}
	if err := fsutil.WriteFileAtomic(path, data, 0600); err != nil {
		return errors.Join(ErrConfigSaveFailed, err)
	}
	return nil
}

// LoadDeviceSharePolicyCache reads the cached backend device-share policy at
// path and returns its statement once it verifies against backendKey for
// tenant. A missing cache is ErrDeviceSharePolicyCacheMissing (and
// os.ErrNotExist); otherwise the errors are Verify's.
func LoadDeviceSharePolicyCache(path string, backendKey ed25519.PublicKey, tenant string) (DeviceSharePolicyStatement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DeviceSharePolicyStatement{}, errors.Join(ErrDeviceSharePolicyCacheMissing, err)
		}
		return DeviceSharePolicyStatement{}, errors.Join(ErrConfigLoadFailed, err)
	}

	var signed SignedDeviceSharePolicy
	if err := json.Unmarshal(data, &signed); err != nil {
		return DeviceSharePolicyStatement{}, errors.Join(ErrDeviceSharePolicyCacheInvalid, err)
	}
	return signed.Verify(backendKey, tenant)
}
