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
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
)

// DeviceSharePolicyAnchor returns the backend key and tenant the policy
// section names for the backend's device-share policy. ok is false when the
// section names neither, and then no backend policy governs the host. Naming
// only one of the two, or a key that is not standard base64 of an Ed25519
// public key, is ErrDeviceSharePolicyAnchorInvalid.
func (p *PolicySection) DeviceSharePolicyAnchor() (key ed25519.PublicKey, tenant string, ok bool, err error) {
	if p == nil || (p.DeviceSharePolicyKey == "" && p.DeviceSharePolicyTenant == "") {
		return nil, "", false, nil
	}
	if p.DeviceSharePolicyKey == "" || p.DeviceSharePolicyTenant == "" {
		return nil, "", false, fmt.Errorf("%w: device_share_policy_key and device_share_policy_tenant are set together",
			ErrDeviceSharePolicyAnchorInvalid)
	}
	raw, err := base64.StdEncoding.DecodeString(p.DeviceSharePolicyKey)
	if err != nil {
		return nil, "", false, errors.Join(ErrDeviceSharePolicyAnchorInvalid, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, "", false, fmt.Errorf("%w: device_share_policy_key is %d bytes, want %d",
			ErrDeviceSharePolicyAnchorInvalid, len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), p.DeviceSharePolicyTenant, true, nil
}

// ResolveBackendDeviceSharePolicy returns the backend device-share policy
// that caps this host's pairing and phone-sync answers (DeviceSharePolicy's
// Cap methods). It is nil when the policy section names no backend.
// Otherwise it is the statement cached in configDir
// (DeviceSharePolicyCachePath) once it verifies under the section's key
// for the section's tenant. A cache that is missing, unreadable or does not
// verify is ErrDeviceSharePolicyUnavailable, joined with the cause: the
// host refuses rather than drop the cap the SO configured.
//
// The anchor is read from the section whether or not it is sealed. The
// backend policy can only tighten the host's answers, so an unverified
// anchor can never widen them.
func ResolveBackendDeviceSharePolicy(p *PolicySection, configDir string) (*DeviceSharePolicy, error) {
	key, tenant, ok, err := p.DeviceSharePolicyAnchor()
	if err != nil || !ok {
		return nil, err
	}
	stmt, err := LoadDeviceSharePolicyCache(DeviceSharePolicyCachePath(configDir), key, tenant)
	if err != nil {
		return nil, errors.Join(ErrDeviceSharePolicyUnavailable, err)
	}
	return &stmt.Policy, nil
}
