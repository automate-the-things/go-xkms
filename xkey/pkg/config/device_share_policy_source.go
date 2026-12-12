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
	"context"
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

// DeviceSharePolicySource is a connected go-xkms backend in remote mode: it
// serves its tenant's device-share policy as the statement it signed, the
// JSON of a DeviceSharePolicyStatement and its Ed25519 signature. The
// bytes are transport-neutral so a backend client implements it without
// importing this package.
type DeviceSharePolicySource interface {
	FetchDeviceSharePolicy(ctx context.Context) (payload, signature []byte, err error)
}

// RefreshDeviceSharePolicyCache fetches the backend's signed statement from
// src into the offline cache in configDir, for the backend the policy
// section anchors. Without an anchor it fetches nothing and returns nil.
// The statement is saved through SaveDeviceSharePolicyCache, so only one
// that verifies under the anchor's key, for its tenant, and is no older
// than the cached one replaces the cache; anything else is returned and the
// cache is left as it was. An unreachable backend (or a nil src) is
// ErrDeviceSharePolicyUnavailable, and the last verified statement stays in
// force for offline use.
func RefreshDeviceSharePolicyCache(ctx context.Context, p *PolicySection, configDir string, src DeviceSharePolicySource) error {
	key, tenant, ok, err := p.DeviceSharePolicyAnchor()
	if err != nil || !ok {
		return err
	}
	if src == nil {
		return fmt.Errorf("%w: no connected backend", ErrDeviceSharePolicyUnavailable)
	}
	payload, signature, err := src.FetchDeviceSharePolicy(ctx)
	if err != nil {
		return errors.Join(ErrDeviceSharePolicyUnavailable, err)
	}
	return SaveDeviceSharePolicyCache(DeviceSharePolicyCachePath(configDir),
		SignedDeviceSharePolicy{Payload: payload, Signature: signature}, key, tenant)
}
