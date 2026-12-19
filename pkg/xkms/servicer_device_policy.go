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

package xkms

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// DeviceSharePolicyKeyID is the key ID of a tenant's device-share policy
// key in the tenant's view of the default backend. The node creates it on
// the tenant's first policy write; it has that one use, is never exported,
// and no caller reaches it by name (refuseReservedKey).
const DeviceSharePolicyKeyID = "xkms-device-share-policy"

// deviceSharePolicyKeyMu serialises the find-or-create of policy keys.
var deviceSharePolicyKeyMu sync.Mutex

// auditActionSetDeviceSharePolicy is the audit action of a policy write.
const auditActionSetDeviceSharePolicy = "set_device_share_policy"

// isDeviceSharePolicyKeyName reports whether name is the policy key's name.
func isDeviceSharePolicyKeyName(name string) bool {
	return strings.EqualFold(name, DeviceSharePolicyKeyID)
}

// SetDeviceSharePolicy replaces the caller's tenant's device-share policy,
// gated on device:share, and returns the new signed statement: the tenant,
// the next serial, the issue time, the algorithm's name and the policy,
// signed with the tenant's policy key, created on the first write. A write
// that lost a race to another is refused with devicereg.ErrPolicyConflict.
// Each write is audited.
func (s *XKMSService) SetDeviceSharePolicy(ctx context.Context, req *transport.SetDeviceSharePolicyRequest) (*transport.SignedDeviceSharePolicy, error) {
	if req == nil {
		return nil, ErrNilConfig
	}
	policy, err := policyFromTransport(&req.Policy).Normalize()
	if err != nil {
		return nil, err
	}
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionShare)
	if err != nil {
		return nil, err
	}
	tenant := callerTenant(ctx)
	signer, err := s.deviceSharePolicySigner(ctx, true)
	if err != nil {
		return nil, err
	}
	signed, err := reg.ReplacePolicy(ctx, tenant, func(prev uint64) (*devicereg.SignedPolicy, error) {
		st := &devicereg.Statement{
			Tenant:    tenant,
			Serial:    prev + 1,
			IssuedAt:  time.Now().UTC(),
			Algorithm: devicereg.PolicyAlgorithmEd25519,
			Policy:    *policy,
		}
		data, err := st.Encode()
		if err != nil {
			return nil, err
		}
		sig, err := signer.Sign(rand.Reader, data, crypto.Hash(0))
		if err != nil {
			return nil, &ErrKeyOperation{Operation: "sign device-share policy", KeyID: DeviceSharePolicyKeyID, Err: err}
		}
		return &devicereg.SignedPolicy{Statement: data, Signature: sig}, nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.auditDeviceSharePolicyWrite(ctx, tenant, signed); err != nil {
		return nil, err
	}
	return &transport.SignedDeviceSharePolicy{Statement: signed.Statement, Signature: signed.Signature}, nil
}

// FetchDeviceSharePolicy returns the caller's tenant's current signed
// device-share policy, the exact bytes signed, to any authenticated identity
// of the tenant; another tenant's caller reads its own tenant's only. A
// tenant with no policy answers devicereg.ErrPolicyNotFound.
func (s *XKMSService) FetchDeviceSharePolicy(ctx context.Context) (*transport.SignedDeviceSharePolicy, error) {
	if auth.GetIdentity(ctx) == nil {
		return nil, auth.ErrUnauthenticated
	}
	reg := s.devices.load()
	if reg == nil {
		return nil, ErrNotConfigured
	}
	signed, err := reg.CurrentPolicy(ctx, callerTenant(ctx))
	if err != nil {
		return nil, err
	}
	return &transport.SignedDeviceSharePolicy{Statement: signed.Statement, Signature: signed.Signature}, nil
}

// DeviceSharePolicyKey returns the public key of the caller's tenant's
// device-share policy key, which a host pins, to any authenticated identity
// of the tenant. A tenant that never wrote a policy has no key and answers
// devicereg.ErrPolicyNotFound.
func (s *XKMSService) DeviceSharePolicyKey(ctx context.Context) (*transport.DeviceSharePolicyKeyResponse, error) {
	if auth.GetIdentity(ctx) == nil {
		return nil, auth.ErrUnauthenticated
	}
	signer, err := s.deviceSharePolicySigner(ctx, false)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "encode device-share policy key", KeyID: DeviceSharePolicyKeyID, Err: err}
	}
	return &transport.DeviceSharePolicyKeyResponse{Algorithm: devicereg.PolicyAlgorithmEd25519, PublicKey: der}, nil
}

// deviceSharePolicySigner returns the signer of the caller's tenant's policy
// key in the tenant's view of the default backend. When the tenant has none,
// create makes it, an Ed25519 signing key that is not exportable; without
// create the answer is devicereg.ErrPolicyNotFound. A key under the name
// that is not an Ed25519 key is refused.
func (s *XKMSService) deviceSharePolicySigner(ctx context.Context, create bool) (crypto.Signer, error) {
	b, backendName, err := s.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	if create {
		// One find-or-create at a time in this process; a second process that
		// creates the key first is met by the backend's refusal of a taken
		// name (createDeviceSharePolicyKey).
		deviceSharePolicyKeyMu.Lock()
		defer deviceSharePolicyKeyMu.Unlock()
	}
	attrs, err := findKeyAttrs(ctx, b, DeviceSharePolicyKeyID)
	if errors.Is(err, ErrKeyNotFound) {
		if !create {
			return nil, devicereg.ErrPolicyNotFound
		}
		attrs, err = s.createDeviceSharePolicyKey(ctx, b, backendName)
	}
	if err != nil {
		return nil, err
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "read device-share policy key", KeyID: DeviceSharePolicyKeyID, Err: err}
	}
	if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		return nil, &ErrKeyOperation{Operation: "read device-share policy key", KeyID: DeviceSharePolicyKeyID, Err: fmt.Errorf("%w: not an Ed25519 key", ErrUnsupportedKeyAlgorithm)}
	}
	return signer, nil
}

// createDeviceSharePolicyKey creates the policy key in b and returns its
// attributes. A concurrent first write that created it first wins: its key
// is read back and used.
func (s *XKMSService) createDeviceSharePolicyKey(ctx context.Context, b Backend, backendName string) (*types.KeyAttributes, error) {
	attrs, err := buildKeyAttributes(&transport.GenerateKeyRequest{
		KeyID:     DeviceSharePolicyKeyID,
		KeyType:   "signing",
		Algorithm: "ed25519",
	}, backendName, b.Type())
	if err != nil {
		return nil, err
	}
	attrs.Exportable = false
	if _, err := generateKeyWithAttributes(ctx, b, backendName, attrs); err != nil {
		var exists *KeyExistsError
		if !errors.As(err, &exists) {
			return nil, err
		}
	}
	return findKeyAttrs(ctx, b, DeviceSharePolicyKeyID)
}

// auditDeviceSharePolicyWrite records a policy write of tenant on the audit
// chain, with the serial written.
func (s *XKMSService) auditDeviceSharePolicyWrite(ctx context.Context, tenant string, signed *devicereg.SignedPolicy) error {
	st, err := devicereg.DecodeStatement(signed.Statement)
	if err != nil {
		return err
	}
	event := &audit.Event{
		Timestamp: time.Now(),
		Action:    auditActionSetDeviceSharePolicy,
		Resource:  auth.ResourceDevice,
		Outcome:   audit.OutcomeAllow,
		Details: map[string]string{
			"layer":         "service",
			"target_tenant": tenant,
			"serial":        strconv.FormatUint(st.Serial, 10),
		},
	}
	if identity := auth.GetIdentity(ctx); identity != nil {
		event.Subject = identity.Subject
	}
	return audit.Emit(ctx, s.auditLogger, event)
}

// policyFromTransport converts a transport policy to the registry's.
func policyFromTransport(p *transport.DeviceSharePolicy) *devicereg.Policy {
	return &devicereg.Policy{
		AllowUnverifiedPhone:    p.AllowUnverifiedPhone,
		Applications:            p.Applications,
		PinnedDigests:           p.PinnedDigests,
		AllowUnpinnedSignatures: p.AllowUnpinnedSignatures,
		AllowSecretExport:       p.AllowSecretExport,
	}
}
