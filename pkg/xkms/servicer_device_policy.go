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
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// deviceSharePolicyKeyID is the key ID of a tenant's device-share policy
// key in the tenant's view of the default backend. The node creates it on
// the tenant's first policy write and records it in the device registry
// (devicereg.PolicyKey); it has that one use, is never exported, and no
// caller creates, imports, unwraps, copies or reaches a key by the name
// (refuseReservedKey).
const deviceSharePolicyKeyID = devicepolicykey.KeyCN

// deviceSharePolicyMu serialises the provisioning of policy keys in this
// process; policy writes themselves race on the store's conditional put.
var deviceSharePolicyMu sync.Mutex

// errDeviceSharePolicyUnaudited refuses a policy write when no audit sink
// is wired to record its attempt and commit.
var errDeviceSharePolicyUnaudited = fmt.Errorf("%w: no audit sink for device-share policy writes", ErrNotConfigured)

// isDeviceSharePolicyKeyName reports whether name is the policy key's name.
func isDeviceSharePolicyKeyName(name string) bool {
	return devicepolicykey.IsKeyName(name)
}

// SetDeviceSharePolicy replaces the caller's tenant's device-share policy,
// gated on device:share, and returns the new signed statement: the tenant,
// the next serial, the issue time, the algorithm's name and the policy,
// signed with the tenant's policy key, provisioned and recorded on the first
// write and the only key a later write signs with. A write that lost a race
// to another is refused with devicereg.ErrPolicyConflict. Each write's
// attempt is audited before it commits. A commit audit that fails is retried
// on the tenant's next permitted write of a valid policy, before that write's
// key record, algorithm and key are checked, so also when one of them then
// refuses it. A write needs a configured audit sink.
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
	auditLogger := s.auditLogger
	if auditLogger == nil {
		return nil, errDeviceSharePolicyUnaudited
	}
	tenant := callerTenant(ctx)
	signed, err := reg.ReplacePolicy(ctx, tenant, func(prev uint64) (*devicereg.SignedPolicy, error) {
		// The key's record, the algorithm and the key are checked here, after
		// ReplacePolicy delivered the commit event of the write before, so
		// their refusal does not hold that event back.
		signer, err := s.permittedDeviceSharePolicySigner(ctx, reg, tenant)
		if err != nil {
			return nil, err
		}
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
			return nil, &ErrKeyOperation{Operation: "sign device-share policy", KeyID: deviceSharePolicyKeyID, Err: err}
		}
		return &devicereg.SignedPolicy{Statement: data, Signature: sig}, nil
	}, func(st *devicereg.Statement, statement []byte, phase string) ([]byte, error) {
		return json.Marshal(deviceSharePolicyEvent(ctx, st, statement, phase))
	}, func(ctx context.Context, data []byte) error {
		var event audit.Event
		if err := json.Unmarshal(data, &event); err != nil {
			return fmt.Errorf("decode device-share policy audit event: %w", err)
		}
		return audit.Emit(ctx, auditLogger, &event)
	})
	if err != nil {
		return nil, err
	}
	return &transport.SignedDeviceSharePolicy{Statement: signed.Statement, Signature: signed.Signature}, nil
}

// deviceSharePolicyEvent is the audit event of phase of the caller's write of
// st, whose signed bytes are statement. A commit event is stored with the
// policy, so it names this caller also when another delivers it.
func deviceSharePolicyEvent(ctx context.Context, st *devicereg.Statement, statement []byte, phase string) *audit.Event {
	digest := sha256.Sum256(statement)
	event := &audit.Event{
		Timestamp: time.Now(),
		TenantID:  st.Tenant,
		Action:    "set_device_share_policy",
		Resource:  auth.ResourceDevice,
		Outcome:   audit.OutcomeAllow,
		Details: map[string]string{
			"layer":         "service",
			"target_tenant": st.Tenant,
			"serial":        strconv.FormatUint(st.Serial, 10),
			"phase":         phase,
			"statement":     hex.EncodeToString(digest[:]),
		},
	}
	if identity := auth.GetIdentity(ctx); identity != nil {
		event.Subject = identity.Subject
	}
	return event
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
// of the tenant. The key is read from the committed policy: a tenant whose
// first policy has not committed answers devicereg.ErrPolicyNotFound.
func (s *XKMSService) DeviceSharePolicyKey(ctx context.Context) (*transport.DeviceSharePolicyKeyResponse, error) {
	if auth.GetIdentity(ctx) == nil {
		return nil, auth.ErrUnauthenticated
	}
	reg := s.devices.load()
	if reg == nil {
		return nil, ErrNotConfigured
	}
	der, err := reg.CurrentPolicyKey(ctx, callerTenant(ctx))
	if err != nil {
		return nil, err
	}
	return &transport.DeviceSharePolicyKeyResponse{Algorithm: devicereg.PolicyAlgorithmEd25519, PublicKey: der}, nil
}

// permittedDeviceSharePolicySigner returns the signer of tenant's policy key,
// provisioned and recorded now for a tenant without a record in reg. The
// algorithm policy is checked first, so no key is made for, or read under, an
// algorithm that is refused.
func (s *XKMSService) permittedDeviceSharePolicySigner(ctx context.Context, reg *devicereg.Registry, tenant string) (crypto.Signer, error) {
	provisioned, err := reg.ProvisionedPolicyKey(ctx, tenant)
	missing := errors.Is(err, devicereg.ErrPolicyKeyNotProvisioned)
	if err != nil && !missing {
		return nil, err
	}
	if err := s.permitAlgorithm(ctx, cryptoagility.UseSignedDocument, cryptoagility.Name(types.SigEd25519)); err != nil {
		return nil, err
	}
	if !missing {
		return s.recordedDeviceSharePolicySigner(ctx, provisioned)
	}
	// Only provisioning is serialised here: the read, signing and conditional
	// write of the policy are not, so of competing writes the store's
	// conditional put admits one and refuses the others.
	deviceSharePolicyMu.Lock()
	defer deviceSharePolicyMu.Unlock()
	return s.deviceSharePolicySigner(ctx, reg, tenant)
}

// deviceSharePolicySigner returns the signer of tenant's policy key: the key
// its provisioning record in reg names, or, for a tenant without a record, a
// key provisioned and recorded now. The caller holds deviceSharePolicyMu.
func (s *XKMSService) deviceSharePolicySigner(ctx context.Context, reg *devicereg.Registry, tenant string) (crypto.Signer, error) {
	rec, err := reg.ProvisionedPolicyKey(ctx, tenant)
	if errors.Is(err, devicereg.ErrPolicyKeyNotProvisioned) {
		return s.provisionDeviceSharePolicyKey(ctx, reg, tenant)
	}
	if err != nil {
		return nil, err
	}
	return s.recordedDeviceSharePolicySigner(ctx, rec)
}

// recordedDeviceSharePolicySigner returns the signer of the key rec names.
// It fails closed with devicereg.ErrPolicyKeyMismatch when that key is gone
// or its public key is not the one recorded; no other key is used.
func (s *XKMSService) recordedDeviceSharePolicySigner(ctx context.Context, rec *devicereg.PolicyKey) (crypto.Signer, error) {
	if !isDeviceSharePolicyKeyName(rec.KeyID) {
		return nil, fmt.Errorf("%w: the recorded key %q is not the reserved policy key", devicereg.ErrPolicyKeyMismatch, rec.KeyID)
	}
	b, _, err := s.resolveTenantBackendWithName(rec.Backend, scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	attrs, err := findKeyAttrs(ctx, b, rec.KeyID)
	if errors.Is(err, ErrKeyNotFound) {
		return nil, fmt.Errorf("%w: the recorded key %q of backend %q is gone", devicereg.ErrPolicyKeyMismatch, rec.KeyID, rec.Backend)
	}
	if err != nil {
		return nil, err
	}
	signer, der, err := deviceSharePolicySignerOf(ctx, b, attrs)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(der, rec.PublicKey) {
		return nil, fmt.Errorf("%w: key %q of backend %q is not the recorded key", devicereg.ErrPolicyKeyMismatch, rec.KeyID, rec.Backend)
	}
	return signer, nil
}

// provisionDeviceSharePolicyKey creates tenant's policy key in the tenant's
// view of the default backend, against a reserved slot of the tenant's key
// quota, and records it in reg. A key already under the name, which no
// record explains, is refused with devicereg.ErrPolicyKeyMismatch and never
// adopted. A key created but not recorded is deleted again, and only when
// the key read back is the very key this call created.
func (s *XKMSService) provisionDeviceSharePolicyKey(ctx context.Context, reg *devicereg.Registry, tenant string) (crypto.Signer, error) {
	b, backendName, err := s.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	_, err = findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	if err == nil {
		return nil, fmt.Errorf("%w: key %q of backend %q has no provisioning record", devicereg.ErrPolicyKeyMismatch, deviceSharePolicyKeyID, backendName)
	}
	if !errors.Is(err, ErrKeyNotFound) {
		return nil, err
	}
	done, err := s.reserveKey(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	attrs, err := buildKeyAttributes(&transport.GenerateKeyRequest{
		KeyID:     deviceSharePolicyKeyID,
		KeyType:   "signing",
		Algorithm: "ed25519",
	}, backendName, b.Type())
	if err != nil {
		return nil, err
	}
	attrs.Exportable = false
	// A key another process created first is refused here as taken, never
	// read back and used.
	created, err := generateKeyWithAttributes(ctx, b, backendName, attrs)
	if err != nil {
		return nil, err
	}
	// The key is read back through the tenant's view. A key the view does
	// not show is not provably the one created here, so nothing is deleted.
	stored, err := findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	if err != nil {
		return nil, err
	}
	signer, der, err := deviceSharePolicySignerOf(ctx, b, stored)
	if err != nil {
		return nil, err
	}
	// Only the object this attempt created is ever deleted: the key read
	// back must carry the public key the generation returned. Another
	// object under the name is refused and left in place.
	if !isCreatedKey(created, signer.Public()) {
		return nil, fmt.Errorf("%w: key %q of backend %q is not the key just created", devicereg.ErrPolicyKeyMismatch, deviceSharePolicyKeyID, backendName)
	}
	if err := reg.RecordPolicyKey(ctx, devicepolicykey.ProvisioningGrant(), tenant, &devicereg.PolicyKey{Backend: backendName, KeyID: deviceSharePolicyKeyID, PublicKey: der}); err != nil {
		if delErr := b.DeleteKey(ctx, stored); delErr != nil {
			return nil, errors.Join(err, &ErrKeyOperation{Operation: "delete unrecorded device-share policy key", KeyID: deviceSharePolicyKeyID, Err: delErr})
		}
		return nil, err
	}
	return signer, nil
}

// deviceSharePolicySignerOf returns the signer of the policy key attrs names
// in b and its public key, PKIX DER. A key that is not an Ed25519 key is
// refused, and so is an exportable key: the policy key is never exported.
func deviceSharePolicySignerOf(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.Signer, []byte, error) {
	if attrs.Exportable {
		return nil, nil, fmt.Errorf("%w: key %q is exportable", devicereg.ErrPolicyKeyMismatch, attrs.CN)
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, nil, &ErrKeyOperation{Operation: "read device-share policy key", KeyID: deviceSharePolicyKeyID, Err: err}
	}
	if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		return nil, nil, &ErrKeyOperation{Operation: "read device-share policy key", KeyID: deviceSharePolicyKeyID, Err: fmt.Errorf("%w: not an Ed25519 key", ErrUnsupportedKeyAlgorithm)}
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, nil, &ErrKeyOperation{Operation: "encode device-share policy key", KeyID: deviceSharePolicyKeyID, Err: err}
	}
	return signer, der, nil
}

// isCreatedKey reports whether pub is the public key of created, the key a
// generation returned. A generation that returned no public key proves
// nothing, so it reports false.
func isCreatedKey(created crypto.PrivateKey, pub crypto.PublicKey) bool {
	k, ok := created.(interface{ Public() crypto.PublicKey })
	if !ok || k.Public() == nil {
		return false
	}
	want, ok := k.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && want.Equal(pub)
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
