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
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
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
// is wired: a policy is published only once its write is on the audit chain.
var errDeviceSharePolicyUnaudited = fmt.Errorf("%w: no audit sink for device-share policy writes", ErrNotConfigured)

// auditActionSetDeviceSharePolicy is the audit action of a policy write.
const auditActionSetDeviceSharePolicy = "set_device_share_policy"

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
// attempt is audited before it commits and its commit after; without an
// audit sink it is refused.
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
	if s.auditLogger == nil {
		return nil, errDeviceSharePolicyUnaudited
	}
	tenant := callerTenant(ctx)
	// Only provisioning is serialised here: the read, signing and
	// conditional write of the policy are not, so of competing writes the
	// store's conditional put admits one and refuses the others.
	deviceSharePolicyMu.Lock()
	signer, err := s.deviceSharePolicySigner(ctx, reg, tenant)
	deviceSharePolicyMu.Unlock()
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
			return nil, &ErrKeyOperation{Operation: "sign device-share policy", KeyID: deviceSharePolicyKeyID, Err: err}
		}
		// The attempt is audited before it commits: a write the audit chain
		// did not take is not published, and the old policy stays.
		if err := s.auditDeviceSharePolicyWrite(ctx, tenant, st.Serial, data, deviceSharePolicyPhaseAttempt); err != nil {
			return nil, err
		}
		return &devicereg.SignedPolicy{Statement: data, Signature: sig}, nil
	})
	if err != nil {
		return nil, err
	}
	// Only a committed write is recorded as one, tied to the statement
	// that won by its digest.
	if err := s.auditDeviceSharePolicyWrite(ctx, tenant, 0, signed.Statement, deviceSharePolicyPhaseCommit); err != nil {
		return nil, fmt.Errorf("device-share policy committed, its audit failed: %w", err)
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

// provisionDeviceSharePolicyKey provisions tenant's policy key in the
// tenant's view of the default backend and records it in reg. It first
// claims the provisioning in reg (devicereg.Registry.ClaimPolicyKey), so of
// attempts on several nodes only one creates a key; another attempt's live
// claim answers devicereg.ErrPolicyConflict. Under the claim, a key already
// under the reserved name, left by an interrupted earlier attempt, is
// adopted; otherwise one is created. No key is ever deleted here, and a
// claim not followed by a record is released.
func (s *XKMSService) provisionDeviceSharePolicyKey(ctx context.Context, reg *devicereg.Registry, tenant string) (_ crypto.Signer, retErr error) {
	b, backendName, err := s.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	grant := devicepolicykey.ProvisioningGrant()
	claim, err := reg.ClaimPolicyKey(ctx, grant, tenant, backendName, deviceSharePolicyKeyID)
	if err != nil {
		return nil, err
	}
	recorded := false
	defer func() {
		if recorded {
			return
		}
		if relErr := reg.ReleasePolicyKeyClaim(ctx, grant, tenant, claim); relErr != nil {
			retErr = errors.Join(retErr, relErr)
		}
	}()
	var signer crypto.Signer
	var der []byte
	stored, err := findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	switch {
	case err == nil:
		// Under the claim, a key under the reserved name is one an earlier
		// attempt created and did not record: no caller can create a key by
		// that name. It is adopted, and still refused when exportable or not
		// an Ed25519 key.
		signer, der, err = deviceSharePolicySignerOf(ctx, b, stored)
		if err != nil {
			return nil, err
		}
	case errors.Is(err, ErrKeyNotFound):
		signer, der, err = s.createDeviceSharePolicyKey(ctx, b, backendName)
		if err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	// A key that is not recorded is never deleted: the next attempt adopts
	// it, so an interrupted first write does not block later ones.
	if err := reg.RecordPolicyKey(ctx, grant, tenant, claim, &devicereg.PolicyKey{Backend: backendName, KeyID: deviceSharePolicyKeyID, PublicKey: der}); err != nil {
		return nil, err
	}
	recorded = true
	return signer, nil
}

// createDeviceSharePolicyKey creates the policy key in b, the tenant's view
// of backendName, against a reserved slot of the tenant's key quota, and
// returns its signer and public key, PKIX DER, read back through the view.
// A key read back that is not the one the generation returned is refused
// with devicereg.ErrPolicyKeyMismatch.
func (s *XKMSService) createDeviceSharePolicyKey(ctx context.Context, b Backend, backendName string) (crypto.Signer, []byte, error) {
	done, err := s.reserveKey(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer done()
	attrs, err := buildKeyAttributes(&transport.GenerateKeyRequest{
		KeyID:     deviceSharePolicyKeyID,
		KeyType:   "signing",
		Algorithm: "ed25519",
	}, backendName, b.Type())
	if err != nil {
		return nil, nil, err
	}
	attrs.Exportable = false
	created, err := generateKeyWithAttributes(ctx, b, backendName, attrs)
	if err != nil {
		return nil, nil, err
	}
	stored, err := findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	if err != nil {
		return nil, nil, err
	}
	signer, der, err := deviceSharePolicySignerOf(ctx, b, stored)
	if err != nil {
		return nil, nil, err
	}
	if !isCreatedKey(created, signer.Public()) {
		return nil, nil, fmt.Errorf("%w: key %q of backend %q is not the key just created", devicereg.ErrPolicyKeyMismatch, deviceSharePolicyKeyID, backendName)
	}
	return signer, der, nil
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

// The phases of a policy write on the audit chain: the attempt, recorded
// before the conditional write, and the commit, recorded once it won.
const (
	deviceSharePolicyPhaseAttempt = "attempt"
	deviceSharePolicyPhaseCommit  = "commit"
)

// auditDeviceSharePolicyWrite records phase of a policy write of tenant on
// the audit chain, with the serial and the SHA-256 digest of statement, the
// bytes signed. A serial of 0 is read from statement.
func (s *XKMSService) auditDeviceSharePolicyWrite(ctx context.Context, tenant string, serial uint64, statement []byte, phase string) error {
	if s.auditLogger == nil {
		return errDeviceSharePolicyUnaudited
	}
	if serial == 0 {
		st, err := devicereg.DecodeStatement(statement)
		if err != nil {
			return err
		}
		serial = st.Serial
	}
	digest := sha256.Sum256(statement)
	event := &audit.Event{
		Timestamp: time.Now(),
		Action:    auditActionSetDeviceSharePolicy,
		Resource:  auth.ResourceDevice,
		Outcome:   audit.OutcomeAllow,
		Details: map[string]string{
			"layer":         "service",
			"target_tenant": tenant,
			"serial":        strconv.FormatUint(serial, 10),
			"phase":         phase,
			"statement":     hex.EncodeToString(digest[:]),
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
