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

package devicereg

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// PolicyAlgorithmEd25519 is the signature algorithm of a device-share policy
// statement, named as crypto-agility names it (types.SigEd25519). It is the
// default and, today, the only algorithm a statement may name.
const PolicyAlgorithmEd25519 = string(types.SigEd25519)

const (
	// policyEntityType is the qrdb entity type of a stored policy.
	policyEntityType = "device_share_policies"

	// policyFeature is the scope feature a policy's key is prefixed with.
	policyFeature = "device-share-policy"

	// policyRecordName is the one record name of a tenant's policy.
	policyRecordName = "current"

	// policyKeyEntityType is the qrdb entity type of a policy key's
	// provisioning record.
	policyKeyEntityType = "device_share_policy_keys"

	// policyKeyRecordName is the one record name of a tenant's policy key
	// provisioning record.
	policyKeyRecordName = "key"

	// maxPolicyEntries bounds the applications and the pinned digests of a
	// policy, each.
	maxPolicyEntries = 256

	// maxApplicationLen bounds one application identifier.
	maxApplicationLen = 255

	// pinnedDigestLen is the length of a pinned digest: lowercase hex of a
	// SHA-256 digest.
	pinnedDigestLen = 64
)

// Policy is a tenant's device-share policy: what a host allows a phone that
// shares one of the tenant's paired devices.
type Policy struct {
	// AllowUnverifiedPhone allows a phone whose attestation cannot be
	// verified to pair.
	AllowUnverifiedPhone bool `json:"allow_unverified_phone"`
	// Applications are the application identifiers accepted, in ascending
	// order, each once.
	Applications []string `json:"applications"`
	// PinnedDigests are the pinned application signing digests accepted:
	// lowercase hex SHA-256, in ascending order, each once.
	PinnedDigests []string `json:"pinned_digests"`
	// AllowUnpinnedSignatures accepts an application signature whose digest
	// is not pinned.
	AllowUnpinnedSignatures bool `json:"allow_unpinned_signatures"`
	// AllowSecretExport allows a secret to be exported to a phone.
	AllowSecretExport bool `json:"allow_secret_export"`
}

// Normalize validates p and returns a copy with its lists sorted. It refuses
// an empty or overlong application, a digest that is not lowercase hex
// SHA-256, a duplicate entry and more than maxPolicyEntries of either list.
func (p *Policy) Normalize() (*Policy, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: no policy", ErrInvalidPolicy)
	}
	out := *p
	out.Applications = slices.Clone(p.Applications)
	out.PinnedDigests = slices.Clone(p.PinnedDigests)
	if out.Applications == nil {
		out.Applications = []string{}
	}
	if out.PinnedDigests == nil {
		out.PinnedDigests = []string{}
	}
	if len(out.Applications) > maxPolicyEntries || len(out.PinnedDigests) > maxPolicyEntries {
		return nil, fmt.Errorf("%w: more than %d applications or pinned digests", ErrInvalidPolicy, maxPolicyEntries)
	}
	for _, app := range out.Applications {
		if app == "" || len(app) > maxApplicationLen {
			return nil, fmt.Errorf("%w: application %q is empty or longer than %d bytes", ErrInvalidPolicy, app, maxApplicationLen)
		}
	}
	for _, digest := range out.PinnedDigests {
		if !isLowerHex(digest, pinnedDigestLen) {
			return nil, fmt.Errorf("%w: pinned digest %q is not lowercase hex SHA-256", ErrInvalidPolicy, digest)
		}
	}
	slices.Sort(out.Applications)
	slices.Sort(out.PinnedDigests)
	if len(slices.Compact(slices.Clone(out.Applications))) != len(out.Applications) ||
		len(slices.Compact(slices.Clone(out.PinnedDigests))) != len(out.PinnedDigests) {
		return nil, fmt.Errorf("%w: a duplicate application or pinned digest", ErrInvalidPolicy)
	}
	return &out, nil
}

// isLowerHex reports whether s is n lowercase hex digits.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Statement is what a policy signature covers: the tenant, a serial that
// only rises, the issue time, the signature algorithm's name and the policy.
type Statement struct {
	Tenant    string    `json:"tenant"`
	Serial    uint64    `json:"serial"`
	IssuedAt  time.Time `json:"issued_at"`
	Algorithm string    `json:"algorithm"`
	Policy    Policy    `json:"policy"`
}

// Encode returns the bytes a signature over st covers.
func (st *Statement) Encode() ([]byte, error) {
	if st == nil || st.Tenant == "" || st.Serial == 0 || st.IssuedAt.IsZero() || st.Algorithm == "" {
		return nil, fmt.Errorf("%w: a statement needs a tenant, a serial, an issue time and an algorithm", ErrInvalidPolicy)
	}
	return json.Marshal(st)
}

// DecodeStatement parses the signed bytes of a statement: one JSON value
// and nothing after it. Unknown fields, trailing data, a missing or null
// policy and a policy that does not validate (Policy.Normalize) are refused.
func DecodeStatement(data []byte) (*Statement, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var wire struct {
		Tenant    string    `json:"tenant"`
		Serial    uint64    `json:"serial"`
		IssuedAt  time.Time `json:"issued_at"`
		Algorithm string    `json:"algorithm"`
		Policy    *Policy   `json:"policy"`
	}
	if err := dec.Decode(&wire); err != nil {
		return nil, fmt.Errorf("%w: statement: %v", ErrInvalidPolicy, err)
	}
	// Exactly one value: anything after it but white space, a stray closing
	// delimiter included, is refused.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: statement: trailing data", ErrInvalidPolicy)
	}
	if wire.Tenant == "" || wire.Serial == 0 || wire.IssuedAt.IsZero() || wire.Algorithm == "" {
		return nil, fmt.Errorf("%w: statement: missing tenant, serial, issue time or algorithm", ErrInvalidPolicy)
	}
	if wire.Policy == nil {
		return nil, fmt.Errorf("%w: statement: missing or null policy", ErrInvalidPolicy)
	}
	policy, err := wire.Policy.Normalize()
	if err != nil {
		return nil, fmt.Errorf("statement: %w", err)
	}
	return &Statement{
		Tenant:    wire.Tenant,
		Serial:    wire.Serial,
		IssuedAt:  wire.IssuedAt,
		Algorithm: wire.Algorithm,
		Policy:    *policy,
	}, nil
}

// SignedPolicy is a policy statement as served: the exact bytes signed and
// the signature over them.
type SignedPolicy struct {
	// Statement is the exact bytes the signature covers (Statement.Encode).
	Statement []byte `json:"statement"`
	// Signature is the signature over Statement under the algorithm the
	// statement names.
	Signature []byte `json:"signature"`
}

// VerifyPolicy checks signed with the tenant's pinned policy key pub and
// returns its statement. It refuses a signature that does not verify, an
// algorithm outside allowed, the verifier's allowed set for signed documents
// (cryptoagility.UseSignedDocument; nil is the default set, Ed25519 alone),
// even when the signature would verify, an algorithm other than
// PolicyAlgorithmEd25519 or a key that is not an Ed25519 key, a statement of
// another tenant, and a serial lower than minSerial, the highest serial the
// host has accepted (ErrPolicyRollback).
func VerifyPolicy(pub crypto.PublicKey, signed *SignedPolicy, tenant string, minSerial uint64, allowed cryptoagility.Set) (*Statement, error) {
	if signed == nil || len(signed.Statement) == 0 || len(signed.Signature) == 0 {
		return nil, fmt.Errorf("%w: no signed statement", ErrPolicySignature)
	}
	st, err := DecodeStatement(signed.Statement)
	if err != nil {
		return nil, err
	}
	if allowed == nil {
		allowed = cryptoagility.NewSet(cryptoagility.Name(PolicyAlgorithmEd25519))
	}
	if _, ok := allowed[cryptoagility.Name(st.Algorithm)]; !ok {
		return nil, fmt.Errorf("%w: algorithm %q is outside the verifier's allowed set", ErrPolicySignature, st.Algorithm)
	}
	if st.Algorithm != PolicyAlgorithmEd25519 {
		return nil, fmt.Errorf("%w: algorithm %q", ErrPolicySignature, st.Algorithm)
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: the pinned key is not an Ed25519 key", ErrPolicySignature)
	}
	if !ed25519.Verify(key, signed.Statement, signed.Signature) {
		return nil, fmt.Errorf("%w: signature does not verify", ErrPolicySignature)
	}
	if st.Tenant != tenant {
		return nil, fmt.Errorf("%w: statement of tenant %q, want %q", ErrPolicySignature, st.Tenant, tenant)
	}
	if st.Serial < minSerial {
		return nil, fmt.Errorf("%w: serial %d below %d", ErrPolicyRollback, st.Serial, minSerial)
	}
	return st, nil
}

// policyEntity is a SignedPolicy as the qrdb DAO stores it, with the
// public key it was signed under (PKIX DER), the pin a host is handed.
type policyEntity struct {
	ID        uint64       `json:"id"`
	Key       string       `json:"key"`
	Serial    uint64       `json:"serial"`
	Signed    SignedPolicy `json:"signed"`
	PublicKey []byte       `json:"public_key"`
}

// PolicyKey is a tenant's policy key provisioning record: the key the node
// provisioned to sign the tenant's policies. Policy writes are signed with
// this key only.
type PolicyKey struct {
	// Backend is the name of the backend the key was created in.
	Backend string `json:"backend"`
	// KeyID is the key's ID in the tenant's view of Backend.
	KeyID string `json:"key_id"`
	// PublicKey is the key's public key, PKIX DER.
	PublicKey []byte `json:"public_key"`
}

// ed25519Key parses k's public key, which must be an Ed25519 key.
func (k *PolicyKey) ed25519Key() (ed25519.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(k.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: policy key: %v", ErrInvalidPolicy, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: policy key is not an Ed25519 key", ErrInvalidPolicy)
	}
	return pub, nil
}

// policyKeyEntity is a PolicyKey as the qrdb DAO stores it.
type policyKeyEntity struct {
	ID     uint64    `json:"id"`
	Key    string    `json:"key"`
	Record PolicyKey `json:"record"`
	// Claim, when set, makes the entity a pending provisioning claim and
	// not yet a record: the token of the provisioning attempt that holds
	// it (ClaimPolicyKey). Record then names the backend and key ID only.
	Claim string `json:"claim,omitempty"`
	// ClaimedAt is when the claim was taken; a claim older than
	// policyKeyClaimTTL may be taken over.
	ClaimedAt time.Time `json:"claimed_at,omitempty"`
}

// EntityID implements the qrdb entity interface.
func (e *policyKeyEntity) EntityID() uint64 { return e.ID }

// SetEntityID implements the qrdb entity interface.
func (e *policyKeyEntity) SetEntityID(id uint64) { e.ID = id }

// policyKeyRecordKey is the natural key of tenant's policy key record.
func policyKeyRecordKey(tenant string) (string, error) {
	prefix, err := tenantPrefix(tenant)
	if err != nil {
		return "", err
	}
	return prefix + policyFeature + "/" + policyKeyRecordName, nil
}

// RecordPolicyKey records key as tenant's provisioned policy key. Only the
// service's provisioning path records one: a call without its grant is
// refused with ErrInvalidPolicy. The record is written once: a tenant
// that has one is refused with ErrPolicyConflict and the record is
// unchanged. With claim, the token ClaimPolicyKey returned, the record
// replaces that pending claim and is refused with ErrPolicyConflict when
// the claim is not this attempt's (taken over) or names another backend or
// key ID; without one it is written only where there is no entity at all.
// A record without a backend, whose key ID is not the reserved
// policy key name, or whose public key is not an Ed25519 key, is refused
// with ErrInvalidPolicy.
func (r *Registry) RecordPolicyKey(ctx context.Context, grant devicepolicykey.Grant, tenant, claim string, key *PolicyKey) error {
	if !grant.Granted() {
		return fmt.Errorf("%w: only the service's provisioning path records a policy key", ErrInvalidPolicy)
	}
	natural, err := policyKeyRecordKey(tenant)
	if err != nil {
		return err
	}
	if key == nil || key.Backend == "" || !devicepolicykey.IsKeyName(key.KeyID) {
		return fmt.Errorf("%w: a policy key record needs a backend and the reserved policy key name", ErrInvalidPolicy)
	}
	if _, err := key.ed25519Key(); err != nil {
		return err
	}
	next := &policyKeyEntity{
		Key:    natural,
		Record: PolicyKey{Backend: key.Backend, KeyID: key.KeyID, PublicKey: bytes.Clone(key.PublicKey)},
	}
	var won bool
	if claim == "" {
		won, err = r.policyKeys.SaveIfAbsent(ctx, next)
	} else {
		stored, gerr := r.policyKeys.GetByNaturalKey(ctx, natural)
		if qrdbsdk.IsDAONotFound(gerr) {
			return fmt.Errorf("%w: the provisioning claim is gone", ErrPolicyConflict)
		}
		if gerr != nil {
			return &StoreError{Op: "get policy key", Err: gerr}
		}
		if stored.Claim != claim || stored.Record.Backend != key.Backend || stored.Record.KeyID != key.KeyID {
			return fmt.Errorf("%w: the provisioning claim is not this attempt's", ErrPolicyConflict)
		}
		next.ID = stored.ID
		won, err = r.policyKeys.CompareAndSwap(ctx, stored, next)
	}
	if err != nil {
		return &StoreError{Op: "record policy key", Err: err}
	}
	if !won {
		return ErrPolicyConflict
	}
	return nil
}

// policyKeyClaimTTL is how long a provisioning claim holds off other
// attempts: a claim older than this is taken to be abandoned (its holder
// crashed or stalled) and may be taken over.
const policyKeyClaimTTL = 2 * time.Minute

// ClaimPolicyKey claims the provisioning of tenant's policy key, to be
// created under keyID in backend, before any key is created, so that of
// attempts on several nodes only one creates a key: a backend such as
// PKCS#11 keeps two objects under one label. It returns the claim's token,
// which RecordPolicyKey and ReleasePolicyKeyClaim take. Only the service's
// provisioning path claims (ErrInvalidPolicy without its grant). A tenant
// with a record, or whose claim another attempt took less than
// policyKeyClaimTTL ago, is refused with ErrPolicyConflict; an older or
// released claim is taken over.
func (r *Registry) ClaimPolicyKey(ctx context.Context, grant devicepolicykey.Grant, tenant, backend, keyID string) (string, error) {
	if !grant.Granted() {
		return "", fmt.Errorf("%w: only the service's provisioning path claims a policy key", ErrInvalidPolicy)
	}
	natural, err := policyKeyRecordKey(tenant)
	if err != nil {
		return "", err
	}
	if backend == "" || !devicepolicykey.IsKeyName(keyID) {
		return "", fmt.Errorf("%w: a policy key claim needs a backend and the reserved policy key name", ErrInvalidPolicy)
	}
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return "", &StoreError{Op: "claim policy key", Err: err}
	}
	next := &policyKeyEntity{
		Key:       natural,
		Record:    PolicyKey{Backend: backend, KeyID: keyID},
		Claim:     hex.EncodeToString(tok[:]),
		ClaimedAt: time.Now().UTC(),
	}
	stored, err := r.policyKeys.GetByNaturalKey(ctx, natural)
	var won bool
	switch {
	case qrdbsdk.IsDAONotFound(err):
		won, err = r.policyKeys.SaveIfAbsent(ctx, next)
	case err != nil:
		return "", &StoreError{Op: "get policy key", Err: err}
	case stored.Claim == "":
		return "", fmt.Errorf("%w: the tenant's policy key is recorded", ErrPolicyConflict)
	case time.Since(stored.ClaimedAt) < policyKeyClaimTTL:
		return "", fmt.Errorf("%w: another attempt is provisioning the tenant's policy key", ErrPolicyConflict)
	default:
		next.ID = stored.ID
		won, err = r.policyKeys.CompareAndSwap(ctx, stored, next)
	}
	if err != nil {
		return "", &StoreError{Op: "claim policy key", Err: err}
	}
	if !won {
		return "", ErrPolicyConflict
	}
	return next.Claim, nil
}

// ReleasePolicyKeyClaim gives up the provisioning claim claim of tenant,
// held by an attempt that did not record a key, so the next attempt takes
// it over at once instead of after policyKeyClaimTTL. A claim that is not
// claim's (taken over, or recorded) is left unchanged.
func (r *Registry) ReleasePolicyKeyClaim(ctx context.Context, grant devicepolicykey.Grant, tenant, claim string) error {
	if !grant.Granted() {
		return fmt.Errorf("%w: only the service's provisioning path releases a policy key claim", ErrInvalidPolicy)
	}
	natural, err := policyKeyRecordKey(tenant)
	if err != nil {
		return err
	}
	stored, err := r.policyKeys.GetByNaturalKey(ctx, natural)
	if qrdbsdk.IsDAONotFound(err) {
		return nil
	}
	if err != nil {
		return &StoreError{Op: "get policy key", Err: err}
	}
	if claim == "" || stored.Claim != claim {
		return nil
	}
	next := *stored
	next.ClaimedAt = time.Time{}
	if _, err := r.policyKeys.CompareAndSwap(ctx, stored, &next); err != nil {
		return &StoreError{Op: "release policy key claim", Err: err}
	}
	return nil
}

// ProvisionedPolicyKey returns tenant's policy key provisioning record, or
// ErrPolicyKeyNotProvisioned when the tenant has none, also while a
// provisioning claim is pending.
func (r *Registry) ProvisionedPolicyKey(ctx context.Context, tenant string) (*PolicyKey, error) {
	natural, err := policyKeyRecordKey(tenant)
	if err != nil {
		return nil, err
	}
	stored, err := r.policyKeys.GetByNaturalKey(ctx, natural)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, ErrPolicyKeyNotProvisioned
	}
	if err != nil {
		return nil, &StoreError{Op: "get policy key", Err: err}
	}
	if stored.Claim != "" {
		// A pending claim is not a record: no key is provisioned yet.
		return nil, ErrPolicyKeyNotProvisioned
	}
	rec := stored.Record
	rec.PublicKey = bytes.Clone(rec.PublicKey)
	return &rec, nil
}

// CurrentPolicyKey returns the public key (PKIX DER) tenant's current
// policy was signed under, read from the committed policy: a tenant with no
// committed policy answers ErrPolicyNotFound, also when a key was
// provisioned for it.
func (r *Registry) CurrentPolicyKey(ctx context.Context, tenant string) ([]byte, error) {
	stored, found, err := r.loadPolicy(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrPolicyNotFound
	}
	if len(stored.PublicKey) == 0 {
		return nil, &StoreError{Op: "get policy key", Err: errors.New("the stored policy names no key")}
	}
	return bytes.Clone(stored.PublicKey), nil
}

// EntityID implements the qrdb entity interface.
func (e *policyEntity) EntityID() uint64 { return e.ID }

// SetEntityID implements the qrdb entity interface.
func (e *policyEntity) SetEntityID(id uint64) { e.ID = id }

// policyKey is the natural key of tenant's policy.
func policyKey(tenant string) (string, error) {
	prefix, err := tenantPrefix(tenant)
	if err != nil {
		return "", err
	}
	return prefix + policyFeature + "/" + policyRecordName, nil
}

// CurrentPolicy returns tenant's current signed policy, or ErrPolicyNotFound
// when the tenant has none.
func (r *Registry) CurrentPolicy(ctx context.Context, tenant string) (*SignedPolicy, error) {
	stored, found, err := r.loadPolicy(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrPolicyNotFound
	}
	return &SignedPolicy{
		Statement: bytes.Clone(stored.Signed.Statement),
		Signature: bytes.Clone(stored.Signed.Signature),
	}, nil
}

// ReplacePolicy replaces tenant's policy with the statement sign returns,
// signed with the tenant's provisioned policy key (RecordPolicyKey), whose
// public key is committed with it (CurrentPolicyKey). A tenant without a
// provisioned key is refused with ErrPolicyKeyNotProvisioned, and a
// statement whose signature does not verify under it with
// ErrPolicyKeyMismatch; neither stores anything. sign is given the serial of the current policy, 0 when there is none, and
// returns a statement of tenant with a higher serial, signed. The write is
// one atomic conditional put against the policy read: a write that lost a
// race to another is refused with ErrPolicyConflict and stores nothing. A
// store without atomic writes is refused with a StoreError matching
// qrdbsdk.ErrKVAtomicWriteUnsupported.
func (r *Registry) ReplacePolicy(ctx context.Context, tenant string, sign func(prevSerial uint64) (*SignedPolicy, error)) (*SignedPolicy, error) {
	key, err := policyKey(tenant)
	if err != nil {
		return nil, err
	}
	provisioned, err := r.ProvisionedPolicyKey(ctx, tenant)
	if err != nil {
		return nil, err
	}
	pub, err := provisioned.ed25519Key()
	if err != nil {
		return nil, err
	}
	stored, found, err := r.loadPolicy(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var prev uint64
	if found {
		prev = stored.Serial
	}
	signed, err := sign(prev)
	if err != nil {
		return nil, err
	}
	if signed == nil {
		return nil, fmt.Errorf("%w: no signed statement", ErrInvalidPolicy)
	}
	st, err := DecodeStatement(signed.Statement)
	if err != nil {
		return nil, err
	}
	if st.Tenant != tenant || st.Serial <= prev {
		return nil, fmt.Errorf("%w: statement of tenant %q serial %d does not follow serial %d of %q", ErrInvalidPolicy, st.Tenant, st.Serial, prev, tenant)
	}
	if _, err := VerifyPolicy(pub, signed, tenant, prev+1, nil); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicyKeyMismatch, err)
	}
	next := &policyEntity{
		Key:       key,
		Serial:    st.Serial,
		Signed:    SignedPolicy{Statement: bytes.Clone(signed.Statement), Signature: bytes.Clone(signed.Signature)},
		PublicKey: bytes.Clone(provisioned.PublicKey),
	}
	var won bool
	if !found {
		won, err = r.policies.SaveIfAbsent(ctx, next)
	} else {
		next.ID = stored.ID
		won, err = r.policies.CompareAndSwap(ctx, stored, next)
	}
	if err != nil {
		return nil, &StoreError{Op: "replace policy", Err: err}
	}
	if !won {
		return nil, ErrPolicyConflict
	}
	return &SignedPolicy{Statement: bytes.Clone(next.Signed.Statement), Signature: bytes.Clone(next.Signed.Signature)}, nil
}

// loadPolicy reads tenant's stored policy and reports whether there is one.
func (r *Registry) loadPolicy(ctx context.Context, tenant string) (*policyEntity, bool, error) {
	key, err := policyKey(tenant)
	if err != nil {
		return nil, false, err
	}
	stored, err := r.policies.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, &StoreError{Op: "get policy", Err: err}
	}
	return stored, true, nil
}
