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
	"encoding/json"
	"fmt"
	"slices"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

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

// DecodeStatement parses the signed bytes of a statement. Unknown fields and
// trailing data are refused.
func DecodeStatement(data []byte) (*Statement, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st Statement
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%w: statement: %v", ErrInvalidPolicy, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: statement: trailing data", ErrInvalidPolicy)
	}
	if st.Tenant == "" || st.Serial == 0 || st.IssuedAt.IsZero() || st.Algorithm == "" {
		return nil, fmt.Errorf("%w: statement: missing tenant, serial, issue time or algorithm", ErrInvalidPolicy)
	}
	return &st, nil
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
// algorithm other than PolicyAlgorithmEd25519 or a key that is not an
// Ed25519 key, a statement of another tenant, and a serial lower than
// minSerial, the highest serial the host has accepted (ErrPolicyRollback).
func VerifyPolicy(pub crypto.PublicKey, signed *SignedPolicy, tenant string, minSerial uint64) (*Statement, error) {
	if signed == nil || len(signed.Statement) == 0 || len(signed.Signature) == 0 {
		return nil, fmt.Errorf("%w: no signed statement", ErrPolicySignature)
	}
	st, err := DecodeStatement(signed.Statement)
	if err != nil {
		return nil, err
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

// policyEntity is a SignedPolicy as the qrdb DAO stores it.
type policyEntity struct {
	ID     uint64       `json:"id"`
	Key    string       `json:"key"`
	Serial uint64       `json:"serial"`
	Signed SignedPolicy `json:"signed"`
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

// ReplacePolicy replaces tenant's policy with the statement sign returns.
// sign is given the serial of the current policy, 0 when there is none, and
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
	next := &policyEntity{
		Key:    key,
		Serial: st.Serial,
		Signed: SignedPolicy{Statement: bytes.Clone(signed.Statement), Signature: bytes.Clone(signed.Signature)},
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
