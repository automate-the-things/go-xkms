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

package dispersal

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ManifestKey is the manifest key in its hardware backend. It is sealed:
// only [*BackendManifestKey], [*HybridManifestKey] and
// [*PostQuantumManifestKey], whose constructors check that the key is
// hardware-backed and not exportable, implement it, and [New] refuses any
// other type, a wrapper that embeds one included. Decapsulation is not part
// of its exported surface: only a [Provider] opens a wrap, and only while
// the key is not shredded (see [Provider.Shred]).
type ManifestKey interface {
	// Destroy crypto-shreds the key: every Provider over it refuses from
	// the call on, and the key is destroyed in its backend once the wraps
	// and unwraps in flight end.
	Destroy(ctx context.Context) error

	// privateKey returns the HPKE private key whose decapsulation runs in
	// the backend, bound to ctx for the backend calls it makes. Only a
	// Provider calls it, inside its in-flight accounting.
	privateKey(ctx context.Context) (hpke.PrivateKey, error)

	// sealed restricts ManifestKey to this package's key types.
	sealed()
}

// PostQuantumKey is an ML-KEM key held by a hardware backend: the backend
// decapsulates and destroys it.
type PostQuantumKey interface {
	crypto.Decapsulator
	Destroy(ctx context.Context) error

	// HardwareBacked reports that the private key is held by a hardware
	// backend and cannot be exported from it. [NewHybridManifestKey] and
	// [NewPostQuantumManifestKey] refuse a key that reports false.
	HardwareBacked() bool
}

// keyRole records what a backend key serves, so one backend key is never
// both a classical manifest key and the half of a hybrid one, nor the half
// of two hybrid keys, nor an ML-KEM manifest key and a hybrid half:
// destroying a key shreds every manifest key it serves, and would leave
// wraps under another key that shares it unopenable.
const (
	roleUnclaimed int32 = iota
	roleClassical
	roleHybrid
	rolePostQuantum
)

// keyEntry is the state of one backend key, shared by every struct and
// every Provider over it: the role it was claimed for and its shred state.
// It is found by the key's public half (see [registerKey]), so a second
// struct for the same backend key shares it.
type keyEntry struct {
	// role is guarded by keys.mu.
	role int32
	st   shredState
}

// keys is the registry of backend keys by public half. An entry leaves it
// when its key is destroyed; the structs that hold it stay shredded.
var keys struct {
	mu sync.Mutex
	m  map[string]*keyEntry
}

// registerKey returns the entry of the backend key id, creating it.
func registerKey(id string) *keyEntry {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	return registeredLocked(id)
}

// registeredLocked returns the entry of id, creating it; keys.mu is held.
func registeredLocked(id string) *keyEntry {
	if e, ok := keys.m[id]; ok {
		return e
	}
	if keys.m == nil {
		keys.m = make(map[string]*keyEntry)
	}
	e := &keyEntry{}
	keys.m[id] = e
	return e
}

// unregisterKey removes e, the entry of the destroyed key id.
func unregisterKey(id string, e *keyEntry) {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	if keys.m[id] == e {
		delete(keys.m, id)
	}
}

// claim claims e for role. A classical key may back several providers (they
// share its shred state); a key claimed for another role, a hybrid or
// ML-KEM key claimed again and a shredded key are refused.
func (e *keyEntry) claim(role int32) error {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	return e.claimLocked(role)
}

// claimable reports whether claimLocked(role) would succeed; keys.mu is
// held.
func (e *keyEntry) claimable(role int32) error {
	if e.st.isShredded() {
		return ErrShredded
	}
	switch {
	case e.role == roleUnclaimed:
		return nil
	case e.role == role && role == roleClassical:
		return nil
	}
	return ErrManifestKeyShared
}

// claimLocked claims e for role; keys.mu is held.
func (e *keyEntry) claimLocked(role int32) error {
	if err := e.claimable(role); err != nil {
		return err
	}
	e.role = role
	return nil
}

// shredState is the shred state of a manifest key, shared by every
// Provider over it. Every wrap and unwrap counts itself in flight while it
// runs; shred marks the key shredded first, so none starts after it, then
// waits for idle under its context before it destroys the key.
type shredState struct {
	// mu guards shredded, inflight, idle and destroying.
	mu       sync.Mutex
	shredded bool
	inflight int
	idle     chan struct{}

	// destroying is a one-slot semaphore that serialises the destroy, so a
	// shred waiting on another's backend deletion still observes its own
	// context. Its holder guards the per-half state of a hybrid key.
	destroying chan struct{}

	// destroyed is closed, under mu, once a destroy succeeded: a shred sees
	// a completed destruction whatever its own wait did.
	destroyed chan struct{}
}

// destroyedChan returns the channel closed once the key is destroyed; mu
// is held.
func (s *shredState) destroyedChan() chan struct{} {
	if s.destroyed == nil {
		s.destroyed = make(chan struct{})
	}
	return s.destroyed
}

// isDestroyed reports whether a destroy succeeded.
func (s *shredState) isDestroyed() bool {
	s.mu.Lock()
	done := s.destroyedChan()
	s.mu.Unlock()
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// isShredded reports whether shred was called.
func (s *shredState) isShredded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shredded
}

// begin counts an operation in flight; it refuses once the key is
// shredded. Every successful begin is paired with one end.
func (s *shredState) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shredded {
		return ErrShredded
	}
	s.inflight++
	return nil
}

// end ends an operation begin counted, and wakes a waiting shred when it
// was the last.
func (s *shredState) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	if s.inflight == 0 && s.idle != nil {
		close(s.idle)
		s.idle = nil
	}
}

// shred marks the key shredded, waits under ctx for the operations in
// flight and for a destroy another shred is running, and runs destroy
// once: a destroy that succeeded is not run again, and one that failed is
// retried by the next shred.
//
// A completed destruction is reported as success even when ctx ends during
// the wait, and destroy never starts under an ended ctx: cancellation is
// checked again once the semaphore is held, since a backend (PKCS#11
// deletion, for one) may ignore the context it is given.
func (s *shredState) shred(ctx context.Context, destroy func(context.Context) error) error {
	s.mu.Lock()
	s.shredded = true
	var idle chan struct{}
	if s.inflight > 0 {
		if s.idle == nil {
			s.idle = make(chan struct{})
		}
		idle = s.idle
	}
	if s.destroying == nil {
		s.destroying = make(chan struct{}, 1)
	}
	sem := s.destroying
	done := s.destroyedChan()
	s.mu.Unlock()
	interrupted := func() error {
		select {
		case <-done:
			return nil
		default:
		}
		return fmt.Errorf("%w: %w", ErrShredInterrupted, context.Cause(ctx))
	}
	if idle != nil {
		select {
		case <-idle:
		case <-done:
			return nil
		case <-ctx.Done():
			return interrupted()
		}
	}

	select {
	case sem <- struct{}{}:
	case <-done:
		return nil
	case <-ctx.Done():
		return interrupted()
	}
	defer func() { <-sem }()
	if s.isDestroyed() {
		return nil
	}
	if ctx.Err() != nil {
		return interrupted()
	}
	if err := destroy(ctx); err != nil {
		return fmt.Errorf("dispersal: shred: %w", err)
	}
	s.mu.Lock()
	close(done)
	s.mu.Unlock()
	return nil
}

// BackendManifestKey is a manifest key that is an ECDH key of a key
// agreement backend (TPM 2.0, PKCS#11 and the like): the backend computes
// every shared secret and the private key never leaves it.
type BackendManifestKey struct {
	ka types.KeyAgreementProvider
	// attrs is the key's identity in its backend, copied at construction
	// so the caller cannot redirect it; every backend call takes its own
	// copy (see callAttrs), since a backend may write to the attributes it
	// is given.
	attrs types.KeyAttributes
	pub   *ecdh.PublicKey

	// id names the backend key in the registry; entry is its state.
	id    string
	entry *keyEntry
}

func (*BackendManifestKey) sealed() {}

// CustodyClaims are the custody claims of one backend key as a verification
// established them: the key they are about, the value of each claim and the
// class its proof earned. They are the result of a verification and not a
// statement of the caller: the fields are unexported, so a caller outside
// this package holds only the zero value, which names no key and which
// [NewBackendManifestKey] refuses with [ErrCustodyUnproven]. Nothing in
// go-xkms computes these claims yet, so every CustodyClaims a caller can hold
// is refused. A backend's own report ([types.KeyCustodyReport]) carries no
// class and is never one.
type CustodyClaims struct {
	// key is the public half of the key the claims are about.
	key *ecdh.PublicKey

	storageClass      types.StorageClass
	storageClassClass claims.Class

	exportability      types.KeyExportability
	exportabilityClass claims.Class
}

// NewBackendManifestKey returns the manifest key attrs names in ka, whose
// public half is pub. It refuses a key attrs marks exportable, a backend
// that is not hardware-backed, and a key that custody does not prove held in
// hardware: custody must be about pub and claim it [types.KeyNonExportable]
// and [types.StorageLocalHardware], both at class [claims.ClassMeasured].
//
// The backend's own statement can only refuse the key, never admit it. The
// backend must implement [types.KeyCustodyReporter], and a report of the key
// object attrs resolves to (the one its ECDH and deletion use) that is not
// non-exportable, or that says software holds the key, refuses it whatever
// the claims say. The object attributes behind a report (CKA_EXTRACTABLE
// false, CKA_SENSITIVE true, CKA_NEVER_EXTRACTABLE true and
// CKA_ALWAYS_SENSITIVE true on a PKCS#11 object, or fixedTPM and
// sensitiveDataOrigin on a TPM object) say the key never leaves the module,
// not that the module is hardware, and a slot's CKF_HW flag is the module's
// own claim. Nothing in go-xkms computes measured custody claims yet, and a
// caller cannot state them (see [CustodyClaims]), so every key is refused.
//
// Custody is checked here, once: the key holds no backend object
// handle, and every later ECDH and deletion resolves the key object again by
// the same identity. It proves
// pub is the public half of the backend key: the backend's shared secret
// with a fresh ephemeral key must equal the one computed locally from pub,
// so a stale or substituted public key is refused here and nothing is ever
// wrapped to a key the backend does not hold.
//
// The key keeps its own copy of attrs: changing or reusing attrs after the
// call does not change which backend key it uses or destroys.
//
// Every BackendManifestKey of one backend key (one public half) shares its
// role and its shred state: once one is destroyed, through it or a Provider
// over it, every Provider over any of them refuses.
func NewBackendManifestKey(ctx context.Context, ka types.KeyAgreementProvider, attrs *types.KeyAttributes, pub *ecdh.PublicKey, custody CustodyClaims) (*BackendManifestKey, error) {
	if ka == nil || attrs == nil || pub == nil {
		return nil, ErrNoManifestKey
	}
	k := &BackendManifestKey{ka: ka, attrs: *cloneAttrs(attrs), pub: pub, id: classicalKeyID(pub)}
	cn := k.attrs.CN
	if k.attrs.Exportable {
		return nil, fmt.Errorf("%w: key %q is marked exportable", ErrManifestKeyExportable, cn)
	}
	if !ka.Capabilities().HardwareBacked {
		return nil, fmt.Errorf("%w: backend %q", ErrNotHardwareBacked, ka.Type())
	}
	if _, err := sharedSecretLen(pub.Curve()); err != nil {
		return nil, err
	}
	if err := checkCustody(ctx, ka, k.callAttrs()); err != nil {
		return nil, err
	}
	if err := custody.check(cn, pub); err != nil {
		return nil, err
	}
	eph, err := pub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: ephemeral key: %w", cn, err)
	}
	local, err := eph.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: local ECDH: %w", cn, err)
	}
	defer clear(local)
	remote, err := (&backendKeyExchanger{ctx: ctx, key: k}).ECDH(eph.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: %w", cn, err)
	}
	defer clear(remote)
	if subtle.ConstantTimeCompare(local, remote) != 1 {
		return nil, fmt.Errorf("%w: key %q", ErrManifestKeyMismatch, cn)
	}
	k.entry = registerKey(k.id)
	return k, nil
}

// checkCustody refuses the key attrs names when its backend's own report
// speaks against it. The backend reports the custody of the one key object
// attrs resolves to, by the same identity its ECDH and deletion use (for
// PKCS#11 the CKA_ID of the PIV slot, the configured slot or the name and
// algorithm), so the answer is about the key the manifest key computes with
// and destroys. A backend that reports no custody, or cannot tell (an
// attribute the token does not disclose, or a storage class outside the
// vocabulary of [types.StorageClass]), and one that reports the key
// exportable or held in software (a software PKCS#11 token, whose
// Capabilities still read hardware-backed) refuse it. A report that passes
// proves nothing: the key's claims decide (see [CustodyClaims]).
func checkCustody(ctx context.Context, ka types.KeyAgreementProvider, attrs *types.KeyAttributes) error {
	cn := attrs.CN
	cr, ok := ka.(types.KeyCustodyReporter)
	if !ok {
		return fmt.Errorf("%w: key %q: backend %q reports no key custody", ErrCustodyUnknown, cn, ka.Type())
	}
	report, err := cr.KeyCustody(ctx, attrs)
	if err != nil {
		return fmt.Errorf("%w: key %q: %w", ErrCustodyUnknown, cn, err)
	}
	// A value outside its vocabulary makes the report unknown, whatever the
	// other value says: both are checked before either is judged.
	if !statesExportability(report.Exportability) {
		return fmt.Errorf("%w: backend reports key %q exportability %q", ErrCustodyUnknown, cn, report.Exportability)
	}
	if !statesStorageClass(report.StorageClass) {
		return fmt.Errorf("%w: backend reports key %q in storage class %q", ErrCustodyUnknown, cn, report.StorageClass)
	}
	if report.Exportability != types.KeyNonExportable {
		return fmt.Errorf("%w: backend reports key %q exportable", ErrManifestKeyExportable, cn)
	}
	if report.StorageClass == types.StorageSoftware {
		return fmt.Errorf("%w: backend %q holds key %q in software", ErrNotHardwareBacked, ka.Type(), cn)
	}
	return nil
}

// statesExportability reports whether e says that a key is exportable or that
// it is not; an unknown, empty or other value says neither.
func statesExportability(e types.KeyExportability) bool {
	return e == types.KeyNonExportable || e == types.KeyExportable
}

// statesStorageClass reports whether c is in the vocabulary of
// [types.StorageClass].
func statesStorageClass(c types.StorageClass) bool {
	switch c {
	case types.StorageLocalHardware, types.StorageLocalFirmware, types.StorageConfidentialGuest,
		types.StorageCloudKMS, types.StorageCloudHSM, types.StorageSoftware:
		return true
	}
	return false
}

// check refuses the key cn, whose public half is pub, unless the claims are
// about it and prove it non-exportable and in local hardware. Claims that
// leave either property open are refused with [ErrCustodyUnproven]; a
// property error says the measurement itself rules the key out.
func (c CustodyClaims) check(cn string, pub *ecdh.PublicKey) error {
	if c.key == nil || !pub.Equal(c.key) {
		return fmt.Errorf("%w: key %q: the custody claims are not about this key", ErrCustodyUnproven, cn)
	}
	if c.exportabilityClass != claims.ClassMeasured {
		return fmt.Errorf("%w: key %q: exportability is of class %q", ErrCustodyUnproven, cn, c.exportabilityClass)
	}
	if c.storageClassClass != claims.ClassMeasured {
		return fmt.Errorf("%w: key %q: storage class is of class %q", ErrCustodyUnproven, cn, c.storageClassClass)
	}
	// A value that is missing or determines nothing is no measurement: it is
	// refused as unproven before a value that was measured is judged.
	if !statesExportability(c.exportability) {
		return fmt.Errorf("%w: key %q: exportability is %q", ErrCustodyUnproven, cn, c.exportability)
	}
	if !statesStorageClass(c.storageClass) {
		return fmt.Errorf("%w: key %q: storage class is %q", ErrCustodyUnproven, cn, c.storageClass)
	}
	if c.exportability != types.KeyNonExportable {
		return fmt.Errorf("%w: key %q is measured %q", ErrManifestKeyExportable, cn, c.exportability)
	}
	if c.storageClass != types.StorageLocalHardware {
		return fmt.Errorf("%w: key %q is measured in storage class %q", ErrNotHardwareBacked, cn, c.storageClass)
	}
	return nil
}

// cloneAttrs copies a and the attribute structs it points to, so no
// pointer of the copy is shared with the caller.
func cloneAttrs(a *types.KeyAttributes) *types.KeyAttributes {
	if a == nil {
		return nil
	}
	c := *a
	c.Parent = cloneAttrs(a.Parent)
	c.WrapAttributes = cloneAttrs(a.WrapAttributes)
	c.PasswordCache = clonePtr(a.PasswordCache)
	c.ECCAttributes = clonePtr(a.ECCAttributes)
	c.RSAAttributes = clonePtr(a.RSAAttributes)
	c.X25519Attributes = clonePtr(a.X25519Attributes)
	c.QuantumAttributes = clonePtr(a.QuantumAttributes)
	c.FrostAttributes = clonePtr(a.FrostAttributes)
	c.AEADOptions = clonePtr(a.AEADOptions)
	c.TPMAttributes = clonePtr(a.TPMAttributes)
	return &c
}

// clonePtr returns a pointer to a copy of *p, or nil.
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	c := *p
	return &c
}

// callAttrs returns a fresh copy of the key's attributes for one backend
// call.
func (k *BackendManifestKey) callAttrs() *types.KeyAttributes {
	return cloneAttrs(&k.attrs)
}

// classicalKeyID is the registry name of the ECDH key whose public half is
// pub.
func classicalKeyID(pub *ecdh.PublicKey) string {
	return fmt.Sprintf("ecdh/%v/%x", pub.Curve(), pub.Bytes())
}

// postQuantumKeyID is the registry name of the ML-KEM key pq.
func postQuantumKeyID(pq PostQuantumKey) (string, error) {
	ek := pq.Encapsulator()
	if ek == nil {
		return "", ErrNoManifestKey
	}
	return fmt.Sprintf("mlkem/%x", ek.Bytes()), nil
}

// privateKey returns the DHKEM private key over the backend key.
func (k *BackendManifestKey) privateKey(ctx context.Context) (hpke.PrivateKey, error) {
	return hpke.NewDHKEMPrivateKey(&backendKeyExchanger{ctx: ctx, key: k})
}

// Destroy crypto-shreds the key and deletes it from its backend. It
// refuses the half of a hybrid key: destroy that through its
// [HybridManifestKey], so its providers refuse too.
func (k *BackendManifestKey) Destroy(ctx context.Context) error {
	if k.entry == nil {
		return ErrNoManifestKey
	}
	if err := k.entry.claim(roleClassical); err != nil && !errors.Is(err, ErrShredded) {
		return fmt.Errorf("%w: destroy the hybrid manifest key it is a half of", err)
	}
	return k.entry.st.shred(ctx, k.deleteKey)
}

// deleteKey deletes the key from its backend and its entry from the
// registry.
func (k *BackendManifestKey) deleteKey(ctx context.Context) error {
	if err := k.ka.DeleteKey(ctx, k.callAttrs()); err != nil {
		return fmt.Errorf("dispersal: destroy manifest key %q: %w", k.attrs.CN, err)
	}
	unregisterKey(k.id, k.entry)
	return nil
}

// sharedSecretLen returns the raw ECDH shared secret length of curve.
func sharedSecretLen(curve ecdh.Curve) (int, error) {
	switch curve {
	case ecdh.P256(), ecdh.X25519():
		return 32, nil
	case ecdh.P384():
		return 48, nil
	case ecdh.P521():
		return 66, nil
	}
	return 0, ErrUnsupportedCurve
}

// backendKeyExchanger is an ecdh.KeyExchanger over a backend key, for one
// call's context.
type backendKeyExchanger struct {
	ctx context.Context //nolint:containedctx // ecdh.KeyExchanger takes no context
	key *BackendManifestKey
}

// PublicKey returns the manifest key's public half.
func (x *backendKeyExchanger) PublicKey() *ecdh.PublicKey { return x.key.pub }

// Curve returns the manifest key's curve.
func (x *backendKeyExchanger) Curve() ecdh.Curve { return x.key.pub.Curve() }

// ECDH returns the raw shared secret with peer, computed by the backend.
func (x *backendKeyExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if peer == nil || peer.Curve() != x.key.pub.Curve() {
		return nil, ErrUnsupportedCurve
	}
	n, err := sharedSecretLen(peer.Curve())
	if err != nil {
		return nil, err
	}
	return x.key.ka.DeriveKeyECDH(x.ctx, x.key.callAttrs(), peer.Bytes(), &types.KDFParams{
		Algorithm: types.KDFAlgorithmRaw,
		KeyLength: n,
	})
}

// HybridManifestKey is a manifest key that pairs a backend ML-KEM key with a
// backend ECDH key, for the hybrid suites.
type HybridManifestKey struct {
	pq        PostQuantumKey
	pqID      string
	pqEntry   *keyEntry
	classical *BackendManifestKey

	// st is the shred state of every Provider over the key.
	st shredState

	// pqDestroyed and classicalDestroyed are guarded by the holder of
	// st.destroying, so a retried Destroy destroys only the half a failed
	// one left.
	pqDestroyed        bool
	classicalDestroyed bool
}

func (*HybridManifestKey) sealed() {}

// NewHybridManifestKey returns the hybrid manifest key of pq and classical.
// It takes ownership of both halves: a half already claimed, by a Provider
// or another manifest key (through any struct over the same backend key), is
// refused, and classical is refused as a Provider's manifest key from then
// on. Both halves are checked and claimed in one step, so two constructors
// racing for a half never both get it. It refuses a pq that is not
// hardware-backed.
func NewHybridManifestKey(pq PostQuantumKey, classical *BackendManifestKey) (*HybridManifestKey, error) {
	if pq == nil || classical == nil || classical.entry == nil {
		return nil, ErrNoManifestKey
	}
	if !pq.HardwareBacked() {
		return nil, fmt.Errorf("%w: ML-KEM manifest key", ErrNotHardwareBacked)
	}
	pqID, err := postQuantumKeyID(pq)
	if err != nil {
		return nil, err
	}
	pqEntry, err := claimHybrid(pqID, classical.entry)
	if err != nil {
		return nil, err
	}
	return &HybridManifestKey{pq: pq, pqID: pqID, pqEntry: pqEntry, classical: classical}, nil
}

// claimHybrid claims the ML-KEM key pqID and the classical entry as the
// halves of one hybrid key, both or neither, under one hold of keys.mu: no
// other constructor sees one half claimed and the other not, and nothing is
// rolled back.
func claimHybrid(pqID string, classical *keyEntry) (*keyEntry, error) {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	pqEntry := keys.m[pqID]
	if pqEntry != nil {
		if err := pqEntry.claimable(roleHybrid); err != nil {
			return nil, fmt.Errorf("ML-KEM half: %w", err)
		}
	}
	if err := classical.claimable(roleHybrid); err != nil {
		return nil, err
	}
	if pqEntry == nil {
		pqEntry = registeredLocked(pqID)
	}
	pqEntry.role = roleHybrid
	classical.role = roleHybrid
	return pqEntry, nil
}

// privateKey returns the hybrid KEM private key over both backend keys.
func (k *HybridManifestKey) privateKey(ctx context.Context) (hpke.PrivateKey, error) {
	return hpke.NewHybridPrivateKey(k.pq, &backendKeyExchanger{ctx: ctx, key: k.classical})
}

// Destroy crypto-shreds the key and destroys both halves; either one
// destroyed is enough to shred the hybrid wraps (no half serves another
// key, see [NewHybridManifestKey]), and both are always attempted. A retry
// after a failure destroys only the half still in its backend.
func (k *HybridManifestKey) Destroy(ctx context.Context) error {
	return k.st.shred(ctx, k.destroyHalves)
}

// destroyHalves destroys the halves still in their backends; shred holds
// st.destroying.
func (k *HybridManifestKey) destroyHalves(ctx context.Context) error {
	var errs []error
	if !k.pqDestroyed {
		if err := deletionAllowed(ctx, "ML-KEM"); err != nil {
			return err
		}
		if err := k.pq.Destroy(ctx); err != nil {
			errs = append(errs, fmt.Errorf("dispersal: destroy ML-KEM manifest key: %w", err))
		} else {
			k.pqDestroyed = true
			unregisterKey(k.pqID, k.pqEntry)
		}
	}
	if !k.classicalDestroyed {
		// A backend may ignore the context of its deletion (PKCS#11 does),
		// so an ML-KEM deletion that outlived the deadline must not lead to
		// a classical deletion after it: the half is left for a retry.
		if err := deletionAllowed(ctx, "classical"); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if err := k.classical.deleteKey(ctx); err != nil {
			errs = append(errs, err)
		} else {
			k.classicalDestroyed = true
		}
	}
	return errors.Join(errs...)
}

// deletionAllowed refuses to start the deletion of the named half once ctx
// has ended.
func deletionAllowed(ctx context.Context, half string) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %s half not deleted: %w", ErrShredInterrupted, half, context.Cause(ctx))
	}
	return nil
}

// PostQuantumManifestKey is a manifest key that is a lone backend ML-KEM
// key, for the pure ML-KEM suites.
type PostQuantumManifestKey struct {
	pq    PostQuantumKey
	id    string
	entry *keyEntry
}

func (*PostQuantumManifestKey) sealed() {}

// NewPostQuantumManifestKey returns the ML-KEM manifest key pq. It takes
// ownership of pq: a key already claimed, as the half of a hybrid key or by
// another ML-KEM manifest key, is refused. It refuses a pq that is not
// hardware-backed.
func NewPostQuantumManifestKey(pq PostQuantumKey) (*PostQuantumManifestKey, error) {
	if pq == nil {
		return nil, ErrNoManifestKey
	}
	if !pq.HardwareBacked() {
		return nil, fmt.Errorf("%w: ML-KEM manifest key", ErrNotHardwareBacked)
	}
	id, err := postQuantumKeyID(pq)
	if err != nil {
		return nil, err
	}
	keys.mu.Lock()
	defer keys.mu.Unlock()
	e := registeredLocked(id)
	if err := e.claimLocked(rolePostQuantum); err != nil {
		return nil, err
	}
	return &PostQuantumManifestKey{pq: pq, id: id, entry: e}, nil
}

// privateKey returns the ML-KEM private key over the backend key.
func (k *PostQuantumManifestKey) privateKey(context.Context) (hpke.PrivateKey, error) {
	return hpke.NewMLKEMPrivateKey(k.pq)
}

// Destroy crypto-shreds the key and destroys it in its backend.
func (k *PostQuantumManifestKey) Destroy(ctx context.Context) error {
	if k.entry == nil {
		return ErrNoManifestKey
	}
	return k.entry.st.shred(ctx, func(ctx context.Context) error {
		if err := k.pq.Destroy(ctx); err != nil {
			return fmt.Errorf("dispersal: destroy ML-KEM manifest key: %w", err)
		}
		unregisterKey(k.id, k.entry)
		return nil
	})
}
