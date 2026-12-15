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

package threshold

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	gofrost "github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ed25519_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ed448_shake256"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/p256_sha256"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/secp256k1_sha256"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen/dkg"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen/refresh"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Suites lists every go-frost suite a threshold CA key can use.
var Suites = []types.FrostAlgorithm{
	types.FrostAlgorithmEd25519,
	types.FrostAlgorithmRistretto255,
	types.FrostAlgorithmEd448,
	types.FrostAlgorithmP256,
	types.FrostAlgorithmSecp256k1,
}

func suiteFor(alg types.FrostAlgorithm) (ciphersuite.Ciphersuite, error) {
	switch alg {
	case types.FrostAlgorithmEd25519:
		return ed25519_sha512.New(), nil
	case types.FrostAlgorithmRistretto255:
		return ristretto255_sha512.New(), nil
	case types.FrostAlgorithmEd448:
		return ed448_shake256.New(), nil
	case types.FrostAlgorithmP256:
		return p256_sha256.New(), nil
	case types.FrostAlgorithmSecp256k1:
		return secp256k1_sha256.New(), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedSuite, alg)
	}
}

// Share is one holder's key share. The holder keeps it; a ceremony takes
// it as input. Refresh and Reshare wipe the shares they replace.
type Share struct {
	holder string
	keyID  string
	epoch  uint64
	kp     *gofrost.KeyPackage
}

// Holder returns the name of the share's holder.
func (s *Share) Holder() string { return s.holder }

// Epoch returns the share epoch the share belongs to.
func (s *Share) Epoch() uint64 { return s.epoch }

// Wipe zeroes the share's secret; the share signs nothing afterwards.
func (s *Share) Wipe() {
	if s != nil && s.kp != nil {
		s.kp.Zeroize()
		s.kp = nil
	}
}

// Authority is a threshold CA key: its group key, custody rule, current
// verification shares and share epoch, and the ceremony log it records
// every ceremony in. It holds no secret share. Its methods are safe for
// concurrent use; ceremonies run one at a time.
type Authority struct {
	mu        sync.Mutex
	keyID     string
	alg       types.FrostAlgorithm
	suite     ciphersuite.Ciphersuite
	log       CeremonyLog
	now       func() time.Time
	rule      CustodyRule
	ids       map[string]gofrost.Identifier
	verifying map[gofrost.Identifier]group.Element
	groupKey  group.Element
	epoch     uint64
}

// NewAuthority runs the key generation ceremony: it deals one share of a
// new key in suite alg to each holder the custody rule names and records
// the ceremony in log. It returns the authority and the shares by holder.
func NewAuthority(ctx context.Context, alg types.FrostAlgorithm, rule CustodyRule, log CeremonyLog) (*Authority, map[string]*Share, error) {
	if log == nil {
		return nil, nil, fmt.Errorf("%w: no ceremony log", ErrCeremonyLog)
	}
	if err := rule.Validate(); err != nil {
		return nil, nil, err
	}
	suite, err := suiteFor(alg)
	if err != nil {
		return nil, nil, err
	}
	var idBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, nil, fmt.Errorf("threshold: key id for %s key: %w", alg, err)
	}
	a := &Authority{
		keyID:     hex.EncodeToString(idBytes[:]),
		alg:       alg,
		suite:     suite,
		log:       log,
		now:       time.Now,
		rule:      CustodyRule{Threshold: rule.Threshold, Holders: append([]string(nil), rule.Holders...)},
		ids:       make(map[string]gofrost.Identifier, len(rule.Holders)),
		verifying: make(map[gofrost.Identifier]group.Element, len(rule.Holders)),
		epoch:     1,
	}
	ids := make([]gofrost.Identifier, len(rule.Holders))
	names := make(map[gofrost.Identifier]string, len(rule.Holders))
	for i, h := range rule.Holders {
		ids[i] = gofrost.Identifier(uint32(i + 1))
		a.ids[h] = ids[i]
		names[ids[i]] = h
	}
	n := uint32(len(ids))
	kps, pkp, err := keygen.TrustedDealerKeygen(n, rule.Threshold, ids, suite)
	if err != nil {
		return nil, nil, fmt.Errorf("threshold: deal %d-of-%d %s key: %w", rule.Threshold, n, alg, err)
	}
	a.groupKey = pkp.GroupPublicKey
	grp := suite.Group()
	for _, kp := range kps {
		a.verifying[kp.Identifier] = grp.ScalarBaseMult(kp.SecretShare)
	}
	shares := make(map[string]*Share, len(kps))
	for _, kp := range kps {
		a.normalizeLocked(kp)
		shares[names[kp.Identifier]] = &Share{holder: names[kp.Identifier], keyID: a.keyID, epoch: a.epoch, kp: kp}
	}
	if err := a.appendLocked(ctx, Record{Kind: CeremonyKeygen}); err != nil {
		for _, s := range shares {
			s.Wipe()
		}
		return nil, nil, err
	}
	return a, shares, nil
}

// KeyID returns the authority's key identifier.
func (a *Authority) KeyID() string { return a.keyID }

// Algorithm returns the key's go-frost suite.
func (a *Authority) Algorithm() types.FrostAlgorithm { return a.alg }

// GroupKey returns the encoded group public key.
func (a *Authority) GroupKey() []byte { return a.groupKey.Bytes() }

// Epoch returns the current share epoch.
func (a *Authority) Epoch() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.epoch
}

// Rule returns a copy of the current custody rule.
func (a *Authority) Rule() CustodyRule {
	a.mu.Lock()
	defer a.mu.Unlock()
	return CustodyRule{Threshold: a.rule.Threshold, Holders: append([]string(nil), a.rule.Holders...)}
}

// PublicKey returns the group key as a crypto.PublicKey; only
// FROST-Ed25519-SHA512 has one (an ed25519.PublicKey).
func (a *Authority) PublicKey() (crypto.PublicKey, error) {
	if a.alg != types.FrostAlgorithmEd25519 {
		return nil, fmt.Errorf("%w: %s", ErrNoX509Algorithm, a.alg)
	}
	return ed25519.PublicKey(a.groupKey.Bytes()), nil
}

// Verify checks a signature over msg against the group key.
func (a *Authority) Verify(msg, sig []byte) error {
	if err := a.suite.VerifySignature(msg, sig, a.groupKey); err != nil {
		return fmt.Errorf("threshold: verify %s signature of key %s: %w", a.alg, a.keyID, err)
	}
	return nil
}

// Sign runs a signing ceremony over msg with the given shares and records
// it. It refuses unless the shares are of at least Threshold distinct
// current holders of the current epoch.
func (a *Authority) Sign(ctx context.Context, msg []byte, shares []*Share) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	kps, parts, err := a.checkSharesLocked(shares)
	if err != nil {
		return nil, err
	}
	sig, err := a.frostSignLocked(msg, kps)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(msg)
	if err := a.appendLocked(ctx, Record{Kind: CeremonySign, Participants: parts, Digest: digest[:]}); err != nil {
		return nil, err
	}
	return sig, nil
}

// IssueCertificate runs an issuance ceremony: it signs template with the
// given shares (x509.CreateCertificate semantics; parent nil issues a
// self-signed certificate) and records the certificate. It refuses as
// Sign does, and refuses a suite with no X.509 signature algorithm.
func (a *Authority) IssueCertificate(ctx context.Context, template, parent *x509.Certificate, pub crypto.PublicKey, shares []*Share) (*x509.Certificate, error) {
	if template == nil {
		return nil, fmt.Errorf("threshold: issue with key %s: nil template", a.keyID)
	}
	if a.alg != types.FrostAlgorithmEd25519 {
		return nil, fmt.Errorf("%w: %s", ErrNoX509Algorithm, a.alg)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	kps, parts, err := a.checkSharesLocked(shares)
	if err != nil {
		return nil, err
	}
	if parent == nil {
		parent = template
	}
	signer := &quorumSigner{a: a, kps: kps}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("threshold: issue certificate %q with key %s: %w", template.Subject.CommonName, a.keyID, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("threshold: parse issued certificate %q: %w", template.Subject.CommonName, err)
	}
	digest := sha256.Sum256(der)
	rec := Record{Kind: CeremonyIssue, Participants: parts, Digest: digest[:], Serial: cert.SerialNumber.String()}
	if err := a.appendLocked(ctx, rec); err != nil {
		return nil, err
	}
	return cert, nil
}

// quorumSigner signs inside IssueCertificate, which holds a.mu and has
// checked the shares.
type quorumSigner struct {
	a   *Authority
	kps []*gofrost.KeyPackage
}

func (q *quorumSigner) Public() crypto.PublicKey { return ed25519.PublicKey(q.a.groupKey.Bytes()) }

func (q *quorumSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, fmt.Errorf("threshold: Ed25519 signs the message, not a %v digest", opts.HashFunc())
	}
	return q.a.frostSignLocked(msg, q.kps)
}

// Refresh runs a share refresh ceremony: every current holder presents a
// share and gets a new share of the same key in a new epoch. The old shares
// are wiped. It returns the new shares by holder.
func (a *Authority) Refresh(ctx context.Context, shares []*Share) (map[string]*Share, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rotateLocked(ctx, CeremonyRefresh, a.rule, shares)
}

// Reshare runs a resharing ceremony for a membership change to rule: every
// holder rule keeps presents a share and gets a new share of the same key
// in a new epoch; the shares of holders rule drops sign nothing afterwards.
// rule may remove holders and keep or raise the threshold; adding a holder
// or lowering the threshold is refused with ErrReshareUnsupported.
func (a *Authority) Reshare(ctx context.Context, rule CustodyRule, shares []*Share) (map[string]*Share, error) {
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, h := range rule.Holders {
		if _, ok := a.ids[h]; !ok {
			return nil, fmt.Errorf("%w: holder %q is not a current holder of key %s", ErrReshareUnsupported, h, a.keyID)
		}
	}
	if rule.Threshold < a.rule.Threshold {
		return nil, fmt.Errorf("%w: threshold %d below current %d", ErrReshareUnsupported, rule.Threshold, a.rule.Threshold)
	}
	return a.rotateLocked(ctx, CeremonyReshare, rule, shares)
}

// rotateLocked deals refresh shares to the holders of rule, all of whom
// must present a current share, and commits the new epoch once logged.
func (a *Authority) rotateLocked(ctx context.Context, kind CeremonyKind, rule CustodyRule, shares []*Share) (map[string]*Share, error) {
	kps, parts, err := a.checkSharesLocked(shares)
	if err != nil {
		return nil, err
	}
	byHolder := make(map[string]*gofrost.KeyPackage, len(kps))
	for i, h := range parts {
		byHolder[h] = kps[i]
	}
	ids := make([]gofrost.Identifier, 0, len(rule.Holders))
	names := make(map[gofrost.Identifier]string, len(rule.Holders))
	for _, h := range rule.Holders {
		if _, ok := byHolder[h]; !ok {
			return nil, fmt.Errorf("%w: %s of key %s needs the share of holder %q", ErrQuorum, kind, a.keyID, h)
		}
		ids = append(ids, a.ids[h])
		names[a.ids[h]] = h
	}
	var removed []string
	for _, h := range a.rule.Holders {
		if _, kept := names[a.ids[h]]; !kept {
			removed = append(removed, h)
		}
	}
	cur := &dkg.PublicKeyPackage{VerifyingShares: make(map[gofrost.Identifier]group.Element, len(a.verifying)), VerifyingKey: a.groupKey}
	for id, vk := range a.verifying {
		cur.VerifyingShares[id] = vk
	}
	n := uint32(len(ids))
	rs, next, err := refresh.ComputeRefreshingShares(cur, n, rule.Threshold, ids, a.suite)
	if err != nil {
		return nil, fmt.Errorf("threshold: %s of key %s: refresh shares: %w", kind, a.keyID, err)
	}
	newKps := make(map[gofrost.Identifier]*gofrost.KeyPackage, len(rs))
	wipeNew := func() {
		for _, kp := range newKps {
			kp.Zeroize()
		}
	}
	grp := a.suite.Group()
	for _, r := range rs {
		kp, err := refresh.ApplyRefreshShare(r, byHolder[names[r.Identifier]], a.suite)
		if err != nil {
			wipeNew()
			return nil, fmt.Errorf("threshold: %s of key %s: apply refresh share of holder %q: %w", kind, a.keyID, names[r.Identifier], err)
		}
		newKps[r.Identifier] = kp
		vk, ok := next.VerifyingShares[r.Identifier]
		if !ok || !grp.ScalarBaseMult(kp.SecretShare).Equal(vk) {
			wipeNew()
			return nil, fmt.Errorf("%w: %s of key %s: new share of holder %q does not match its verification share", ErrShareRefused, kind, a.keyID, names[r.Identifier])
		}
	}

	prevRule, prevVerifying, prevIDs, prevEpoch := a.rule, a.verifying, a.ids, a.epoch
	a.rule = CustodyRule{Threshold: rule.Threshold, Holders: append([]string(nil), rule.Holders...)}
	a.verifying = next.VerifyingShares
	a.ids = make(map[string]gofrost.Identifier, len(ids))
	for id, h := range names {
		a.ids[h] = id
	}
	a.epoch++
	if err := a.appendLocked(ctx, Record{Kind: kind, Participants: parts, Removed: removed}); err != nil {
		a.rule, a.verifying, a.ids, a.epoch = prevRule, prevVerifying, prevIDs, prevEpoch
		wipeNew()
		return nil, err
	}
	out := make(map[string]*Share, len(newKps))
	for id, kp := range newKps {
		a.normalizeLocked(kp)
		out[names[id]] = &Share{holder: names[id], keyID: a.keyID, epoch: a.epoch, kp: kp}
	}
	for _, s := range shares {
		s.Wipe()
	}
	return out, nil
}

// checkSharesLocked refuses any share that is not a current share of a
// current holder, or a second share of a holder, then refuses fewer than
// Threshold shares. It returns the key packages and holder names ordered
// by identifier.
func (a *Authority) checkSharesLocked(shares []*Share) ([]*gofrost.KeyPackage, []string, error) {
	grp := a.suite.Group()
	type entry struct {
		id     gofrost.Identifier
		kp     *gofrost.KeyPackage
		holder string
	}
	seen := make(map[string]struct{}, len(shares))
	var es []entry
	for _, s := range shares {
		if s == nil || s.kp == nil {
			return nil, nil, fmt.Errorf("%w: missing or wiped share for key %s", ErrShareRefused, a.keyID)
		}
		if s.keyID != a.keyID {
			return nil, nil, fmt.Errorf("%w: share of holder %q is for key %s, not %s", ErrShareRefused, s.holder, s.keyID, a.keyID)
		}
		id, member := a.ids[s.holder]
		if !member {
			return nil, nil, fmt.Errorf("%w: %q is not a current holder of key %s", ErrShareRefused, s.holder, a.keyID)
		}
		if s.epoch != a.epoch {
			return nil, nil, fmt.Errorf("%w: share of holder %q is of epoch %d, key %s is at epoch %d", ErrShareRefused, s.holder, s.epoch, a.keyID, a.epoch)
		}
		vk, ok := a.verifying[id]
		if s.kp.Identifier != id || !ok || !grp.ScalarBaseMult(s.kp.SecretShare).Equal(vk) {
			return nil, nil, fmt.Errorf("%w: share of holder %q does not match its verification share for key %s", ErrShareRefused, s.holder, a.keyID)
		}
		if _, dup := seen[s.holder]; dup {
			return nil, nil, fmt.Errorf("%w: two shares of holder %q for key %s", ErrShareRefused, s.holder, a.keyID)
		}
		seen[s.holder] = struct{}{}
		es = append(es, entry{id: id, kp: s.kp, holder: s.holder})
	}
	if len(es) < int(a.rule.Threshold) {
		return nil, nil, fmt.Errorf("%w: %d of %d shares for key %s", ErrQuorum, len(es), a.rule.Threshold, a.keyID)
	}
	sort.Slice(es, func(i, j int) bool { return es[i].id < es[j].id })
	kps := make([]*gofrost.KeyPackage, len(es))
	parts := make([]string, len(es))
	for i, e := range es {
		kps[i], parts[i] = e.kp, e.holder
	}
	return kps, parts, nil
}

// frostSignLocked runs both FROST rounds for kps over msg, aggregates with
// every signature share verified against the current verification shares,
// and verifies the aggregate against the group key. It returns R || z.
func (a *Authority) frostSignLocked(msg []byte, kps []*gofrost.KeyPackage) ([]byte, error) {
	parts := make([]signing.Participant, len(kps))
	nonces := make([]gofrost.SigningNonces, len(kps))
	list := make(gofrost.CommitmentList, 0, len(kps))
	for i, kp := range kps {
		parts[i] = signing.NewParticipant(*kp, a.suite)
		n, c, err := parts[i].RoundOne()
		if err != nil {
			return nil, fmt.Errorf("threshold: key %s round one of participant %d: %w", a.keyID, kp.Identifier, err)
		}
		nonces[i] = n
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Identifier < list[j].Identifier })
	sigShares := make([]gofrost.SignatureShare, 0, len(kps))
	for i, p := range parts {
		ss, err := p.RoundTwo(nonces[i], msg, list)
		if err != nil {
			return nil, fmt.Errorf("threshold: key %s round two of participant %d: %w", a.keyID, p.Identifier(), err)
		}
		sigShares = append(sigShares, ss)
	}
	agg := signing.NewAggregator(a.suite, a.rule.Threshold)
	sig, err := agg.AggregateWithVerification(a.groupKey, list, msg, sigShares, a.verificationSharesLocked())
	if err != nil {
		return nil, fmt.Errorf("threshold: key %s aggregate: %w", a.keyID, err)
	}
	if err := agg.Verify(msg, sig, a.groupKey); err != nil {
		return nil, fmt.Errorf("threshold: key %s aggregate signature does not verify: %w", a.keyID, err)
	}
	return append(sig.R.Bytes(), sig.Z.Bytes()...), nil
}

func (a *Authority) verificationSharesLocked() []gofrost.VerificationShare {
	out := make([]gofrost.VerificationShare, 0, len(a.verifying))
	for id, vk := range a.verifying {
		out = append(out, gofrost.VerificationShare{Identifier: id, VerificationKey: vk})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identifier < out[j].Identifier })
	return out
}

// normalizeLocked sets kp's public fields to the authority's current state.
func (a *Authority) normalizeLocked(kp *gofrost.KeyPackage) {
	kp.GroupPublicKey = a.groupKey
	kp.VerificationShares = a.verificationSharesLocked()
	kp.MinSigners = a.rule.Threshold
	kp.MaxSigners = uint32(len(a.rule.Holders))
}

// appendLocked fills rec from the authority's current state and appends it
// to the ceremony log.
func (a *Authority) appendLocked(ctx context.Context, rec Record) error {
	rec.KeyID = a.keyID
	rec.Suite = a.alg
	rec.Epoch = a.epoch
	rec.Threshold = a.rule.Threshold
	rec.Holders = append([]string(nil), a.rule.Holders...)
	rec.Time = a.now().UTC()
	if err := a.log.Append(ctx, rec); err != nil {
		return fmt.Errorf("%w: %s of key %s: %w", ErrCeremonyLog, rec.Kind, a.keyID, err)
	}
	return nil
}
