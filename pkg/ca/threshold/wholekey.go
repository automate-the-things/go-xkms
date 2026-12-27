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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	pkica "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
)

// approvalDomain separates approval signatures from every other use of a
// holder's key.
const approvalDomain = "go-xkms threshold-ca approval v2\x00"

// minRSABits is the smallest RSA holder key a whole-key rule accepts.
const minRSABits = 2048

// Proposal is what a quorum of holders approves before a whole-key
// authority acts: the ceremony, the authority's key and epoch, and the
// SHA-256 digest of what the CA key will sign or of the new custody rule.
// Profile and Tenant are the labels an issued certificate is logged with, so
// the quorum approves them too; a reshare has neither.
type Proposal struct {
	Kind    CeremonyKind
	KeyID   string
	Epoch   uint64
	Digest  []byte
	Profile string
	Tenant  string
}

// Message returns the bytes a holder signs to approve p.
func (p Proposal) Message() []byte {
	b := []byte(approvalDomain)
	b = appendField(b, []byte(p.Kind))
	b = appendField(b, []byte(p.KeyID))
	b = binary.BigEndian.AppendUint64(b, p.Epoch)
	b = appendField(b, p.Digest)
	b = appendField(b, []byte(p.Profile))
	return appendField(b, []byte(p.Tenant))
}

// Approve signs p with a holder's whole key: Ed25519 over the message,
// ECDSA over its SHA-256, RSA-PSS over its SHA-256.
func (p Proposal) Approve(holder string, key crypto.Signer) (Approval, error) {
	if key == nil {
		return Approval{}, fmt.Errorf("%w: holder %q has no key", ErrHolderKey, holder)
	}
	msg := p.Message()
	var (
		sig []byte
		err error
	)
	switch key.Public().(type) {
	case ed25519.PublicKey:
		sig, err = key.Sign(rand.Reader, msg, crypto.Hash(0))
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		sig, err = key.Sign(rand.Reader, h[:], crypto.SHA256)
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		sig, err = key.Sign(rand.Reader, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	default:
		return Approval{}, fmt.Errorf("%w: holder %q key type %T", ErrHolderKey, holder, key.Public())
	}
	if err != nil {
		return Approval{}, fmt.Errorf("threshold: holder %q approves %s of key %s: %w", holder, p.Kind, p.KeyID, err)
	}
	return Approval{Holder: holder, Signature: sig}, nil
}

// Approval is one holder's signature over a Proposal's message.
type Approval struct {
	Holder    string
	Signature []byte
}

// WholeKeyAuthority is a CA key for a suite with no threshold scheme: the
// CA key is whole, and it signs only what a quorum of the custody rule's
// named holders approved, each with a whole key of their own. Membership
// changes and holder key rotations need the same quorum and move the
// authority to a new epoch, so a removed holder's or a replaced key's
// approval signs nothing. Every ceremony is appended to the ceremony log
// before its output is returned.
type WholeKeyAuthority struct {
	mu    sync.Mutex
	keyID string
	ca    crypto.Signer
	alg   string
	log   CeremonyLog
	now   func() time.Time
	rule  CustodyRule
	keys  map[string]crypto.PublicKey
	epoch uint64
}

// NewWholeKeyAuthority puts ca under rule: keys holds each named holder's
// public key. The founding ceremony is logged as keygen.
func NewWholeKeyAuthority(ctx context.Context, ca crypto.Signer, rule CustodyRule, keys map[string]crypto.PublicKey, log CeremonyLog) (*WholeKeyAuthority, error) {
	if log == nil {
		return nil, fmt.Errorf("%w: no ceremony log", ErrCeremonyLog)
	}
	if ca == nil {
		return nil, fmt.Errorf("%w: no CA key", ErrHolderKey)
	}
	alg, err := publicKeyAlgorithm(ca.Public())
	if err != nil {
		return nil, fmt.Errorf("%w: CA key: %w", ErrHolderKey, err)
	}
	owned, _, err := snapshotHolderKeys(rule, keys)
	if err != nil {
		return nil, err
	}
	var idBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, fmt.Errorf("threshold: key id for whole %s key: %w", alg, err)
	}
	a := &WholeKeyAuthority{
		keyID: hex.EncodeToString(idBytes[:]),
		ca:    ca,
		alg:   alg,
		log:   log,
		now:   time.Now,
		rule:  CustodyRule{Threshold: rule.Threshold, Holders: slices.Clone(rule.Holders)},
		keys:  owned,
		epoch: 1,
	}
	if err := a.appendLocked(ctx, Record{Kind: CeremonyKeygen}); err != nil {
		return nil, err
	}
	return a, nil
}

// KeyID returns the authority's key identifier.
func (a *WholeKeyAuthority) KeyID() string { return a.keyID }

// Algorithm returns the CA key's public-key algorithm.
func (a *WholeKeyAuthority) Algorithm() string { return a.alg }

// Public returns the CA public key.
func (a *WholeKeyAuthority) Public() crypto.PublicKey { return a.ca.Public() }

// Epoch returns the current epoch; each reshare or key rotation adds one.
func (a *WholeKeyAuthority) Epoch() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.epoch
}

// Rule returns a copy of the current custody rule.
func (a *WholeKeyAuthority) Rule() CustodyRule {
	a.mu.Lock()
	defer a.mu.Unlock()
	return CustodyRule{Threshold: a.rule.Threshold, Holders: slices.Clone(a.rule.Holders)}
}

// ProposeIssue returns the proposal holders approve to issue the
// certificate IssueCertificate makes from the same arguments. A nil parent
// means self-signed, and pub must then be the CA key (ErrSubjectKey
// otherwise): a different key is certified under an explicit issuer
// certificate. template.SerialNumber must be set, so the signed
// certificate is the one approved. The proposal carries the labels opts
// give, so an approval covers only an issuance with the same labels.
func (a *WholeKeyAuthority) ProposeIssue(template, parent *x509.Certificate, pub crypto.PublicKey, opts ...IssueOption) (Proposal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proposeIssueLocked(template, parent, pub, opts)
}

// IssueCertificate signs the certificate with the CA key once approvals
// from a quorum of distinct current holders cover its proposal, labels
// included, then logs the ceremony. It refuses any approval that is not
// valid, and discards the certificate when the ceremony is not logged.
func (a *WholeKeyAuthority) IssueCertificate(ctx context.Context, template, parent *x509.Certificate, pub crypto.PublicKey, approvals []Approval, opts ...IssueOption) (*x509.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, err := a.proposeIssueLocked(template, parent, pub, opts)
	if err != nil {
		return nil, err
	}
	parts, err := a.checkApprovalsLocked(p, approvals)
	if err != nil {
		return nil, err
	}
	if parent == nil {
		parent = template
	}
	signer := &approvedSigner{ca: a.ca, digest: p.Digest}
	der, err := a.createCertificate(template, parent, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("threshold: issue certificate %q with whole key %s: %w", template.Subject.CommonName, a.keyID, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("threshold: parse issued certificate %q: %w", template.Subject.CommonName, err)
	}
	digest := sha256.Sum256(der)
	rec := Record{
		Kind: CeremonyIssue, Participants: parts, Digest: digest[:], Serial: cert.SerialNumber.String(),
		Profile: p.Profile, Tenant: p.Tenant,
	}
	if err := a.appendLocked(ctx, rec); err != nil {
		return nil, err
	}
	return cert, nil
}

// ProposeReshare returns the proposal the current holders approve to put
// the authority under rule with keys. Unlike a threshold key, a whole-key
// authority can add holders and lower the threshold; the same names with a
// new key rotate that holder's key.
func (a *WholeKeyAuthority) ProposeReshare(rule CustodyRule, keys map[string]crypto.PublicKey) (Proposal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	prop, _, err := a.proposeReshareLocked(rule, keys)
	return prop, err
}

// Reshare moves the authority to rule and keys once a quorum of the
// current holders approved it, and starts a new epoch: approvals made
// before it, and any approval of a removed holder or a replaced key, are
// refused afterwards. A change of names or threshold is logged as reshare,
// a key rotation alone as refresh. The change is undone when it is not
// logged.
func (a *WholeKeyAuthority) Reshare(ctx context.Context, rule CustodyRule, keys map[string]crypto.PublicKey, approvals []Approval) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, owned, err := a.proposeReshareLocked(rule, keys)
	if err != nil {
		return err
	}
	parts, err := a.checkApprovalsLocked(p, approvals)
	if err != nil {
		return err
	}
	kind := CeremonyReshare
	if rule.Threshold == a.rule.Threshold && slices.Equal(rule.Holders, a.rule.Holders) {
		kind = CeremonyRefresh
	}
	var removed []string
	for _, h := range a.rule.Holders {
		if !slices.Contains(rule.Holders, h) {
			removed = append(removed, h)
		}
	}
	oldRule, oldKeys, oldEpoch := a.rule, a.keys, a.epoch
	a.rule = CustodyRule{Threshold: rule.Threshold, Holders: slices.Clone(rule.Holders)}
	a.keys = owned
	a.epoch++
	if err := a.appendLocked(ctx, Record{Kind: kind, Participants: parts, Removed: removed}); err != nil {
		a.rule, a.keys, a.epoch = oldRule, oldKeys, oldEpoch
		return err
	}
	return nil
}

func (a *WholeKeyAuthority) proposeIssueLocked(template, parent *x509.Certificate, pub crypto.PublicKey, opts []IssueOption) (Proposal, error) {
	if template == nil {
		return Proposal{}, fmt.Errorf("threshold: issue with whole key %s: nil template", a.keyID)
	}
	if template.SerialNumber == nil {
		return Proposal{}, fmt.Errorf("threshold: issue %q with whole key %s: template has no serial number", template.Subject.CommonName, a.keyID)
	}
	if parent == nil {
		// Self-signed: x509 names the subject as issuer and signs with the
		// CA key, so the subject key must be the CA key or the certificate
		// fails verification under its own key. A different subject key
		// needs the issuer's certificate.
		if _, err := publicKeyAlgorithm(pub); err != nil || !samePublicKey(pub, a.ca.Public()) {
			return Proposal{}, fmt.Errorf("%w: self-signed %q with whole key %s binds a %T; pass the issuer certificate to certify a different key", ErrSubjectKey, template.Subject.CommonName, a.keyID, pub)
		}
		parent = template
	}
	c := &captureSigner{pub: a.ca.Public()}
	_, err := a.createCertificate(template, parent, pub, c)
	if c.digest == nil {
		if err == nil {
			err = errors.New("nothing to sign")
		}
		return Proposal{}, fmt.Errorf("threshold: propose certificate %q with whole key %s: %w", template.Subject.CommonName, a.keyID, err)
	}
	labels := labelsFor(template, opts)
	return Proposal{
		Kind: CeremonyIssue, KeyID: a.keyID, Epoch: a.epoch, Digest: c.digest,
		Profile: labels.profile, Tenant: labels.tenant,
	}, nil
}

// createCertificate builds the certificate and has signer sign it: through
// x509 for the classical suites, and for an ML-DSA CA key, which x509
// cannot sign with, through the CA package's ML-DSA certificate builder.
// signer is a captureSigner or an approvedSigner over the CA key, so the
// CA key signs only approved bytes on both paths.
func (a *WholeKeyAuthority) createCertificate(template, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) ([]byte, error) {
	if _, ok := a.ca.Public().(*quantum.MLDSAPublicKey); ok {
		return pkica.SignQuantumCertificate(template, parent, pub, signer)
	}
	return x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
}

func (a *WholeKeyAuthority) proposeReshareLocked(rule CustodyRule, keys map[string]crypto.PublicKey) (Proposal, map[string]crypto.PublicKey, error) {
	owned, ders, err := snapshotHolderKeys(rule, keys)
	if err != nil {
		return Proposal{}, nil, err
	}
	var b []byte
	b = binary.BigEndian.AppendUint32(b, rule.Threshold)
	b = binary.BigEndian.AppendUint32(b, uint32(len(rule.Holders)))
	for _, name := range rule.Holders {
		b = appendField(b, []byte(name))
		b = appendField(b, ders[name])
	}
	sum := sha256.Sum256(b)
	return Proposal{Kind: CeremonyReshare, KeyID: a.keyID, Epoch: a.epoch, Digest: sum[:]}, owned, nil
}

// checkApprovalsLocked refuses an approval of a holder not in the current
// rule, a second approval of one holder and a signature that does not
// verify under the holder's current key, then needs the rule's threshold.
// It returns the approving holders, sorted.
func (a *WholeKeyAuthority) checkApprovalsLocked(p Proposal, approvals []Approval) ([]string, error) {
	msg := p.Message()
	seen := make(map[string]struct{}, len(approvals))
	parts := make([]string, 0, len(approvals))
	for _, ap := range approvals {
		key, ok := a.keys[ap.Holder]
		if !ok {
			return nil, fmt.Errorf("%w: %q is not a holder of whole key %s", ErrApprovalRefused, ap.Holder, a.keyID)
		}
		if _, dup := seen[ap.Holder]; dup {
			return nil, fmt.Errorf("%w: second approval of holder %q", ErrApprovalRefused, ap.Holder)
		}
		if !verifyApproval(key, msg, ap.Signature) {
			return nil, fmt.Errorf("%w: holder %q signature does not verify for %s of whole key %s at epoch %d", ErrApprovalRefused, ap.Holder, p.Kind, a.keyID, a.epoch)
		}
		seen[ap.Holder] = struct{}{}
		parts = append(parts, ap.Holder)
	}
	if len(parts) < int(a.rule.Threshold) {
		return nil, fmt.Errorf("%w: %d of %d approvals for %s of whole key %s", ErrQuorum, len(parts), a.rule.Threshold, p.Kind, a.keyID)
	}
	slices.Sort(parts)
	return parts, nil
}

func (a *WholeKeyAuthority) appendLocked(ctx context.Context, rec Record) error {
	rec.KeyID = a.keyID
	rec.Algorithm = a.alg
	rec.Epoch = a.epoch
	rec.Threshold = a.rule.Threshold
	rec.Holders = slices.Clone(a.rule.Holders)
	rec.Time = a.now().UTC()
	if err := a.log.Append(ctx, rec); err != nil {
		return fmt.Errorf("%w: %s of whole key %s: %w", ErrCeremonyLog, rec.Kind, a.keyID, err)
	}
	return nil
}

// errCaptured stops the certificate build once the to-be-signed bytes are
// known.
var errCaptured = errors.New("threshold: to-be-signed digest captured")

// captureSigner records the SHA-256 of what x509 asks the CA key to sign
// and signs nothing.
type captureSigner struct {
	pub    crypto.PublicKey
	digest []byte
}

func (c *captureSigner) Public() crypto.PublicKey { return c.pub }

func (c *captureSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	d := sha256.Sum256(digest)
	c.digest = d[:]
	return nil, errCaptured
}

// approvedSigner lets the CA key sign only the approved bytes.
type approvedSigner struct {
	ca     crypto.Signer
	digest []byte
}

func (s *approvedSigner) Public() crypto.PublicKey { return s.ca.Public() }

func (s *approvedSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	d := sha256.Sum256(digest)
	if !bytes.Equal(d[:], s.digest) {
		return nil, fmt.Errorf("%w: CA key asked to sign bytes the quorum did not approve", ErrApprovalRefused)
	}
	return s.ca.Sign(r, digest, opts)
}

// snapshotHolderKeys refuses a rule that Validate refuses, a holder without
// a key, a key for a name the rule does not hold, an unsupported key and a
// key two holders share. It returns the authority's own copy of each key,
// parsed from its PKIX encoding, and that encoding.
func snapshotHolderKeys(rule CustodyRule, keys map[string]crypto.PublicKey) (map[string]crypto.PublicKey, map[string][]byte, error) {
	if err := rule.Validate(); err != nil {
		return nil, nil, err
	}
	if len(keys) != len(rule.Holders) {
		return nil, nil, fmt.Errorf("%w: %d keys for %d holders", ErrHolderKey, len(keys), len(rule.Holders))
	}
	owned := make(map[string]crypto.PublicKey, len(keys))
	ders := make(map[string][]byte, len(keys))
	seen := make(map[string]string, len(keys))
	for _, name := range rule.Holders {
		key, ok := keys[name]
		if !ok || key == nil {
			return nil, nil, fmt.Errorf("%w: holder %q has no key", ErrHolderKey, name)
		}
		if err := checkHolderKey(key); err != nil {
			return nil, nil, fmt.Errorf("%w: holder %q: %w", ErrHolderKey, name, err)
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: holder %q: %w", ErrHolderKey, name, err)
		}
		if other, dup := seen[string(der)]; dup {
			return nil, nil, fmt.Errorf("%w: holders %q and %q share a key", ErrHolderKey, other, name)
		}
		seen[string(der)] = name
		// The authority keeps a key parsed from the DER it checked, never the
		// caller's object, so a later change to the caller's key cannot
		// change who may approve.
		own, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: holder %q: %w", ErrHolderKey, name, err)
		}
		if err := checkHolderKey(own); err != nil {
			return nil, nil, fmt.Errorf("%w: holder %q: %w", ErrHolderKey, name, err)
		}
		owned[name], ders[name] = own, der
	}
	return owned, ders, nil
}

func checkHolderKey(key crypto.PublicKey) error {
	switch k := key.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("ed25519 key of %d bytes", len(k))
		}
	case *ecdsa.PublicKey:
		if k == nil {
			return errors.New("nil ecdsa key")
		}
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return errors.New("ecdsa key on an unsupported curve")
		}
	case *rsa.PublicKey:
		if k == nil {
			return errors.New("nil rsa key")
		}
		if k.N == nil || k.N.BitLen() < minRSABits {
			return fmt.Errorf("rsa key below %d bits", minRSABits)
		}
	default:
		return fmt.Errorf("unsupported key type %T", key)
	}
	return nil
}

func verifyApproval(key crypto.PublicKey, msg, sig []byte) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k, h[:], sig)
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		return rsa.VerifyPSS(k, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}
	return false
}

func publicKeyAlgorithm(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k != nil {
			return x509.RSA.String(), nil
		}
	case *ecdsa.PublicKey:
		if k != nil {
			return x509.ECDSA.String(), nil
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return x509.Ed25519.String(), nil
		}
	case *quantum.MLDSAPublicKey:
		// ML-DSA has no go-frost threshold scheme: a whole key under a
		// quorum is its only custody path.
		if k != nil {
			if _, err := k.MLDSA(); err == nil {
				return k.Algorithm, nil
			}
		}
	default:
		return "", fmt.Errorf("unsupported key type %T", pub)
	}
	return "", fmt.Errorf("nil or malformed %T key", pub)
}

// samePublicKey reports whether a and b are the same key. a must have
// passed publicKeyAlgorithm, so it is not a typed nil.
func samePublicKey(a, b crypto.PublicKey) bool {
	if x, ok := a.(*quantum.MLDSAPublicKey); ok {
		y, ok := b.(*quantum.MLDSAPublicKey)
		return ok && y != nil && x.Algorithm == y.Algorithm && bytes.Equal(x.Key, y.Key)
	}
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

func appendField(b, f []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
	return append(b, f...)
}
