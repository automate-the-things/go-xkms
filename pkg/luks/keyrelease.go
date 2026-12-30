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

package luks

// LUKS key release (SPEC row luks-key-release, #3074): a volume opened with
// a keyslot credential that attested-key-release releases on the node's
// evidence. The credential is a keyslot passphrase, not the volume key: it
// goes from the release response into a go-enclave handle and from there
// only to go-luks2, which hands the volume key to dm-crypt through the
// kernel keyring. The LUKS2 token beside the keyslot records the key
// identifier and the release policy; it carries no key material.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
)

const (
	// TokenTypeKeyRelease is the LUKS2 token type of a keyslot whose
	// credential attested-key-release releases.
	TokenTypeKeyRelease = "go-xkms-key-release"

	// DefaultVolumeCipher is the volume cipher when neither the caller nor
	// policy names one (crypto-agility/engineering.md section 3).
	DefaultVolumeCipher = luks2.DefaultCipher

	// IntegrityNone is the integrity mode of a volume without block
	// integrity, and the default.
	IntegrityNone = "none"

	// The block integrity modes of go-luks2, under the names it writes into
	// the header: an HMAC over each sector beside AES-XTS, and AES-256-GCM
	// ("aead"), which FIPS 140-3 mode refuses. A block changed on the device
	// fails to read; none of them detects a sector, or the whole volume, put
	// back to an earlier state.
	IntegrityHMACSHA256 = "hmac(sha256)"
	IntegrityHMACSHA512 = "hmac(sha512)"
	IntegrityAEAD       = "aead"

	// tokenKeyID, tokenReleasePolicy and tokenIntegrity are the members of
	// a key-release token.
	tokenKeyID         = "key_id"
	tokenReleasePolicy = "release_policy"
	tokenIntegrity     = "integrity"

	// bootstrapCredentialBytes is the length of the one-use credential
	// Format writes and removes once the released one is enrolled.
	bootstrapCredentialBytes = 32
)

var (
	// ErrReleaseRefused wraps every failure to obtain the credential from
	// the release service, a refused evidence included; the volume is not
	// opened.
	ErrReleaseRefused = errors.New("luks: key release refused")

	// ErrInvalidRelease is returned when a release response does not match
	// the key it was asked for or cannot be opened.
	ErrInvalidRelease = errors.New("luks: invalid key release response")

	// ErrNoReleaseToken is returned when a volume carries no key-release
	// token.
	ErrNoReleaseToken = errors.New("luks: volume has no key-release token")

	// ErrInvalidReleaseToken is returned for a key-release token whose
	// members are missing or malformed.
	ErrInvalidReleaseToken = errors.New("luks: invalid key-release token")

	// ErrAlgorithmNotAllowed is returned when a volume parameter is
	// outside the allowed set.
	ErrAlgorithmNotAllowed = errors.New("luks: algorithm not allowed by policy")
)

// KeyReleaseRequest names the key whose release is the credential and the
// release policy it was enrolled under.
type KeyReleaseRequest struct {
	KeyID         string
	ReleasePolicy string
}

// ReleaseFunc is the node's ReleaseKey call: it presents the node's
// evidence to the key service and returns the release, or the refusal
// (a *keyrelease.RefusalError when the evidence is refused).
type ReleaseFunc func(ctx context.Context, req KeyReleaseRequest) (*keyrelease.Release, error)

// Recipient opens a release wrapped to the key the node's evidence binds.
// The plaintext goes into a go-enclave handle only; the caller destroys it.
type Recipient interface {
	OpenRelease(keyID string, rel *keyrelease.Release) (enclave.ByteAccess, error)
}

// HPKERecipient opens releases with a P-256 private key held in process.
type HPKERecipient struct {
	key hpke.PrivateKey
}

// NewHPKERecipient returns a Recipient for priv, the key whose public half
// the node's evidence binds.
func NewHPKERecipient(priv *ecdh.PrivateKey) (*HPKERecipient, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: nil recipient key", ErrInvalidConfig)
	}
	k, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("luks: hpke recipient key: %w", err)
	}
	return &HPKERecipient{key: k}, nil
}

// OpenRelease checks that rel is a release of keyID under the suite this
// package opens and returns its key material in an enclave. The HPKE info
// is recomputed from the suite, the attestation result and keyID, never
// taken from the response.
func (r *HPKERecipient) OpenRelease(keyID string, rel *keyrelease.Release) (enclave.ByteAccess, error) {
	switch {
	case rel == nil:
		return nil, fmt.Errorf("%w: no release", ErrInvalidRelease)
	case rel.KeyID != keyID:
		return nil, fmt.Errorf("%w: release of key %q, want %q", ErrInvalidRelease, rel.KeyID, keyID)
	case rel.Suite != keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM:
		return nil, fmt.Errorf("%w: suite %q", ErrInvalidRelease, rel.Suite)
	case rel.ResultID == "":
		return nil, fmt.Errorf("%w: release of key %q names no attestation result", ErrInvalidRelease, keyID)
	}
	info, err := keyrelease.Info(rel.Suite, rel.ResultID, keyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRelease, err)
	}
	if !bytes.Equal(rel.Info, info) {
		return nil, fmt.Errorf("%w: info does not name key %q", ErrInvalidRelease, keyID)
	}
	pt, err := hpke.Open(r.key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, rel.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: open key %q: %w", ErrInvalidRelease, keyID, err)
	}
	h, err := enclave.NewMemory(pt) // wipes pt on every path
	if err != nil {
		return nil, fmt.Errorf("luks: enclave for released key %q: %w", keyID, err)
	}
	return h, nil
}

// ReleaseProvider is a go-luks2 KeyProvider whose passphrase is a
// ReleaseKey call and whose token records the key identifier, the release
// policy and the integrity mode.
type ReleaseProvider struct {
	keyID     string
	policy    string
	integrity string // of the volume; empty until a volume or a token gives it
	keyslots  []int
	release   ReleaseFunc
	recipient Recipient
}

var _ luks2.KeyProvider = (*ReleaseProvider)(nil)

// NewReleaseProvider returns the provider for keyID under releasePolicy.
func NewReleaseProvider(keyID, releasePolicy string, release ReleaseFunc, recipient Recipient) (*ReleaseProvider, error) {
	switch {
	case keyID == "":
		return nil, fmt.Errorf("%w: empty key id", ErrInvalidConfig)
	case releasePolicy == "":
		return nil, fmt.Errorf("%w: empty release policy", ErrInvalidConfig)
	case release == nil:
		return nil, fmt.Errorf("%w: nil release function", ErrInvalidConfig)
	case recipient == nil:
		return nil, fmt.Errorf("%w: nil recipient", ErrInvalidConfig)
	}
	return &ReleaseProvider{
		keyID:     keyID,
		policy:    releasePolicy,
		release:   release,
		recipient: recipient,
	}, nil
}

// ProviderFromToken returns the provider a key-release token describes,
// limited to the keyslots the token names. A token whose integrity mode this
// build does not know is refused.
func ProviderFromToken(t luks2.Token, release ReleaseFunc, recipient Recipient) (*ReleaseProvider, error) {
	if t.Type != TokenTypeKeyRelease {
		return nil, fmt.Errorf("%w: type %q", ErrInvalidReleaseToken, t.Type)
	}
	keyID, err := tokenString(t, tokenKeyID)
	if err != nil {
		return nil, err
	}
	policy, err := tokenString(t, tokenReleasePolicy)
	if err != nil {
		return nil, err
	}
	integrity, err := tokenString(t, tokenIntegrity)
	if err != nil {
		return nil, err
	}
	if !knownIntegrity(integrity) {
		return nil, fmt.Errorf("%w: integrity mode %q", ErrInvalidReleaseToken, integrity)
	}
	if len(t.Keyslots) == 0 {
		return nil, fmt.Errorf("%w: names no keyslot", ErrInvalidReleaseToken)
	}
	p, err := NewReleaseProvider(keyID, policy, release, recipient)
	if err != nil {
		return nil, err
	}
	p.keyslots = slices.Clone(t.Keyslots)
	p.integrity = integrity
	return p, nil
}

func tokenString(t luks2.Token, member string) (string, error) {
	raw, ok := t.Members[member]
	if !ok {
		return "", fmt.Errorf("%w: missing %s", ErrInvalidReleaseToken, member)
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil || v == "" {
		return "", fmt.Errorf("%w: %s is not a non-empty string", ErrInvalidReleaseToken, member)
	}
	return v, nil
}

// KeyID returns the identifier of the released key.
func (p *ReleaseProvider) KeyID() string { return p.keyID }

// ReleasePolicy returns the release policy the credential is enrolled under.
func (p *ReleaseProvider) ReleasePolicy() string { return p.policy }

// Passphrase calls ReleaseKey and opens the release into an enclave the
// caller destroys. A refused release returns an error wrapping
// ErrReleaseRefused and the refusal, and no credential.
func (p *ReleaseProvider) Passphrase(ctx context.Context) (enclave.ByteAccess, error) {
	rel, err := p.release(ctx, KeyReleaseRequest{KeyID: p.keyID, ReleasePolicy: p.policy})
	if err != nil {
		return nil, fmt.Errorf("%w: key %q: %w", ErrReleaseRefused, p.keyID, err)
	}
	if rel == nil {
		return nil, fmt.Errorf("%w: key %q: empty response", ErrReleaseRefused, p.keyID)
	}
	return p.recipient.OpenRelease(p.keyID, rel)
}

// withIntegrity returns a copy of p for a volume with integrity mode mode:
// p stays usable for another volume.
func (p *ReleaseProvider) withIntegrity(mode string) *ReleaseProvider {
	c := *p
	c.integrity = mode
	return &c
}

// Token returns the LUKS2 token recording the key identifier, the release
// policy and the integrity mode: IntegrityNone for a provider that comes
// from no token. The token FormatWithRelease, Enroll and RotateRelease write
// records the mode of the volume.
func (p *ReleaseProvider) Token() luks2.Token {
	integrity := p.integrity
	if integrity == "" {
		integrity = IntegrityNone
	}
	str := func(s string) json.RawMessage {
		b, _ := json.Marshal(s) // a string always marshals
		return b
	}
	return luks2.Token{
		Type:     TokenTypeKeyRelease,
		Keyslots: slices.Clone(p.keyslots),
		Members: map[string]json.RawMessage{
			tokenKeyID:         str(p.keyID),
			tokenReleasePolicy: str(p.policy),
			tokenIntegrity:     str(integrity),
		},
	}
}

// VolumeParams are the algorithm parameters of a released-key volume. Each
// is recorded in the LUKS2 header: the cipher and key size in the data
// segment, the KDF in the keyslot, the integrity mode in the data segment
// and in the token.
type VolumeParams struct {
	// Cipher is a cryptsetup cipher spec; empty: DefaultVolumeCipher, or
	// aes-gcm-random for IntegrityAEAD.
	Cipher string
	// KeySize is the size of the cipher's key in bits, without the key of
	// an HMAC integrity mode; zero: go-luks2's default for the cipher.
	KeySize int
	// KDF is the keyslot KDF; a zero Type is go-luks2's default for the
	// running mode (PBKDF2 in FIPS mode).
	KDF luks2.KDFParams
	// Integrity is the integrity mode; empty: IntegrityNone. A mode other
	// than none needs a block device the caller may map: go-luks2 writes the
	// tag of every sector when it formats.
	Integrity string
}

// VolumePolicy is the allowed set an operator or tenant policy narrows the
// volume algorithms to.
type VolumePolicy struct {
	// OperatorPolicy and TenantPolicy are the crypto policy over the uses
	// luks2-cipher, luks2-key-size, luks2-kdf and luks2-integrity
	// (docs/crypto-agility/engineering.md section 4). A nil policy limits
	// nothing; an invalid one is an error.
	OperatorPolicy *cryptoagility.Policy
	TenantPolicy   *cryptoagility.Policy

	// Ciphers and KDFs narrow the set further for one call. An empty list
	// narrows nothing.
	Ciphers []string
	KDFs    []luks2.KDFType
}

// Negotiate resolves p's defaults and refuses any parameter outside
// policy or unsupported by the build. A parameter p leaves open takes its
// default, or another value when the crypto policy does not allow the
// default; a value it does not allow, or none left to take, is
// cryptoagility.ErrNoAllowedAlgorithm. The integrity mode is the exception:
// one left open is IntegrityNone and never another. A mode this build does
// not know, one that does not go with the cipher p names, and IntegrityAEAD
// in FIPS 140-3 mode are refused; the mode chooses the cipher only when p
// names none.
func (p VolumeParams) Negotiate(policy VolumePolicy) (VolumeParams, error) {
	if p.Integrity == "" {
		p.Integrity = IntegrityNone
	}
	if !knownIntegrity(p.Integrity) {
		return VolumeParams{}, fmt.Errorf("%w: unknown integrity mode %q", ErrAlgorithmNotAllowed, p.Integrity)
	}
	p, err := p.choose([]*cryptoagility.Policy{policy.OperatorPolicy, policy.TenantPolicy})
	if err != nil {
		return VolumeParams{}, err
	}
	if p.Cipher == "" {
		p.Cipher = volumeCiphers[p.Integrity][0]
	}
	if p.KDF.Type == "" {
		p.KDF.Type = luks2.DefaultKDFType()
	}
	if len(policy.Ciphers) > 0 && !slices.Contains(policy.Ciphers, p.Cipher) {
		return VolumeParams{}, fmt.Errorf("%w: cipher %q", ErrAlgorithmNotAllowed, p.Cipher)
	}
	if len(policy.KDFs) > 0 && !slices.Contains(policy.KDFs, p.KDF.Type) {
		return VolumeParams{}, fmt.Errorf("%w: kdf %q", ErrAlgorithmNotAllowed, p.KDF.Type)
	}
	if err := p.formatParams().Validate(); err != nil {
		return VolumeParams{}, fmt.Errorf("%w: %w", ErrAlgorithmNotAllowed, err)
	}
	return p, nil
}

// formatParams are p's go-luks2 parameters. go-luks2 has no name for a volume
// without block integrity: its empty mode is IntegrityNone.
func (p VolumeParams) formatParams() luks2.FormatParams {
	mode := p.Integrity
	if mode == IntegrityNone {
		mode = ""
	}
	return luks2.FormatParams{Cipher: p.Cipher, KeySize: p.KeySize, KDF: p.KDF, Integrity: mode}
}

// FormatWithRelease creates a LUKS2 container on v whose only keyslot
// opens with the credential p releases. Format writes a one-use random
// credential first, enrolls p's under the recovered volume key and then
// removes the one-use keyslot, so the release is called once. A refused
// release leaves no usable keyslot behind: the container is erased.
func FormatWithRelease(ctx context.Context, v *luks2.Volume, p *ReleaseProvider, params VolumeParams, policy VolumePolicy) (luks2.Enrollment, error) {
	if v == nil || p == nil {
		return luks2.Enrollment{}, fmt.Errorf("%w: nil volume or provider", ErrInvalidConfig)
	}
	params, err := params.Negotiate(policy)
	if err != nil {
		return luks2.Enrollment{}, err
	}
	p = p.withIntegrity(params.Integrity)
	boot, err := bootstrapCredential()
	if err != nil {
		return luks2.Enrollment{}, err
	}
	defer func() { _ = boot.Destroy() }()
	if err := v.Format(ctx, boot, params.formatParams()); err != nil {
		return luks2.Enrollment{}, fmt.Errorf("luks: format %s: %w", v.Path(), err)
	}
	key, err := v.Unlock(ctx, boot)
	if err != nil {
		return luks2.Enrollment{}, errors.Join(fmt.Errorf("luks: unlock new container %s: %w", v.Path(), err), eraseErr(ctx, v))
	}
	defer key.Destroy()
	enr, err := v.Enroll(ctx, key, p, luks2.KeyslotParams{KDF: params.KDF})
	if err != nil {
		return luks2.Enrollment{}, errors.Join(fmt.Errorf("luks: enroll key %q on %s: %w", p.keyID, v.Path(), err), eraseErr(ctx, v))
	}
	if err := v.RemoveKeyslot(ctx, key.Keyslot()); err != nil {
		return luks2.Enrollment{}, errors.Join(fmt.Errorf("luks: remove one-use keyslot %d on %s: %w", key.Keyslot(), v.Path(), err), eraseErr(ctx, v))
	}
	return enr, nil
}

func eraseErr(ctx context.Context, v *luks2.Volume) error {
	if err := v.Erase(ctx); err != nil {
		return fmt.Errorf("luks: erase %s after failed format: %w", v.Path(), err)
	}
	return nil
}

func bootstrapCredential() (enclave.ByteAccess, error) {
	b := make([]byte, bootstrapCredentialBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("luks: one-use credential: %w", err)
	}
	h, err := enclave.NewMemory(b)
	if err != nil {
		return nil, fmt.Errorf("luks: one-use credential enclave: %w", err)
	}
	return h, nil
}

// Enroll adds a keyslot for p's released credential under key, the
// caller's already-recovered volume key, with p's token beside it. Each
// policy given, the operator's and the tenant's, limits the keyslot's KDF and
// the integrity mode of v: one outside a policy, or one it retired, is refused
// with cryptoagility.ErrNoAllowedAlgorithm before the release is called.
//
// The token records the integrity mode of v's header. When p comes from a
// token of another mode, or a key-release token of v records another mode
// than the header has, nothing is written and the error is
// ErrInvalidReleaseToken.
func Enroll(ctx context.Context, v *luks2.Volume, key *luks2.Key, p *ReleaseProvider, kdf luks2.KDFParams, policies ...*cryptoagility.Policy) (luks2.Enrollment, error) {
	if v == nil || key == nil || p == nil {
		return luks2.Enrollment{}, fmt.Errorf("%w: nil volume, key or provider", ErrInvalidConfig)
	}
	if err := validatePolicies(policies); err != nil {
		return luks2.Enrollment{}, err
	}
	kdf, err := chooseKDF(kdf, policies)
	if err != nil {
		return luks2.Enrollment{}, err
	}
	if p, err = providerForVolume(ctx, v, p, policies); err != nil {
		return luks2.Enrollment{}, err
	}
	enr, err := v.Enroll(ctx, key, p, luks2.KeyslotParams{KDF: kdf})
	if err != nil {
		return luks2.Enrollment{}, fmt.Errorf("luks: enroll key %q on %s: %w", p.keyID, v.Path(), err)
	}
	return enr, nil
}

// releaseToken is one key-release token of a volume header.
type releaseToken struct {
	id    int
	token luks2.Token
}

// releaseTokens returns v's header and its key-release tokens in id order.
func releaseTokens(ctx context.Context, v *luks2.Volume) (*luks2.Header, []releaseToken, error) {
	h, err := v.Header(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("luks: read header of %s: %w", v.Path(), err)
	}
	var out []releaseToken
	for id, t := range h.Tokens() {
		if t.Type == TokenTypeKeyRelease {
			out = append(out, releaseToken{id: id, token: t})
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrNoReleaseToken, v.Path())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return h, out, nil
}

// providerForVolume returns p for a new token of v: it records the integrity
// mode v's header has. A mode p took from a token, or one a key-release token
// of v records, that is not the header's is refused, so that a new token
// never confirms a header whose mode was changed. A new keyslot is a new use
// of the mode, IntegrityNone included, so every policy must allow it: one that
// is retired and still opens v is refused.
func providerForVolume(ctx context.Context, v *luks2.Volume, p *ReleaseProvider, policies []*cryptoagility.Policy) (*ReleaseProvider, error) {
	h, err := v.Header(ctx)
	if err != nil {
		return nil, fmt.Errorf("luks: read header of %s: %w", v.Path(), err)
	}
	stored, err := readHeaderValues(h)
	if err != nil {
		return nil, err
	}
	mode := p.integrity
	if mode == "" {
		mode = IntegrityNone
		if segments := h.Segments(); len(segments) > 0 {
			mode = stored.integrity[segments[0].ID]
		}
	}
	if err := matchIntegrity(h, stored, mode); err != nil {
		return nil, fmt.Errorf("luks: key %q on %s: %w", p.keyID, v.Path(), err)
	}
	for id, t := range h.Tokens() {
		if t.Type != TokenTypeKeyRelease {
			continue
		}
		// A malformed token opens nothing, and says nothing of the mode.
		if recorded, err := tokenString(t, tokenIntegrity); err == nil && recorded != mode {
			return nil, fmt.Errorf("luks: key %q on %s: token %d: %w: integrity mode %q, the header has %q",
				p.keyID, v.Path(), id, ErrInvalidReleaseToken, recorded, mode)
		}
	}
	if err := permitValue(cryptoagility.UseLUKS2Integrity, mode, nil, time.Time{}, policies); err != nil {
		return nil, fmt.Errorf("luks: key %q on %s: %w: %w", p.keyID, v.Path(), ErrAlgorithmNotAllowed, err)
	}
	return p.withIntegrity(mode), nil
}

// permitTokenIntegrity checks the integrity mode every token records against
// the policies and the header, to open the volume now. One refusal refuses the
// volume, so the outcome does not depend on the order of the tokens. A token
// whose mode cannot be read opens nothing and says nothing of the mode; one
// that is malformed elsewhere is compared like the others.
func permitTokenIntegrity(h *luks2.Header, stored headerValues, tokens []releaseToken, policies []*cryptoagility.Policy) error {
	var errs []error
	for _, rt := range tokens {
		recorded, err := tokenString(rt.token, tokenIntegrity)
		if err != nil {
			continue
		}
		err = errors.Join(permitIntegrity(stored, recorded, policies), matchIntegrity(h, stored, recorded))
		if err != nil {
			errs = append(errs, fmt.Errorf("token %d: %w", rt.id, err))
		}
	}
	return errors.Join(errs...)
}

// unlockByToken tries each key-release token of v in id order and returns
// the volume key with the token that opened it. Every failure, a refused
// release included, is returned when none opens. A keyslot whose header
// values a policy does not permit is not tried, and a token left with none
// calls no release. The integrity modes of all tokens are checked before the
// first release is called: one that is not the header's refuses the volume.
func unlockByToken(ctx context.Context, v *luks2.Volume, release ReleaseFunc, recipient Recipient, policies []*cryptoagility.Policy) (*luks2.Key, releaseToken, error) {
	if err := validatePolicies(policies); err != nil {
		return nil, releaseToken{}, err
	}
	h, tokens, err := releaseTokens(ctx, v)
	if err != nil {
		return nil, releaseToken{}, err
	}
	stored, err := readHeaderValues(h)
	if err != nil {
		return nil, releaseToken{}, err
	}
	if err := permitTokenIntegrity(h, stored, tokens, policies); err != nil {
		return nil, releaseToken{}, fmt.Errorf("luks: unlock %s: %w", v.Path(), err)
	}
	var errs []error
	for _, rt := range tokens {
		p, err := ProviderFromToken(rt.token, release, recipient)
		if err != nil {
			errs = append(errs, fmt.Errorf("token %d: %w", rt.id, err))
			continue
		}
		if p.keyslots, err = permitKeyslots(h, stored, p.keyslots, policies); err != nil {
			errs = append(errs, fmt.Errorf("token %d (key %q): %w", rt.id, p.keyID, err))
			continue
		}
		key, err := v.UnlockWithProvider(ctx, p)
		if err != nil {
			errs = append(errs, fmt.Errorf("token %d (key %q): %w", rt.id, p.keyID, err))
			continue
		}
		return key, rt, nil
	}
	return nil, releaseToken{}, fmt.Errorf("luks: unlock %s: %w", v.Path(), errors.Join(errs...))
}

// UnlockWithRelease recovers v's volume key with the credential its
// key-release token names. A node whose evidence is refused gets no key.
// The caller destroys the key.
//
// The integrity mode each key-release token records is compared with the one
// in the volume's header before any release is called; a difference in one of
// them, in either direction, refuses the volume with ErrInvalidReleaseToken.
// Both are in the plaintext header, so this finds one changed without the
// other, not both changed alike.
//
// Each policy given, the operator's and the tenant's, is checked against the
// volume's header before the release is called. Opening a volume is not a
// new use: a value a policy retired opens it until its VerifyUntil, then the
// volume is refused with cryptoagility.ErrAlgorithmRetired.
func UnlockWithRelease(ctx context.Context, v *luks2.Volume, release ReleaseFunc, recipient Recipient, policies ...*cryptoagility.Policy) (*luks2.Key, error) {
	if v == nil || release == nil || recipient == nil {
		return nil, fmt.Errorf("%w: nil volume, release function or recipient", ErrInvalidConfig)
	}
	key, _, err := unlockByToken(ctx, v, release, recipient, policies)
	return key, err
}

// ActivateWithRelease unlocks v with its released credential and maps it
// as name; the volume key goes to dm-crypt through the kernel keyring and
// is destroyed here. A volume with an integrity mode is mapped through
// dm-integrity, and a block changed on the device fails to read; no mode
// detects a rollback. The policies limit it as they limit UnlockWithRelease.
func ActivateWithRelease(ctx context.Context, v *luks2.Volume, release ReleaseFunc, recipient Recipient, name string, policies ...*cryptoagility.Policy) (*dmcrypt.Mapping, error) {
	if err := dmcrypt.ValidateName(name); err != nil {
		return nil, fmt.Errorf("luks: mapping name %q: %w", name, err)
	}
	if err := ensureKeyringAvailable(ctx); err != nil {
		return nil, err
	}
	key, err := UnlockWithRelease(ctx, v, release, recipient, policies...)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	m, err := dmcrypt.Activate(ctx, v, key, name)
	if err != nil {
		return nil, fmt.Errorf("luks: activate %s as %s: %w", v.Path(), name, err)
	}
	return m, nil
}

// RotateRelease changes v's released credential to the one next releases:
// it opens v with the current key-release token, enrolls next's keyslot
// and token under the recovered volume key, then removes the old keyslot
// and token. The volume key and the data are untouched. A failure before
// the old keyslot is removed leaves the old credential working. The
// policies limit the new keyslot as they limit Enroll, before any release is
// called, and the opening of the volume as they limit UnlockWithRelease. The
// new token records the integrity mode of the header, as Enroll's does. The
// header is read again once v is open: when its mode is no longer the one read
// first, nothing is written and the error is ErrInvalidReleaseToken.
func RotateRelease(ctx context.Context, v *luks2.Volume, next *ReleaseProvider, kdf luks2.KDFParams, policies ...*cryptoagility.Policy) (luks2.Enrollment, error) {
	if v == nil || next == nil {
		return luks2.Enrollment{}, fmt.Errorf("%w: nil volume or provider", ErrInvalidConfig)
	}
	if err := validatePolicies(policies); err != nil {
		return luks2.Enrollment{}, err
	}
	kdf, err := chooseKDF(kdf, policies)
	if err != nil {
		return luks2.Enrollment{}, err
	}
	if next, err = providerForVolume(ctx, v, next, policies); err != nil {
		return luks2.Enrollment{}, err
	}
	key, old, err := unlockByToken(ctx, v, next.release, next.recipient, policies)
	if err != nil {
		return luks2.Enrollment{}, err
	}
	defer key.Destroy()
	// The volume may have been replaced since the first check, while the
	// release was called. next keeps the mode of the first header, which must
	// be that of the volume now open; go-luks2 binds key to it.
	if next, err = providerForVolume(ctx, v, next, policies); err != nil {
		return luks2.Enrollment{}, err
	}
	enr, err := v.Enroll(ctx, key, next, luks2.KeyslotParams{KDF: kdf})
	if err != nil {
		return luks2.Enrollment{}, fmt.Errorf("luks: enroll rotated key %q on %s: %w", next.keyID, v.Path(), err)
	}
	if err := v.RemoveKeyslot(ctx, key.Keyslot()); err != nil {
		return enr, fmt.Errorf("luks: remove old keyslot %d on %s: %w", key.Keyslot(), v.Path(), err)
	}
	if err := v.RemoveToken(ctx, old.id); err != nil && !errors.Is(err, luks2.ErrTokenNotFound) {
		return enr, fmt.Errorf("luks: remove old token %d on %s: %w", old.id, v.Path(), err)
	}
	return enr, nil
}
