// Package cca is the evidence format for Arm CCA attestation tokens.
//
// A CCA attestation token (Arm Realm Management Monitor specification,
// "CCA attestation token") is a CBOR tag-399 collection of two
// COSE_Sign1 tokens: the platform token, signed by the CCA Platform
// Attestation Key (CPAK), and the realm token, signed by the Realm
// Attestation Key (RAK). The platform token's challenge is the hash of
// the RAK public key the realm token carries, which binds the two.
//
// Verify checks the whole chain: the CPAK certificate to a vendor root,
// the platform token's signature under the CPAK, the RAK's binding to the
// platform challenge, and the realm token's signature under the RAK. Only
// then does it turn the realm and platform claims into Claims, each with
// its Class: the realm initial measurement and the platform software
// component measurements are measured, the realm extensible measurements
// are runtime, the personalization value and platform configuration are
// configured, and the platform identifiers are identity.
//
// Verify accepts the current profiles (ProfilePlatform with ProfileRealm)
// and, only with VerifyOptions.AllowLegacyProfile set, the RMM 1.0 beta
// token TF-RMM emits on the Arm FVP (platform profile
// "http://arm.com/CCA-SSD/1.0.0", no realm profile, the RAK as a raw
// P-384 point), each only as a pair.
package cca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Profiles of the CCA token the package accepts.
const (
	ProfilePlatform = "tag:arm.com,2023:cca_platform#1.0.0"
	ProfileRealm    = "tag:arm.com,2023:realm#1.0.0"
)

// profilePlatformLegacy is the platform profile of the RMM 1.0 beta token
// that TF-RMM emits on the Arm FVP. Its realm token carries no profile
// claim and its RAK claim is the raw uncompressed P-384 point, not a
// COSE_Key. Verify accepts the two only as a pair.
const profilePlatformLegacy = "http://arm.com/CCA-SSD/1.0.0"

// CBOR tag and map keys of the CCA token.
const (
	tagCCAToken        = 399
	collectionPlatform = 44234
	collectionRealm    = 44241

	claimProfile   = 265
	claimChallenge = 10

	claimRealmPersonalization        = 44235
	claimRealmHashAlgorithm          = 44236
	claimRealmPublicKey              = 44237
	claimRealmInitialMeasurement     = 44238
	claimRealmExtensibleMeasurements = 44239
	claimRealmPublicKeyHashAlg       = 44240

	claimPlatformInstanceID          = 256
	claimPlatformLifecycle           = 2395
	claimPlatformImplementationID    = 2396
	claimPlatformSwComponents        = 2399
	claimPlatformVerificationService = 2400
	claimPlatformConfig              = 2401
	claimPlatformHashAlgorithm       = 2402

	swComponentType        = 1
	swComponentMeasurement = 2
	swComponentVersion     = 4
	swComponentSignerID    = 5
	swComponentHashAlg     = 6
)

// Claim names Verify yields. The extensible measurements carry their
// index (0 to 3) after ClaimRealmExtensibleMeasurement, and a platform
// software component its type (or its index when it has none) after
// ClaimPlatformSwComponent.
const (
	ClaimRealmInitialMeasurement    = "realm.initial-measurement"
	ClaimRealmExtensibleMeasurement = "realm.extensible-measurement."
	ClaimRealmPersonalization       = "realm.personalization-value"
	ClaimPlatformSwComponent        = "platform.sw-component."
	ClaimPlatformConfig             = "platform.config"
	ClaimPlatformImplementationID   = "platform.implementation-id"
	ClaimPlatformInstanceID         = "platform.instance-id"
)

// Class says what a claim's value stands for.
type Class string

// Claim classes.
const (
	// ClassMeasured is a measurement taken before the measured code ran:
	// the realm initial measurement and platform component measurements.
	ClassMeasured Class = "measured"
	// ClassRuntime is a measurement the realm extended while running.
	ClassRuntime Class = "runtime"
	// ClassConfigured is configuration chosen for the realm or platform.
	ClassConfigured Class = "configured"
	// ClassIdentity identifies the platform implementation or instance.
	ClassIdentity Class = "identity"
)

// Claim is one verified claim of a CCA token.
type Claim struct {
	Name  string
	Class Class
	Value []byte
}

// Evidence is what a verified CCA token yields.
type Evidence struct {
	PlatformProfile string
	RealmProfile    string
	// RealmHashAlgorithm names the hash of the realm measurements
	// ("sha-256" or "sha-512").
	RealmHashAlgorithm string
	// PlatformLifecycle is the platform's security lifecycle state.
	PlatformLifecycle uint64
	// VerificationService is the platform's verification service hint.
	VerificationService string
	// RealmChallenge is the challenge the realm token answers.
	RealmChallenge []byte
	Claims         []Claim
}

// Claim returns the claim with the given name.
func (e *Evidence) Claim(name string) (Claim, bool) {
	for _, c := range e.Claims {
		if c.Name == name {
			return c, true
		}
	}
	return Claim{}, false
}

// VerifyOptions are the trust inputs of Verify.
type VerifyOptions struct {
	// Roots are the CCA vendor roots. Required.
	Roots *x509.CertPool
	// PlatformChain is the CPAK certificate first, then any intermediate
	// certificates up to (not including) a vendor root. A CCA token does
	// not carry the CPAK certificate, so the verifier supplies it.
	// Required.
	PlatformChain []*x509.Certificate
	// Now is the verification time; the current time when zero.
	Now time.Time
	// Challenge must equal the realm token's challenge: the nonce the
	// verifier sent, so a recorded token does not replay. Verify refuses
	// options with no Challenge unless SkipChallenge is set.
	Challenge []byte
	// SkipChallenge admits a token without comparing its realm challenge,
	// for a caller that establishes freshness another way. Off by default.
	// A Challenge that is set is compared even when SkipChallenge is set.
	SkipChallenge bool
	// AllowLegacyProfile admits the RMM 1.0 beta token TF-RMM emits on
	// the Arm FVP (platform profile "http://arm.com/CCA-SSD/1.0.0", no
	// realm profile, the RAK as a raw P-384 point). Off by default: Verify
	// then refuses a token with the legacy platform profile.
	AllowLegacyProfile bool
}

var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:   cbor.DupMapKeyEnforcedAPF,
		IndefLength: cbor.IndefLengthForbidden,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

type collection struct {
	Platform []byte `cbor:"44234,keyasint"`
	Realm    []byte `cbor:"44241,keyasint"`
}

type realmClaims struct {
	// RawProfile is claim 265 as it was encoded, nil only when the claim
	// is absent: a null profile is present. Profile is its text value,
	// nil when the claim is absent or null, so a present empty profile is
	// told from no profile. resolveProfile fills Profile and
	// profilePresent from RawProfile.
	RawProfile             cbor.RawMessage `cbor:"265,keyasint"`
	Profile                *string         `cbor:"-"`
	Challenge              []byte          `cbor:"10,keyasint"`
	Personalization        []byte          `cbor:"44235,keyasint"`
	HashAlgorithm          string          `cbor:"44236,keyasint"`
	PublicKey              []byte          `cbor:"44237,keyasint"`
	InitialMeasurement     []byte          `cbor:"44238,keyasint"`
	ExtensibleMeasurements [][]byte        `cbor:"44239,keyasint"`
	PublicKeyHashAlgorithm string          `cbor:"44240,keyasint"`

	profilePresent bool
}

type swComponent struct {
	Type          string `cbor:"1,keyasint,omitempty"`
	Measurement   []byte `cbor:"2,keyasint"`
	Version       string `cbor:"4,keyasint,omitempty"`
	SignerID      []byte `cbor:"5,keyasint"`
	HashAlgorithm string `cbor:"6,keyasint,omitempty"`
}

type platformClaims struct {
	Profile             string        `cbor:"265,keyasint"`
	Challenge           []byte        `cbor:"10,keyasint"`
	InstanceID          []byte        `cbor:"256,keyasint"`
	Lifecycle           *uint64       `cbor:"2395,keyasint"`
	ImplementationID    []byte        `cbor:"2396,keyasint"`
	SwComponents        []swComponent `cbor:"2399,keyasint"`
	VerificationService string        `cbor:"2400,keyasint,omitempty"`
	Config              []byte        `cbor:"2401,keyasint"`
	HashAlgorithm       string        `cbor:"2402,keyasint"`
}

// hashes maps the CCA hash algorithm names to their hashes.
var hashes = map[string]crypto.Hash{
	"sha-256": crypto.SHA256,
	"sha-384": crypto.SHA384,
	"sha-512": crypto.SHA512,
}

// Verify verifies a CCA attestation token against the vendor roots and
// returns its claims. It refuses a token whose chain breaks anywhere:
// a CPAK certificate that does not chain to a vendor root
// (ErrPlatformChain), a platform or realm token not signed by its key
// (ErrSignature), or a RAK the platform challenge does not bind
// (ErrRealmBinding).
func Verify(token []byte, opts VerifyOptions) (*Evidence, error) {
	if opts.Roots == nil {
		return nil, &errs.Detail{Err: ErrTrustSource, Detail: "no vendor root"}
	}
	if len(opts.PlatformChain) == 0 || opts.PlatformChain[0] == nil {
		return nil, &errs.Detail{Err: ErrTrustSource, Detail: "no CPAK certificate"}
	}
	if len(opts.Challenge) == 0 && !opts.SkipChallenge {
		return nil, ErrNoChallenge
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	coll, err := parseCollection(token)
	if err != nil {
		return nil, err
	}

	cpak, err := verifyPlatformChain(opts.Roots, opts.PlatformChain, now)
	if err != nil {
		return nil, err
	}
	platformMsg, err := parseSign1(coll.Platform, "platform token")
	if err != nil {
		return nil, err
	}
	if err := verifySign1(platformMsg, cpak, "platform token"); err != nil {
		return nil, err
	}
	var platform platformClaims
	if err := decodeClaims(platformMsg.Payload, &platform, "platform claims"); err != nil {
		return nil, err
	}
	if err := platform.check(); err != nil {
		return nil, err
	}
	if err := appraiseLifecycle(*platform.Lifecycle); err != nil {
		return nil, err
	}

	realmMsg, err := parseSign1(coll.Realm, "realm token")
	if err != nil {
		return nil, err
	}
	var realm realmClaims
	if err := decodeClaims(realmMsg.Payload, &realm, "realm claims"); err != nil {
		return nil, err
	}
	if err := realm.resolveProfile(); err != nil {
		return nil, err
	}
	legacy := platform.Profile == profilePlatformLegacy
	if legacy && !opts.AllowLegacyProfile {
		return nil, &errs.Joined{Lead: ErrMalformed, Detail: fmt.Sprintf("platform profile %q", platform.Profile), Cause: errLegacyProfile}
	}
	if err := realm.check(legacy); err != nil {
		return nil, err
	}
	if err := bindRealmKey(&realm, platform.Challenge); err != nil {
		return nil, err
	}
	rak, err := parseRealmKey(realm.PublicKey, legacy)
	if err != nil {
		return nil, err
	}
	if err := verifySign1(realmMsg, rak, "realm token"); err != nil {
		return nil, err
	}

	if len(opts.Challenge) != 0 && subtle.ConstantTimeCompare(opts.Challenge, realm.Challenge) != 1 {
		return nil, ErrChallenge
	}

	return buildEvidence(&platform, &realm), nil
}

func parseCollection(token []byte) (*collection, error) {
	if len(token) == 0 {
		return nil, &errs.Detail{Err: ErrMalformed, Detail: "empty token"}
	}
	var tag cbor.RawTag
	if err := decMode.Unmarshal(token, &tag); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	if tag.Number != tagCCAToken {
		return nil, &errs.Detail{Err: ErrMalformed, Detail: fmt.Sprintf("CBOR tag %d, want %d", tag.Number, tagCCAToken)}
	}
	var raw map[int]cbor.RawMessage
	if err := decMode.Unmarshal(tag.Content, &raw); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Detail: "collection", Cause: err}
	}
	for k := range raw {
		if k != collectionPlatform && k != collectionRealm {
			return nil, &errs.Detail{Err: ErrMalformed, Detail: fmt.Sprintf("unknown collection entry %d", k)}
		}
	}
	var coll collection
	if err := decMode.Unmarshal(tag.Content, &coll); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Detail: "collection", Cause: err}
	}
	if len(coll.Platform) == 0 || len(coll.Realm) == 0 {
		return nil, &errs.Detail{Err: ErrMalformed, Detail: "collection lacks the platform or realm token"}
	}
	return &coll, nil
}

func verifyPlatformChain(roots *x509.CertPool, chain []*x509.Certificate, now time.Time) (crypto.PublicKey, error) {
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		if c != nil {
			intermediates.AddCert(c)
		}
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, &errs.Joined{Lead: ErrPlatformChain, Cause: err}
	}
	return chain[0].PublicKey, nil
}

func parseSign1(data []byte, what string) (*cose.Sign1Message, error) {
	msg := cose.NewSign1Message()
	if err := msg.UnmarshalCBOR(data); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Detail: what, Cause: err}
	}
	return msg, nil
}

func verifySign1(msg *cose.Sign1Message, key crypto.PublicKey, what string) error {
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil {
		return &errs.Joined{Lead: ErrMalformed, Detail: what, Cause: err}
	}
	verifier, err := cose.NewVerifier(alg, key)
	if err != nil {
		return &errs.Joined{Lead: ErrSignature, Detail: what, Cause: err}
	}
	if err := msg.Verify(nil, verifier); err != nil {
		return &errs.Joined{Lead: ErrSignature, Detail: what, Cause: err}
	}
	return nil
}

func decodeClaims(payload []byte, v any, what string) error {
	if err := decMode.Unmarshal(payload, v); err != nil {
		return &errs.Joined{Lead: ErrMalformed, Detail: what, Cause: err}
	}
	return nil
}

// resolveProfile reads the realm profile from the raw claim 265 the
// claims decode kept: the claim is present whenever its key is, whatever
// its value, and a present value is text or null.
func (r *realmClaims) resolveProfile() error {
	r.profilePresent = r.RawProfile != nil
	if !r.profilePresent {
		return nil
	}
	if err := decMode.Unmarshal(r.RawProfile, &r.Profile); err != nil {
		return &errs.Joined{Lead: ErrMalformed, Detail: "realm profile", Cause: err}
	}
	return nil
}

func malformed(format string, args ...any) error {
	return &errs.Detail{Err: ErrMalformed, Detail: fmt.Sprintf(format, args...)}
}

// check validates the realm claims. legacy is true under the legacy
// platform profile, whose realm token carries no profile claim: a present
// one, even empty or null, is refused.
func (r *realmClaims) check(legacy bool) error {
	switch {
	case legacy && r.Profile != nil:
		return malformed("realm profile %q present under the legacy platform profile", *r.Profile)
	case legacy && r.profilePresent:
		return malformed("null realm profile present under the legacy platform profile")
	case !legacy && r.Profile == nil:
		return malformed("no realm profile under platform profile %q", ProfilePlatform)
	case !legacy && *r.Profile != ProfileRealm:
		return malformed("realm profile %q under platform profile of the other version", *r.Profile)
	}
	if len(r.Challenge) != 64 {
		return malformed("realm challenge is %d bytes, want 64", len(r.Challenge))
	}
	if len(r.Personalization) != 64 {
		return malformed("realm personalization value is %d bytes, want 64", len(r.Personalization))
	}
	h, ok := hashes[r.HashAlgorithm]
	if !ok {
		return malformed("realm hash algorithm %q", r.HashAlgorithm)
	}
	if len(r.InitialMeasurement) != h.Size() {
		return malformed("realm initial measurement is %d bytes, want %d", len(r.InitialMeasurement), h.Size())
	}
	if len(r.ExtensibleMeasurements) != 4 {
		return malformed("%d realm extensible measurements, want 4", len(r.ExtensibleMeasurements))
	}
	for i, m := range r.ExtensibleMeasurements {
		if len(m) != h.Size() {
			return malformed("realm extensible measurement %d is %d bytes, want %d", i, len(m), h.Size())
		}
	}
	if len(r.PublicKey) == 0 {
		return malformed("realm token carries no RAK")
	}
	if _, ok := hashes[r.PublicKeyHashAlgorithm]; !ok {
		return malformed("RAK hash algorithm %q", r.PublicKeyHashAlgorithm)
	}
	return nil
}

func (p *platformClaims) check() error {
	if p.Profile != ProfilePlatform && p.Profile != profilePlatformLegacy {
		return malformed("platform profile %q", p.Profile)
	}
	switch len(p.Challenge) {
	case 32, 48, 64:
	default:
		return malformed("platform challenge is %d bytes", len(p.Challenge))
	}
	if len(p.ImplementationID) != 32 {
		return malformed("platform implementation ID is %d bytes, want 32", len(p.ImplementationID))
	}
	if len(p.InstanceID) != 33 || p.InstanceID[0] != 0x01 {
		return malformed("platform instance ID is not a 33-byte RAND UEID")
	}
	if p.Lifecycle == nil {
		return malformed("platform token carries no security lifecycle")
	}
	if p.Config == nil {
		return malformed("platform token carries no configuration")
	}
	if _, ok := hashes[p.HashAlgorithm]; !ok {
		return malformed("platform hash algorithm %q", p.HashAlgorithm)
	}
	if len(p.SwComponents) == 0 {
		return malformed("platform token carries no software components")
	}
	for i, c := range p.SwComponents {
		if len(c.Measurement) == 0 || len(c.SignerID) == 0 {
			return malformed("platform software component %d lacks its measurement or signer ID", i)
		}
	}
	return nil
}

// The CCA platform security lifecycle states (Arm CCA platform token
// profile; RMM specification, "CCA platform lifecycle"): the high byte
// names the state, the low byte is IMPLEMENTATION DEFINED.
const (
	lifecycleUnknown                     = 0x0000
	lifecycleAssemblyAndTest             = 0x1000
	lifecyclePlatformRoTProvisioning     = 0x2000
	lifecycleSecured                     = 0x3000
	lifecycleNonPlatformRoTDebug         = 0x4000
	lifecycleRecoverablePlatformRoTDebug = 0x5000
	lifecycleDecommissioned              = 0x6000
)

// appraiseLifecycle admits only the secured state (0x3000 to 0x30ff). A
// platform in any other state (unknown, assembly and test, RoT
// provisioning, either debug state, decommissioned, or a value the
// profile does not define) does not vouch for its measurements.
func appraiseLifecycle(state uint64) error {
	if state&^0xff == lifecycleSecured {
		return nil
	}
	name := "undefined"
	switch state &^ 0xff {
	case lifecycleUnknown:
		name = "unknown"
	case lifecycleAssemblyAndTest:
		name = "assembly and test"
	case lifecyclePlatformRoTProvisioning:
		name = "CCA platform RoT provisioning"
	case lifecycleNonPlatformRoTDebug:
		name = "non-CCA platform RoT debug"
	case lifecycleRecoverablePlatformRoTDebug:
		name = "recoverable CCA platform RoT debug"
	case lifecycleDecommissioned:
		name = "decommissioned"
	}
	return &errs.Detail{Err: ErrLifecycle, Detail: fmt.Sprintf("lifecycle 0x%04x (%s)", state, name)}
}

// bindRealmKey checks the platform challenge is the hash of the realm
// token's RAK claim, the link from the platform token to the realm token.
func bindRealmKey(r *realmClaims, platformChallenge []byte) error {
	h := hashes[r.PublicKeyHashAlgorithm].New()
	h.Write(r.PublicKey)
	if subtle.ConstantTimeCompare(h.Sum(nil), platformChallenge) != 1 {
		return &errs.Detail{Err: ErrRealmBinding, Detail: "platform challenge is not the hash of the RAK"}
	}
	return nil
}

func parseRealmKey(raw []byte, legacy bool) (crypto.PublicKey, error) {
	if legacy {
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), raw)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrMalformed, Detail: "RAK (raw P-384 point)", Cause: errors.Join(errRealmKey, err)}
		}
		return pub, nil
	}
	var key cose.Key
	if err := key.UnmarshalCBOR(raw); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Detail: "RAK", Cause: errors.Join(errRealmKey, err)}
	}
	pub, err := key.PublicKey()
	if err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Detail: "RAK", Cause: errors.Join(errRealmKey, err)}
	}
	return pub, nil
}

func buildEvidence(p *platformClaims, r *realmClaims) *Evidence {
	ev := &Evidence{
		PlatformProfile:     p.Profile,
		RealmHashAlgorithm:  r.HashAlgorithm,
		PlatformLifecycle:   *p.Lifecycle,
		VerificationService: p.VerificationService,
		RealmChallenge:      r.Challenge,
	}
	if r.Profile != nil {
		ev.RealmProfile = *r.Profile
	}
	add := func(name string, class Class, value []byte) {
		ev.Claims = append(ev.Claims, Claim{Name: name, Class: class, Value: value})
	}
	add(ClaimRealmInitialMeasurement, ClassMeasured, r.InitialMeasurement)
	for i, m := range r.ExtensibleMeasurements {
		add(ClaimRealmExtensibleMeasurement+strconv.Itoa(i), ClassRuntime, m)
	}
	add(ClaimRealmPersonalization, ClassConfigured, r.Personalization)
	for i, c := range p.SwComponents {
		label := c.Type
		if label == "" {
			label = strconv.Itoa(i)
		}
		add(ClaimPlatformSwComponent+label, ClassMeasured, c.Measurement)
	}
	add(ClaimPlatformConfig, ClassConfigured, p.Config)
	add(ClaimPlatformImplementationID, ClassIdentity, p.ImplementationID)
	add(ClaimPlatformInstanceID, ClassIdentity, p.InstanceID)
	return ev
}
