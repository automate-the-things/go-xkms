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

package results

import (
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// EARProfile is the eat_profile of an EAT Attestation Result. The EARs of
// this package follow draft-ietf-rats-ear-00; this constant and the json tags
// of EAR, EARAppraisal and EARVerifierID are the only places that spell the
// revision's profile and claim names.
const EARProfile = "tag:github.com,2023:veraison/ear"

// EARMediaType is the JWS "typ" of a signed EAR, the JWT form of an EAT
// (application/eat+jwt without its "application/" prefix, RFC 7515
// section 4.1.9). It differs from MediaType, so neither verifier accepts
// the other's token.
const EARMediaType = "eat+jwt"

// EARDeveloper is the developer of the Verifier, in every EAR's
// ear.verifier-id.
const EARDeveloper = "https://github.com/jeremyhahn/go-xkms"

// EARSubmodDICE is the name of the submodule that carries the appraisal of
// a DICE device's evidence.
const EARSubmodDICE = "dice"

// ErrNoDICEAppraisal is returned for DICE evidence that carries no
// trusted-firmware claims set: only that profile's evidence is appraised
// against the references and endorsements of a model
// (docs/dice-device-identity/eat-profile.md section 4.4), so only it has
// an EAR.
var ErrNoDICEAppraisal = errors.New("results: the DICE evidence carries no appraised trusted-firmware claims set")

// xkmsModule is the module path of go-xkms, which the build info is searched
// for.
const xkmsModule = "github.com/jeremyhahn/go-xkms"

// valueExecutablesBoot is the AR4SI executables claim that only approved
// executables were loaded during boot. ValueAffirming would extend that to
// what ran after boot, which DICE's layer measurements do not cover.
const valueExecutablesBoot Value = 3

// EARVerifierID is an EAR's ear.verifier-id: who wrote the Verifier and
// which build of it appraised the evidence.
type EARVerifierID struct {
	Build     string `json:"build"`
	Developer string `json:"developer"`
}

// EARAppraisal is the appraisal of one submodule of an EAR.
type EARAppraisal struct {
	// Nonce is the challenge the appraised evidence answered, and Ueid the
	// UEID that evidence states (type byte included), each as unpadded
	// base64url, the JSON form of these claims (RFC 9711 sections 4.1 and
	// 4.2.1). They tie the appraisal to one device and one challenge.
	Nonce string `json:"eat_nonce"`
	Ueid  string `json:"ueid"`
	// Status is the worst tier of the vector's claims (ear.status).
	Status Tier `json:"ear.status"`
	// TrustVector is the trustworthiness vector
	// (ear.trustworthiness-vector, draft-ietf-rats-ar4si).
	TrustVector TrustVector `json:"ear.trustworthiness-vector"`
	// CryptoTier is the crypto tier endorsed for the device's model, the
	// tier its hardware claim was appraised against (eat-profile.md
	// sections 4.1 and 4.4); nil when no endorsement covered the model.
	CryptoTier *dice.CryptoTier `json:"go-xkms.crypto-tier,omitempty"`
}

// EAR is an EAT Attestation Result: the registered claims of a JWT, the
// EAR claims and the tenant the result was issued for.
type EAR struct {
	Profile    string                  `json:"eat_profile"`
	ID         string                  `json:"jti"`
	Issuer     string                  `json:"iss"`
	Tenant     string                  `json:"tenant"`
	IssuedAt   int64                   `json:"iat"`
	ExpiresAt  int64                   `json:"exp"`
	VerifierID EARVerifierID           `json:"ear.verifier-id"`
	Submods    map[string]EARAppraisal `json:"submods"`
}

// EARExpected is what a relying party expects of an EAR it verifies.
type EARExpected struct {
	// Issuer and Tenant are the EAR's iss and tenant. Both are required.
	Issuer string
	Tenant string
	// Nonce is the challenge sent to the device and Ueid the device's UEID,
	// type byte included. At least one is required, and each one set must
	// match every submodule. With Ueid set, every submodule must also affirm
	// instance-identity, the claim that the Verifier compared the ueid. With
	// Nonce alone, that claim is not required.
	Nonce []byte
	Ueid  []byte
}

// earBytes is the JSON form of an EAR's binary claim.
func earBytes(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DICEAppraisal is the EAR appraisal of ev, the evidence dice.Verify
// returned for a trusted-firmware claims set. Verify returns such evidence
// only when the chain is anchored (to a configured root, or by the key the
// caller holds for the leaf's issuer) and every layer matched the
// references of the model the device is registered as, so the vector's
// executables claim is that approved executables were loaded at boot. It
// affirms instance-identity only when the ueid the leaf states equals the
// one the caller expected (ev.UeidMatched); its hardware claim is ev.Hardware's, and the
// endorsed tier travels beside it. Nothing else is claimed: the operational
// flags a caller permitted are its own policy. The appraisal names the
// device's ueid and the nonce it answered.
//
// Evidence without a trusted-firmware claims set is ErrNoDICEAppraisal.
// Evidence without a nonce or a ueid, a hardware claim AppraiseHardware never
// makes, a hardware claim without an endorsement and an endorsement without
// a hardware claim are ErrInvalidResult.
func DICEAppraisal(ev *dice.Evidence) (EARAppraisal, error) {
	if ev == nil || ev.ClaimsTrustedFirmware == nil {
		return EARAppraisal{}, ErrNoDICEAppraisal
	}
	if ev.Claims == nil || len(ev.Claims.Nonce) == 0 {
		return EARAppraisal{}, fmt.Errorf("%w: the DICE evidence has no nonce", ErrInvalidResult)
	}
	if len(ev.ClaimsTrustedFirmware.Ueid) == 0 {
		return EARAppraisal{}, fmt.Errorf("%w: the DICE evidence has no ueid", ErrInvalidResult)
	}
	var hardware Value
	switch ev.Hardware.Claim {
	case dice.HardwareNoClaim:
		hardware = ValueNoClaim
	case dice.HardwareAffirming:
		hardware = ValueAffirming
	case dice.HardwareContraindicated:
		hardware = ValueContraindicated
	default:
		return EARAppraisal{}, fmt.Errorf("%w: unknown DICE hardware claim %d", ErrInvalidResult, ev.Hardware.Claim)
	}
	v := TrustVector{Executables: valueExecutablesBoot, Hardware: hardware}
	if ev.UeidMatched {
		// Affirming means that the ueid the leaf states equals the expected
		// one, under a chain the caller anchored.
		v.InstanceIdentity = ValueAffirming
	}
	a := EARAppraisal{
		Nonce:       earBytes(ev.Claims.Nonce),
		Ueid:        earBytes(ev.ClaimsTrustedFirmware.Ueid),
		Status:      v.Status(),
		TrustVector: v,
	}
	if ev.Hardware.Endorsed {
		tier := ev.Hardware.Tier
		a.CryptoTier = &tier
	}
	if err := a.checkHardware(); err != nil {
		return EARAppraisal{}, err
	}
	return a, nil
}

// checkHardware holds the hardware claim and the endorsed tier to each other:
// AppraiseHardware makes a claim exactly when an endorsement covered the
// model, so one without the other contradicts itself, and the tier is one
// the Verifier knows.
func (a EARAppraisal) checkHardware() error {
	if (a.TrustVector.Hardware != ValueNoClaim) != (a.CryptoTier != nil) {
		return fmt.Errorf("%w: hardware claim %d and crypto tier endorsed %t contradict each other",
			ErrInvalidResult, a.TrustVector.Hardware, a.CryptoTier != nil)
	}
	if a.CryptoTier != nil {
		if _, known := a.CryptoTier.RootType(); !known {
			return fmt.Errorf("%w: %w: %s", ErrInvalidResult, dice.ErrUnknownCryptoTier, a.CryptoTier)
		}
	}
	return nil
}

// IssueDICE signs the EAR of ev, the evidence dice.Verify returned, for
// tenant: one submodule, EARSubmodDICE, carrying DICEAppraisal(ev). It
// returns the EAR and its compact JWS of type EARMediaType, signed like a
// layer result and valid for the issuer's lifetime.
func (i *Issuer) IssueDICE(tenant string, ev *dice.Evidence) (*EAR, string, error) {
	if tenant == "" {
		return nil, "", fmt.Errorf("%w: no tenant", ErrInvalidResult)
	}
	a, err := DICEAppraisal(ev)
	if err != nil {
		return nil, "", err
	}
	id := make([]byte, 16)
	if _, err := io.ReadFull(i.random, id); err != nil {
		return nil, "", fmt.Errorf("results: EAR identifier: %w", err)
	}
	now := i.now().UTC()
	ear := &EAR{
		Profile:    EARProfile,
		ID:         hex.EncodeToString(id),
		Issuer:     i.name,
		Tenant:     tenant,
		IssuedAt:   now.Unix(),
		ExpiresAt:  now.Add(i.lifetime).Unix(),
		VerifierID: EARVerifierID{Build: i.verifierBuild(), Developer: EARDeveloper},
		Submods:    map[string]EARAppraisal{EARSubmodDICE: a},
	}
	payload, err := json.Marshal(ear)
	if err != nil {
		return nil, "", fmt.Errorf("results: encode EAR: %w", err)
	}
	token, err := signTyped(i.key, i.alg, EARMediaType, payload)
	if err != nil {
		return nil, "", fmt.Errorf("results: sign EAR: %w", err)
	}
	return ear, token, nil
}

// verifierBuild names the build of go-xkms that appraised the evidence: the
// issuer's configured version, else the go-xkms module's in the build info.
func (i *Issuer) verifierBuild() string {
	version := i.verifierVersion
	if version == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			version = xkmsVersion(bi)
		}
	}
	if version == "" {
		version = "(unknown)"
	}
	return "go-xkms " + version
}

// xkmsVersion is the version of the go-xkms module in bi, as the main module
// or as a dependency of a host program, whose own version it never returns.
// It is empty when bi names no version of go-xkms.
func xkmsVersion(bi *debug.BuildInfo) string {
	if bi.Main.Path == xkmsModule {
		return bi.Main.Version
	}
	for _, dep := range bi.Deps {
		if dep.Path != xkmsModule {
			continue
		}
		if dep.Replace != nil {
			return dep.Replace.Version
		}
		return dep.Version
	}
	return ""
}

// VerifyEAR checks token as VerifyWithKeys does, as an EAR: of type
// EARMediaType, with a kid, the EAR profile, an iat after 1970, an exp after
// the iat, a verifier id, the issuer and tenant want names, the
// EARSubmodDICE submodule and, in every submodule, the nonce and ueid want
// names, an affirming instance-identity claim when want names a ueid, a
// status that is its vector's worst claim, and a crypto tier the Verifier
// knows exactly when it makes a hardware claim. Any status other than the
// worst claim is refused, a lower one too, which is stricter than the draft.
// A want without an issuer, without a tenant or with neither a nonce nor a
// ueid is ErrInvalidResult, as is every mismatch. A layer result is not an
// EAR and is refused, as an EAR is by VerifyWithKeys.
func VerifyEAR(token string, keys []crypto.PublicKey, sig cryptoagility.Name, now time.Time, want EARExpected) (*EAR, error) {
	if want.Issuer == "" || want.Tenant == "" {
		return nil, fmt.Errorf("%w: no expected issuer or tenant", ErrInvalidResult)
	}
	if len(want.Nonce) == 0 && len(want.Ueid) == 0 {
		return nil, fmt.Errorf("%w: no expected nonce or ueid", ErrInvalidResult)
	}
	return verifyWithKeys(token, keys, sig, EARMediaType, func(obj *jose.JSONWebSignature, pub crypto.PublicKey) (*EAR, error) {
		return verifyEAR(obj, pub, now, want)
	})
}

func verifyEAR(obj *jose.JSONWebSignature, pub crypto.PublicKey, now time.Time, want EARExpected) (*EAR, error) {
	payload, err := obj.Verify(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResult, err)
	}
	var ear EAR
	if err := json.Unmarshal(payload, &ear); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResult, err)
	}
	if ear.Profile != EARProfile {
		return nil, fmt.Errorf("%w: eat_profile %q is not %q", ErrInvalidResult, ear.Profile, EARProfile)
	}
	if ear.IssuedAt <= 0 {
		return nil, fmt.Errorf("%w: no issue time", ErrInvalidResult)
	}
	if ear.ExpiresAt <= ear.IssuedAt {
		return nil, fmt.Errorf("%w: its expiry is not after its issue time", ErrInvalidResult)
	}
	t := now.Unix()
	if t >= ear.ExpiresAt {
		return nil, fmt.Errorf("%w: expired", ErrInvalidResult)
	}
	if t < ear.IssuedAt {
		return nil, fmt.Errorf("%w: issued in the future", ErrInvalidResult)
	}
	if ear.VerifierID.Build == "" || ear.VerifierID.Developer == "" {
		return nil, fmt.Errorf("%w: no verifier id", ErrInvalidResult)
	}
	if ear.Issuer != want.Issuer {
		return nil, fmt.Errorf("%w: issuer %q is not %q", ErrInvalidResult, ear.Issuer, want.Issuer)
	}
	if ear.Tenant != want.Tenant {
		return nil, fmt.Errorf("%w: tenant %q is not %q", ErrInvalidResult, ear.Tenant, want.Tenant)
	}
	if _, ok := ear.Submods[EARSubmodDICE]; !ok {
		return nil, fmt.Errorf("%w: no %q submodule", ErrInvalidResult, EARSubmodDICE)
	}
	for name, a := range ear.Submods {
		if err := a.verify(want); err != nil {
			return nil, fmt.Errorf("submodule %q: %w", name, err)
		}
	}
	return &ear, nil
}

// verify checks one submodule of a signed EAR against want.
func (a EARAppraisal) verify(want EARExpected) error {
	if a.Nonce == "" || a.Ueid == "" {
		return fmt.Errorf("%w: no nonce or no ueid", ErrInvalidResult)
	}
	if len(want.Nonce) > 0 && a.Nonce != earBytes(want.Nonce) {
		return fmt.Errorf("%w: the nonce is not the expected one", ErrInvalidResult)
	}
	if len(want.Ueid) > 0 {
		if a.Ueid != earBytes(want.Ueid) {
			return fmt.Errorf("%w: ueid %q is not the expected device's", ErrInvalidResult, a.Ueid)
		}
		if a.TrustVector.InstanceIdentity.Tier() != TierAffirming {
			return fmt.Errorf("%w: no affirming instance-identity claim for the expected ueid", ErrInvalidResult)
		}
	}
	if a.Status != a.TrustVector.Status() {
		return fmt.Errorf("%w: status does not match the trust vector", ErrInvalidResult)
	}
	return a.checkHardware()
}
