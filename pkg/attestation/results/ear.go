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

// EARProfile is the eat_profile of an EAT Attestation Result
// (draft-ietf-rats-ear).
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

// EARVerifierID is an EAR's ear.verifier-id: who wrote the Verifier and
// which build of it appraised the evidence.
type EARVerifierID struct {
	Build     string `json:"build"`
	Developer string `json:"developer"`
}

// EARAppraisal is the appraisal of one submodule of an EAR.
type EARAppraisal struct {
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

// DICEAppraisal is the EAR appraisal of ev, the evidence dice.Verify
// returned for a trusted-firmware claims set. Verify returns such evidence
// only when the chain is anchored (to a configured root, or by the key the
// caller holds for the leaf's issuer) and every layer matched the
// references of the model the device is registered as, so the vector
// affirms instance-identity and executables; its hardware claim is
// ev.Hardware's, and the endorsed tier travels beside it. Nothing else is
// claimed: the operational flags a caller permitted are its own policy.
// Evidence without a trusted-firmware claims set is ErrNoDICEAppraisal, and
// a hardware claim AppraiseHardware never makes is ErrInvalidResult.
func DICEAppraisal(ev *dice.Evidence) (EARAppraisal, error) {
	if ev == nil || ev.ClaimsTrustedFirmware == nil {
		return EARAppraisal{}, ErrNoDICEAppraisal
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
	v := TrustVector{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Hardware: hardware}
	a := EARAppraisal{Status: v.Status(), TrustVector: v}
	if ev.Hardware.Endorsed {
		if _, known := ev.Hardware.Tier.RootType(); !known {
			return EARAppraisal{}, fmt.Errorf("%w: %w: %s", ErrInvalidResult, dice.ErrUnknownCryptoTier, ev.Hardware.Tier)
		}
		tier := ev.Hardware.Tier
		a.CryptoTier = &tier
	}
	return a, nil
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
		VerifierID: EARVerifierID{Build: verifierBuild(), Developer: EARDeveloper},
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

// verifierBuild names the build of go-xkms that runs, from the main
// module's version.
func verifierBuild() string {
	version := "(unknown)"
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		version = bi.Main.Version
	}
	return "go-xkms " + version
}

// VerifyEAR checks token as VerifyWithKeys does, as an EAR: of type
// EARMediaType, with the EAR profile, a verifier id, a tenant, at least one
// submodule and, in each, a status that is its vector's worst claim and a
// crypto tier the Verifier knows. A layer result is not an EAR and is
// refused, as an EAR is by VerifyWithKeys.
func VerifyEAR(token string, keys []crypto.PublicKey, sig cryptoagility.Name, now time.Time) (*EAR, error) {
	return verifyWithKeys(token, keys, sig, EARMediaType, func(obj *jose.JSONWebSignature, pub crypto.PublicKey) (*EAR, error) {
		return verifyEAR(obj, pub, now)
	})
}

func verifyEAR(obj *jose.JSONWebSignature, pub crypto.PublicKey, now time.Time) (*EAR, error) {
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
	if ear.Tenant == "" {
		return nil, fmt.Errorf("%w: no tenant", ErrInvalidResult)
	}
	if len(ear.Submods) == 0 {
		return nil, fmt.Errorf("%w: no submodule", ErrInvalidResult)
	}
	for name, a := range ear.Submods {
		if a.Status != a.TrustVector.Status() {
			return nil, fmt.Errorf("%w: submodule %q: status does not match the trust vector", ErrInvalidResult, name)
		}
		if a.CryptoTier != nil {
			if _, known := a.CryptoTier.RootType(); !known {
				return nil, fmt.Errorf("%w: submodule %q: %w: %s", ErrInvalidResult, name, dice.ErrUnknownCryptoTier, a.CryptoTier)
			}
		}
	}
	return &ear, nil
}
