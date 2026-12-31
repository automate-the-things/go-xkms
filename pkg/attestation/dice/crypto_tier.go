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

package dice

import (
	"bytes"
	"encoding/hex"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// CryptoTier is the crypto tier a model's provisioner endorses for it: where
// the device's keys live (docs/dice-device-identity/eat-profile.md section
// 4.1). It is never a device claim. The values mirror trusted-firmware's
// tfw_crypto_tier_t, extend and never renumber, and name categories, not a
// ranking: a tier is compared for equality, never as "at least".
type CryptoTier uint8

const (
	// CryptoTierNone is an unattested model.
	CryptoTierNone CryptoTier = 0
	// CryptoTierSoftware keeps its keys in flash behind lock bits; the
	// device reports notSecure.
	CryptoTierSoftware CryptoTier = 1
	// CryptoTierSecureElement holds a non-exportable key in a secure
	// element: ATECC608A, OPTIGA, ESP32 eFuse HMAC.
	CryptoTierSecureElement CryptoTier = 2
	// CryptoTierTPM is a TPM 2.0 with a manufacturer EK chain.
	CryptoTierTPM CryptoTier = 3
	// CryptoTierTrustZone holds the key on the TrustZone secure side:
	// RP2350, STM32H5 under TF-M.
	CryptoTierTrustZone CryptoTier = 4
	// CryptoTierSoCEnclave holds the key in the SoC's own enclave:
	// EdgeLock ELE.
	CryptoTierSoCEnclave CryptoTier = 5
)

// cryptoTierRootTypes is section 4.2: the root type the alias chain of a
// device of each tier declares. A tier absent from it is unknown.
var cryptoTierRootTypes = map[CryptoTier]RootType{
	CryptoTierNone:          RootTypeUnreported,
	CryptoTierSoftware:      RootTypeSoftware,
	CryptoTierSecureElement: RootTypeHardware,
	CryptoTierTPM:           RootTypeHardware,
	CryptoTierTrustZone:     RootTypeHardware,
	CryptoTierSoCEnclave:    RootTypeHardware,
}

var cryptoTierNames = map[CryptoTier]string{
	CryptoTierNone:          "none",
	CryptoTierSoftware:      "software",
	CryptoTierSecureElement: "secure element",
	CryptoTierTPM:           "TPM 2.0",
	CryptoTierTrustZone:     "TrustZone",
	CryptoTierSoCEnclave:    "SoC enclave",
}

// String names the tier as section 4.1's table does, or its number when the
// tier is unknown.
func (t CryptoTier) String() string {
	if name, known := cryptoTierNames[t]; known {
		return name
	}
	return "unknown tier " + strconv.Itoa(int(t))
}

// RootType is the root type a chain of this tier declares (section 4.2), and
// false for a tier this verifier does not know.
func (t CryptoTier) RootType() (RootType, bool) {
	root, known := cryptoTierRootTypes[t]
	return root, known
}

// Model is a device model: the (oemid, hwmodel) pair of the trusted-firmware
// profile (section 3).
type Model struct {
	OEMID   OEMID
	HWModel []byte
}

func (m Model) equal(other Model) bool {
	return m.OEMID.equal(other.OEMID) && bytes.Equal(m.HWModel, other.HWModel)
}

func (m Model) String() string {
	return "oemid " + m.OEMID.String() + ", hwmodel " + hex.EncodeToString(m.HWModel)
}

// TierEndorsement is one model's endorsed crypto tier (section 4.3). The
// caller builds it only from a CoRIM that verified under a signer it trusts
// to endorse that model (section 4.4, point 1): AppraiseHardware takes every
// endorsement it is given as authorized.
type TierEndorsement struct {
	Model Model
	Tier  CryptoTier
}

// HardwareClaim is the value of the EAR trustworthiness vector's hardware
// claim (draft-ietf-rats-ar4si).
type HardwareClaim int8

const (
	// HardwareNoClaim states nothing: no authorized endorsement covers the
	// model, or no binding names the device's model.
	HardwareNoClaim HardwareClaim = 0
	// HardwareAffirming states the device is of its bound model and its
	// chain agrees with that model's endorsed tier.
	HardwareAffirming HardwareClaim = 2
	// HardwareContraindicated states the device's claims or root type
	// disagree with its bound model or that model's endorsed tier.
	HardwareContraindicated HardwareClaim = 96
)

// HardwareAppraisal is the outcome of AppraiseHardware: the hardware claim
// and, when an endorsement covered the bound model, the endorsed tier, which
// the EAR carries beside the claim as the appraised tier. Whether a fleet
// accepts a tier is the relying party's policy.
type HardwareAppraisal struct {
	Claim HardwareClaim
	// Endorsed is true when an endorsement covered the bound model; Tier is
	// meaningful only then.
	Endorsed bool
	Tier     CryptoTier
}

// AppraiseHardware appraises a verified trusted-firmware claims set's
// hardware as section 4.4 says. bound is the model the device is bound to by
// something other than its own claims, such as its provisioning record; nil
// means no binding, and the device is then never affirmed on the strength of
// the model it claims. rootType is the root type read from the chain's
// verified paths (RootTypeFromPaths). The claim is affirming when an
// endorsement covers the bound model, the claims name that model byte for
// byte and the root type is the tier's (section 4.2); contraindicated when
// an endorsement covers the bound model and the claims or the root type
// disagree; and no claim otherwise.
//
// An endorsement with a tier this verifier does not know is refused with
// ErrUnknownCryptoTier, and two endorsements of the bound model with
// different tiers with ErrConflictingTierEndorsement: neither is read as
// some tier.
func AppraiseHardware(claims *ClaimsSetTrustedFirmware, rootType RootType, bound *Model, endorsements []TierEndorsement) (HardwareAppraisal, error) {
	if claims == nil {
		return HardwareAppraisal{}, ErrNilClaimsSet
	}
	for _, endorsement := range endorsements {
		if _, known := endorsement.Tier.RootType(); !known {
			return HardwareAppraisal{}, &errs.Detail{
				Err:    ErrUnknownCryptoTier,
				Detail: "the endorsement of " + endorsement.Model.String() + " names tier " + strconv.Itoa(int(endorsement.Tier)),
			}
		}
	}
	if bound == nil {
		return HardwareAppraisal{Claim: HardwareNoClaim}, nil
	}

	var endorsed *TierEndorsement
	for i := range endorsements {
		if !endorsements[i].Model.equal(*bound) {
			continue
		}
		if endorsed != nil && endorsed.Tier != endorsements[i].Tier {
			return HardwareAppraisal{}, &errs.Detail{
				Err:    ErrConflictingTierEndorsement,
				Detail: bound.String() + " is endorsed as " + endorsed.Tier.String() + " and as " + endorsements[i].Tier.String(),
			}
		}
		endorsed = &endorsements[i]
	}
	if endorsed == nil {
		return HardwareAppraisal{Claim: HardwareNoClaim}, nil
	}

	result := HardwareAppraisal{Claim: HardwareAffirming, Endorsed: true, Tier: endorsed.Tier}
	claimed := Model{OEMID: claims.OEMID, HWModel: claims.HWModel}
	want, _ := endorsed.Tier.RootType()
	if !claimed.equal(*bound) || rootType != want {
		result.Claim = HardwareContraindicated
	}
	return result, nil
}
