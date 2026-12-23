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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tierClaims() *ClaimsSetTrustedFirmware {
	return &ClaimsSetTrustedFirmware{OEMID: OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}}
}

func tierModel() *Model {
	return &Model{OEMID: OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}}
}

func TestCryptoTierRootTypes(t *testing.T) {
	want := map[CryptoTier]RootType{
		CryptoTierNone:          RootTypeUnreported,
		CryptoTierSoftware:      RootTypeSoftware,
		CryptoTierSecureElement: RootTypeHardware,
		CryptoTierTPM:           RootTypeHardware,
		CryptoTierTrustZone:     RootTypeHardware,
		CryptoTierSoCEnclave:    RootTypeHardware,
	}
	for tier, root := range want {
		got, known := tier.RootType()
		assert.True(t, known, tier.String())
		assert.Equal(t, root, got, tier.String())
	}
	_, known := CryptoTier(6).RootType()
	assert.False(t, known)
	assert.Equal(t, "unknown tier 6", CryptoTier(6).String())
	assert.Equal(t, "secure element", CryptoTierSecureElement.String())
}

func TestAppraiseHardware(t *testing.T) {
	model := tierModel()
	secureElement := []TierEndorsement{{Model: *model, Tier: CryptoTierSecureElement}}

	t.Run("affirming when the claims, the binding and the root type agree", func(t *testing.T) {
		got, err := AppraiseHardware(tierClaims(), RootTypeHardware, model, secureElement)
		require.NoError(t, err)
		assert.Equal(t, HardwareAppraisal{Claim: HardwareAffirming, Endorsed: true, Tier: CryptoTierSecureElement}, got)

		got, err = AppraiseHardware(tierClaims(), RootTypeSoftware, model, []TierEndorsement{{Model: *model, Tier: CryptoTierSoftware}})
		require.NoError(t, err)
		assert.Equal(t, HardwareAffirming, got.Claim)
	})

	t.Run("contraindicated when the root type disagrees with the tier", func(t *testing.T) {
		for _, root := range []RootType{RootTypeSoftware, RootTypeUnreported} {
			got, err := AppraiseHardware(tierClaims(), root, model, secureElement)
			require.NoError(t, err)
			assert.Equal(t, HardwareAppraisal{Claim: HardwareContraindicated, Endorsed: true, Tier: CryptoTierSecureElement}, got, root.String())
		}
		got, err := AppraiseHardware(tierClaims(), RootTypeHardware, model, []TierEndorsement{{Model: *model, Tier: CryptoTierSoftware}})
		require.NoError(t, err)
		assert.Equal(t, HardwareContraindicated, got.Claim)
	})

	t.Run("contraindicated when the claims name another model than the binding", func(t *testing.T) {
		claims := tierClaims()
		claims.HWModel = []byte{0x00, 0x0E, 0x04}
		got, err := AppraiseHardware(claims, RootTypeHardware, model, secureElement)
		require.NoError(t, err)
		assert.Equal(t, HardwareContraindicated, got.Claim)

		claims = tierClaims()
		claims.OEMID = OEMID{PEN: 29378}
		got, err = AppraiseHardware(claims, RootTypeHardware, model, secureElement)
		require.NoError(t, err)
		assert.Equal(t, HardwareContraindicated, got.Claim)
	})

	t.Run("no claim without a binding, even when the claimed model is endorsed", func(t *testing.T) {
		got, err := AppraiseHardware(tierClaims(), RootTypeHardware, nil, secureElement)
		require.NoError(t, err)
		assert.Equal(t, HardwareAppraisal{}, got)
	})

	t.Run("no claim when no endorsement covers the bound model", func(t *testing.T) {
		other := Model{OEMID: OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0E, 0x04}}
		got, err := AppraiseHardware(tierClaims(), RootTypeHardware, model, []TierEndorsement{{Model: other, Tier: CryptoTierSecureElement}})
		require.NoError(t, err)
		assert.Equal(t, HardwareAppraisal{}, got)

		got, err = AppraiseHardware(tierClaims(), RootTypeHardware, model, nil)
		require.NoError(t, err)
		assert.Equal(t, HardwareAppraisal{}, got)
	})

	t.Run("an unknown tier is refused, whichever model it endorses", func(t *testing.T) {
		other := Model{OEMID: OEMID{PEN: 1}, HWModel: []byte{0x00, 0x00, 0x01}}
		_, err := AppraiseHardware(tierClaims(), RootTypeHardware, model, []TierEndorsement{{Model: *model, Tier: CryptoTierSecureElement}, {Model: other, Tier: 6}})
		require.ErrorIs(t, err, ErrUnknownCryptoTier)
		_, err = AppraiseHardware(tierClaims(), RootTypeHardware, nil, []TierEndorsement{{Model: *model, Tier: 255}})
		require.ErrorIs(t, err, ErrUnknownCryptoTier)
	})

	t.Run("two different tiers for the bound model are refused", func(t *testing.T) {
		_, err := AppraiseHardware(tierClaims(), RootTypeHardware, model, []TierEndorsement{
			{Model: *model, Tier: CryptoTierSecureElement},
			{Model: *model, Tier: CryptoTierTPM},
		})
		require.ErrorIs(t, err, ErrConflictingTierEndorsement)

		got, err := AppraiseHardware(tierClaims(), RootTypeHardware, model, append(secureElement, secureElement...))
		require.NoError(t, err)
		assert.Equal(t, HardwareAffirming, got.Claim)
	})

	t.Run("a nil claims set is refused", func(t *testing.T) {
		_, err := AppraiseHardware(nil, RootTypeHardware, model, secureElement)
		require.ErrorIs(t, err, ErrNilClaimsSet)
	})
}

func TestVerifyReportsTheHardwareClaim(t *testing.T) {
	// v2Chain declares no root type, so the chain reads unreported.
	chain := v2Chain(t, tfwProfileOther(t))
	bound := Model{OEMID: OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}}

	t.Run("with no endorsement the device has no hardware claim", func(t *testing.T) {
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		evidence, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		assert.Equal(t, RootTypeUnreported, evidence.RootType)
		assert.Equal(t, HardwareAppraisal{}, evidence.Hardware)
	})

	t.Run("an endorsed hardware tier contradicts an unreported root", func(t *testing.T) {
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		opts.TierEndorsements = []TierEndorsement{{Model: bound, Tier: CryptoTierSecureElement}}
		evidence, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		assert.Equal(t, HardwareAppraisal{Claim: HardwareContraindicated, Endorsed: true, Tier: CryptoTierSecureElement}, evidence.Hardware)
	})

	t.Run("the endorsement of the bound model is the one appraised", func(t *testing.T) {
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		opts.TierEndorsements = []TierEndorsement{
			{Model: Model{OEMID: OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0E, 0x04}}, Tier: CryptoTierSecureElement},
			{Model: bound, Tier: CryptoTierNone},
		}
		evidence, err := Verify(chain.certs(), opts)
		require.NoError(t, err)
		assert.Equal(t, HardwareAppraisal{Claim: HardwareAffirming, Endorsed: true, Tier: CryptoTierNone}, evidence.Hardware)
	})

	t.Run("an unknown tier refuses the chain", func(t *testing.T) {
		opts := v2Options(chain)
		opts.LayerReferences = tfwImageReference(t)
		opts.TierEndorsements = []TierEndorsement{{Model: bound, Tier: 9}}
		_, err := Verify(chain.certs(), opts)
		require.ErrorIs(t, err, ErrUnknownCryptoTier)
	})
}
