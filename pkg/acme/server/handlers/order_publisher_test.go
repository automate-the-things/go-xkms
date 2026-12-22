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

package handlers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

func dnsIdentifier(name string) entities.ACMEIdentifier {
	return entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: name}
}

func TestPublisherIdentifier_AcceptsOneCanonicalName(t *testing.T) {
	name, err := publisherIdentifier([]entities.ACMEIdentifier{dnsIdentifier("plugins.example.com")})
	require.NoError(t, err)
	assert.Equal(t, "plugins.example.com", name)
}

func TestPublisherIdentifier_Refusals(t *testing.T) {
	for label, tc := range map[string]struct {
		identifiers []entities.ACMEIdentifier
		want        error
	}{
		"no identifier":  {nil, ErrPublisherIdentifierRequired},
		"two names":      {[]entities.ACMEIdentifier{dnsIdentifier("a.example.com"), dnsIdentifier("b.example.com")}, ErrPublisherIdentifierRequired},
		"an ip":          {[]entities.ACMEIdentifier{{Type: common.AuthzTypeIP, Value: "192.0.2.1"}}, ErrPublisherIdentifierRequired},
		"a wildcard":     {[]entities.ACMEIdentifier{dnsIdentifier("*.example.com")}, ErrPublisherWildcard},
		"upper case":     {[]entities.ACMEIdentifier{dnsIdentifier("Plugins.example.com")}, ErrPublisherIdentifierInvalid},
		"a trailing dot": {[]entities.ACMEIdentifier{dnsIdentifier("plugins.example.com.")}, ErrPublisherIdentifierInvalid},
		"an empty name":  {[]entities.ACMEIdentifier{dnsIdentifier("")}, ErrPublisherIdentifierInvalid},
	} {
		t.Run(label, func(t *testing.T) {
			_, err := publisherIdentifier(tc.identifiers)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestPublisherChallenges_OffersOnlyDNS01(t *testing.T) {
	offered := []entities.ACMEChallenge{
		{ID: 1, Type: common.ChallengeTypeHTTP01},
		{ID: 2, Type: common.ChallengeTypeDNS01},
		{ID: 3, Type: common.ChallengeTypeDeviceAttest01},
	}
	kept, err := publisherChallenges(offered)
	require.NoError(t, err)
	require.Len(t, kept, 1)
	assert.Equal(t, common.ChallengeTypeDNS01, kept[0].Type)
	assert.Equal(t, uint64(2), kept[0].ID)
}

func TestPublisherChallenges_RefusesWithoutDNS01(t *testing.T) {
	_, err := publisherChallenges([]entities.ACMEChallenge{{Type: common.ChallengeTypeHTTP01}})
	assert.ErrorIs(t, err, ErrPublisherDNS01Unavailable)

	_, err = publisherChallenges(nil)
	assert.ErrorIs(t, err, ErrPublisherDNS01Unavailable)
}

// publisherAuthz is a valid authorization of name that the given
// challenges, each valid, validated.
func publisherAuthz(name string, validatedBy ...string) *entities.ACMEAuthorization {
	authz := &entities.ACMEAuthorization{Status: common.StatusValid, Identifier: dnsIdentifier(name)}
	for _, challengeType := range validatedBy {
		authz.Challenges = append(authz.Challenges, entities.ACMEChallenge{Type: challengeType, Status: common.StatusValid})
	}
	return authz
}

func TestRequirePublisherDNS01_AcceptsDNS01(t *testing.T) {
	authz := publisherAuthz("plugins.example.com", common.ChallengeTypeDNS01)
	// A challenge offered and never answered does not count against it.
	authz.Challenges = append(authz.Challenges, entities.ACMEChallenge{Type: common.ChallengeTypeHTTP01, Status: common.StatusPending})
	require.NoError(t, requirePublisherDNS01("plugins.example.com", []*entities.ACMEAuthorization{authz}))
}

func TestRequirePublisherDNS01_Refusals(t *testing.T) {
	const name = "plugins.example.com"
	pending := publisherAuthz(name, common.ChallengeTypeDNS01)
	pending.Status = common.StatusPending
	wildcard := publisherAuthz(name, common.ChallengeTypeDNS01)
	wildcard.Wildcard = true
	invalidDNS01 := publisherAuthz(name)
	invalidDNS01.Challenges = []entities.ACMEChallenge{{Type: common.ChallengeTypeDNS01, Status: common.StatusInvalid}}

	for label, authorizations := range map[string][]*entities.ACMEAuthorization{
		"no authorization":              nil,
		"a nil authorization":           {nil},
		"a pending authorization":       {pending},
		"validated by http-01":          {publisherAuthz(name, common.ChallengeTypeHTTP01)},
		"validated by device-attest-01": {publisherAuthz(name, common.ChallengeTypeDeviceAttest01)},
		"dns-01 and http-01 both":       {publisherAuthz(name, common.ChallengeTypeDNS01, common.ChallengeTypeHTTP01)},
		"no valid challenge":            {publisherAuthz(name)},
		"dns-01 failed":                 {invalidDNS01},
		"another name":                  {publisherAuthz("other.example.com", common.ChallengeTypeDNS01)},
		"a wildcard":                    {wildcard},
		"one of two not dns-01":         {publisherAuthz(name, common.ChallengeTypeDNS01), publisherAuthz(name, common.ChallengeTypeHTTP01)},
	} {
		t.Run(label, func(t *testing.T) {
			assert.ErrorIs(t, requirePublisherDNS01(name, authorizations), ErrPublisherNotDNS01Validated)
		})
	}
}
