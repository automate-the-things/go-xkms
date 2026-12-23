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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
)

// tfwEvidence is what dice.Verify returns for a trusted-firmware claims set
// whose hardware was appraised as hardware.
func tfwEvidence(hardware dice.HardwareAppraisal) *dice.Evidence {
	return &dice.Evidence{ClaimsTrustedFirmware: &dice.ClaimsSetTrustedFirmware{}, Hardware: hardware}
}

func tierPtr(t dice.CryptoTier) *dice.CryptoTier { return &t }

func TestIssueDICE_EARCarriesTheDICEAppraisal(t *testing.T) {
	cases := []struct {
		name     string
		hardware dice.HardwareAppraisal
		want     EARAppraisal
	}{
		{
			name:     "affirming",
			hardware: dice.HardwareAppraisal{Claim: dice.HardwareAffirming, Endorsed: true, Tier: dice.CryptoTierSecureElement},
			want: EARAppraisal{
				Status:      TierAffirming,
				TrustVector: TrustVector{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Hardware: ValueAffirming},
				CryptoTier:  tierPtr(dice.CryptoTierSecureElement),
			},
		},
		{
			name:     "contraindicated",
			hardware: dice.HardwareAppraisal{Claim: dice.HardwareContraindicated, Endorsed: true, Tier: dice.CryptoTierTPM},
			want: EARAppraisal{
				Status:      TierContraindicated,
				TrustVector: TrustVector{InstanceIdentity: ValueAffirming, Executables: ValueAffirming, Hardware: ValueContraindicated},
				CryptoTier:  tierPtr(dice.CryptoTierTPM),
			},
		},
		{
			name:     "no endorsement",
			hardware: dice.HardwareAppraisal{},
			want: EARAppraisal{
				Status:      TierAffirming,
				TrustVector: TrustVector{InstanceIdentity: ValueAffirming, Executables: ValueAffirming},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iss, key := newIssuer(t)
			issued, token, err := iss.IssueDICE("acme", tfwEvidence(tc.hardware))
			if err != nil {
				t.Fatal(err)
			}
			got, err := VerifyEAR(token, []crypto.PublicKey{&key.PublicKey}, es256, fixedAt.Add(time.Minute))
			if err != nil {
				t.Fatalf("VerifyEAR: %v", err)
			}
			if !reflect.DeepEqual(got, issued) {
				t.Fatalf("verified EAR %+v differs from the issued %+v", got, issued)
			}
			if got.Profile != EARProfile || got.Tenant != "acme" || got.Issuer != "xkms-verifier" ||
				got.IssuedAt != fixedAt.Unix() || got.ExpiresAt != fixedAt.Add(DefaultLifetime).Unix() {
				t.Fatalf("EAR claims = %+v", got)
			}
			if got.VerifierID.Developer != EARDeveloper || !strings.HasPrefix(got.VerifierID.Build, "go-xkms ") {
				t.Fatalf("verifier id = %+v", got.VerifierID)
			}
			if len(got.Submods) != 1 || !reflect.DeepEqual(got.Submods[EARSubmodDICE], tc.want) {
				t.Fatalf("submods = %+v, want %s: %+v", got.Submods, EARSubmodDICE, tc.want)
			}
		})
	}
}

// TestIssueDICE_EARClaimNames: the EAR is serialized under the claim names
// draft-ietf-rats-ear gives them, the endorsed tier beside the vector.
func TestIssueDICE_EARClaimNames(t *testing.T) {
	iss, _ := newIssuer(t)
	_, token, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{Claim: dice.HardwareAffirming, Endorsed: true, Tier: dice.CryptoTierNone}))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %d parts", len(parts))
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(header, &h); err != nil {
		t.Fatal(err)
	}
	if h["typ"] != EARMediaType {
		t.Fatalf("typ = %v, want %s", h["typ"], EARMediaType)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if string(claims["eat_profile"]) != `"`+EARProfile+`"` {
		t.Fatalf("eat_profile = %s", claims["eat_profile"])
	}
	for _, name := range []string{"iat", "exp", "jti", "iss", "ear.verifier-id", "submods"} {
		if _, ok := claims[name]; !ok {
			t.Errorf("EAR %s lacks the claim %s", payload, name)
		}
	}
	var submods map[string]map[string]json.RawMessage
	if err := json.Unmarshal(claims["submods"], &submods); err != nil {
		t.Fatal(err)
	}
	a := submods[EARSubmodDICE]
	if string(a["ear.status"]) != `"affirming"` {
		t.Errorf("ear.status = %s", a["ear.status"])
	}
	// Tier 0, no crypto, is an endorsed tier and is carried, not omitted.
	if string(a["go-xkms.crypto-tier"]) != "0" {
		t.Errorf("go-xkms.crypto-tier = %s", a["go-xkms.crypto-tier"])
	}
	if string(a["ear.trustworthiness-vector"]) != `{"instance-identity":2,"executables":2,"hardware":2}` {
		t.Errorf("ear.trustworthiness-vector = %s", a["ear.trustworthiness-vector"])
	}
}

func TestIssueDICE_Refusals(t *testing.T) {
	cases := []struct {
		name   string
		tenant string
		ev     *dice.Evidence
		want   error
	}{
		{"nil evidence", "acme", nil, ErrNoDICEAppraisal},
		{"version-2 claims set", "acme", &dice.Evidence{ClaimsV2: &dice.ClaimsSetV2{}}, ErrNoDICEAppraisal},
		{"unknown hardware claim", "acme", tfwEvidence(dice.HardwareAppraisal{Claim: 5}), ErrInvalidResult},
		{"unknown endorsed tier", "acme", tfwEvidence(dice.HardwareAppraisal{Claim: dice.HardwareAffirming, Endorsed: true, Tier: 9}), dice.ErrUnknownCryptoTier},
		{"no tenant", "", tfwEvidence(dice.HardwareAppraisal{}), ErrInvalidResult},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iss, _ := newIssuer(t)
			ear, token, err := iss.IssueDICE(tc.tenant, tc.ev)
			if !errors.Is(err, tc.want) {
				t.Fatalf("IssueDICE error = %v, want %v", err, tc.want)
			}
			if ear != nil || token != "" {
				t.Fatalf("a refused EAR was issued: %+v %q", ear, token)
			}
		})
	}
}

// TestVerifyEAR_TokenTypesDoNotCross: a layer result is no EAR and an EAR
// is no layer result, though the same key signs both.
func TestVerifyEAR_TokenTypesDoNotCross(t *testing.T) {
	iss, key := newIssuer(t)
	keys := []crypto.PublicKey{&key.PublicKey}
	layer, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEAR(layer[0], keys, es256, fixedAt.Add(time.Minute)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("VerifyEAR of a layer result: %v, want ErrInvalidResult", err)
	}
	_, ear, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithKeys(ear, keys, es256, fixedAt.Add(time.Minute)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("VerifyWithKeys of an EAR: %v, want ErrInvalidResult", err)
	}
}

func TestVerifyEAR_Refusals(t *testing.T) {
	iss, key := newIssuer(t)
	keys := []crypto.PublicKey{&key.PublicKey}
	valid, token, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{Claim: dice.HardwareAffirming, Endorsed: true, Tier: dice.CryptoTierSecureElement}))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("expired", func(t *testing.T) {
		if _, err := VerifyEAR(token, keys, es256, fixedAt.Add(DefaultLifetime)); !errors.Is(err, ErrInvalidResult) {
			t.Fatalf("err = %v, want ErrInvalidResult", err)
		}
	})
	t.Run("issued in the future", func(t *testing.T) {
		if _, err := VerifyEAR(token, keys, es256, fixedAt.Add(-time.Second)); !errors.Is(err, ErrInvalidResult) {
			t.Fatalf("err = %v, want ErrInvalidResult", err)
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyEAR(token, []crypto.PublicKey{&other.PublicKey}, es256, fixedAt.Add(time.Minute)); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("err = %v, want ErrUnknownKey", err)
		}
	})

	mutations := map[string]func(e *EAR){
		"another profile":   func(e *EAR) { e.Profile = "tag:example.com,2023:other" },
		"no verifier build": func(e *EAR) { e.VerifierID.Build = "" },
		"no tenant":         func(e *EAR) { e.Tenant = "" },
		"no submodule":      func(e *EAR) { e.Submods = nil },
		"status above the vector": func(e *EAR) {
			a := e.Submods[EARSubmodDICE]
			a.TrustVector.Hardware = ValueContraindicated
			e.Submods = map[string]EARAppraisal{EARSubmodDICE: a}
		},
		"unknown crypto tier": func(e *EAR) {
			a := e.Submods[EARSubmodDICE]
			a.CryptoTier = tierPtr(9)
			e.Submods = map[string]EARAppraisal{EARSubmodDICE: a}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			e := *valid
			mutate(&e)
			payload, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signTyped(key, jose.ES256, EARMediaType, payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyEAR(signed, keys, es256, fixedAt.Add(time.Minute)); !errors.Is(err, ErrInvalidResult) {
				t.Fatalf("err = %v, want ErrInvalidResult", err)
			}
		})
	}
}
