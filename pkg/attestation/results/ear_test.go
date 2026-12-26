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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

var (
	earNonce = bytes.Repeat([]byte{0xC4}, 32)
	earUeid  = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
)

// earWant is what a relying party expects of the EAR of tfwEvidence.
func earWant() EARExpected {
	return EARExpected{Issuer: "xkms-verifier", Tenant: "acme", Nonce: earNonce, Ueid: earUeid}
}

// tfwEvidence is what dice.Verify returns for a trusted-firmware claims set
// whose ueid the caller expected and whose hardware was appraised as hardware.
func tfwEvidence(hardware dice.HardwareAppraisal) *dice.Evidence {
	return &dice.Evidence{
		Claims:                &dice.ClaimsSet{Nonce: earNonce},
		Ueid:                  earUeid,
		UeidMatched:           true,
		ClaimsTrustedFirmware: &dice.ClaimsSetTrustedFirmware{Ueid: earUeid},
		Hardware:              hardware,
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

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
				Nonce:       b64(earNonce),
				Ueid:        b64(earUeid),
				Status:      TierAffirming,
				TrustVector: TrustVector{InstanceIdentity: ValueAffirming, Executables: 3, Hardware: ValueAffirming},
				CryptoTier:  tierPtr(dice.CryptoTierSecureElement),
			},
		},
		{
			name:     "contraindicated",
			hardware: dice.HardwareAppraisal{Claim: dice.HardwareContraindicated, Endorsed: true, Tier: dice.CryptoTierTPM},
			want: EARAppraisal{
				Nonce:       b64(earNonce),
				Ueid:        b64(earUeid),
				Status:      TierContraindicated,
				TrustVector: TrustVector{InstanceIdentity: ValueAffirming, Executables: 3, Hardware: ValueContraindicated},
				CryptoTier:  tierPtr(dice.CryptoTierTPM),
			},
		},
		{
			name:     "no endorsement",
			hardware: dice.HardwareAppraisal{},
			want: EARAppraisal{
				Nonce:       b64(earNonce),
				Ueid:        b64(earUeid),
				Status:      TierAffirming,
				TrustVector: TrustVector{InstanceIdentity: ValueAffirming, Executables: 3},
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
			got, err := VerifyEAR(token, []crypto.PublicKey{&key.PublicKey}, es256, fixedAt.Add(time.Minute), earWant())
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
	if string(a["eat_nonce"]) != `"`+b64(earNonce)+`"` || string(a["ueid"]) != `"`+b64(earUeid)+`"` {
		t.Errorf("eat_nonce = %s, ueid = %s", a["eat_nonce"], a["ueid"])
	}
	// Tier 0, no crypto, is an endorsed tier and is carried, not omitted.
	if string(a["go-xkms.crypto-tier"]) != "0" {
		t.Errorf("go-xkms.crypto-tier = %s", a["go-xkms.crypto-tier"])
	}
	if string(a["ear.trustworthiness-vector"]) != `{"instance-identity":2,"executables":3,"hardware":2}` {
		t.Errorf("ear.trustworthiness-vector = %s", a["ear.trustworthiness-vector"])
	}
}

func TestIssueDICE_Refusals(t *testing.T) {
	noNonce, noClaims, noUeid := tfwEvidence(dice.HardwareAppraisal{}), tfwEvidence(dice.HardwareAppraisal{}), tfwEvidence(dice.HardwareAppraisal{})
	noNonce.Claims.Nonce = nil
	noClaims.Claims = nil
	noUeid.ClaimsTrustedFirmware.Ueid = nil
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
		{"affirming without an endorsement", "acme", tfwEvidence(dice.HardwareAppraisal{Claim: dice.HardwareAffirming}), ErrInvalidResult},
		{"contraindicated without an endorsement", "acme", tfwEvidence(dice.HardwareAppraisal{Claim: dice.HardwareContraindicated}), ErrInvalidResult},
		{"endorsed without a claim", "acme", tfwEvidence(dice.HardwareAppraisal{Endorsed: true, Tier: dice.CryptoTierTPM}), ErrInvalidResult},
		{"no nonce", "acme", noNonce, ErrInvalidResult},
		{"no claims set", "acme", noClaims, ErrInvalidResult},
		{"no ueid", "acme", noUeid, ErrInvalidResult},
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

// TestIssueDICE_IssuerFailures: when the issuer cannot draw an identifier or
// sign, IssueDICE returns the cause and no EAR.
func TestIssueDICE_IssuerFailures(t *testing.T) {
	cause := errors.New("device offline")
	for name, fail := range map[string]func(iss *Issuer, key *ecdsa.PrivateKey){
		"identifier": func(iss *Issuer, _ *ecdsa.PrivateKey) { iss.random = iotest.ErrReader(cause) },
		"signature":  func(iss *Issuer, key *ecdsa.PrivateKey) { iss.key = &rotatingKey{cur: key, signErr: cause} },
	} {
		t.Run(name, func(t *testing.T) {
			iss, key := newIssuer(t)
			fail(iss, key)
			ear, token, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
			if ear != nil || token != "" || !errors.Is(err, cause) {
				t.Fatalf("IssueDICE = %+v, %q, %v, want the cause and no EAR", ear, token, err)
			}
		})
	}
}

// TestVerifyEAR_ClaimOfWrongType: an EAR that is valid but for one claim of
// another JSON type is refused by the decoder, not by a later check.
func TestVerifyEAR_ClaimOfWrongType(t *testing.T) {
	iss, key := newIssuer(t)
	valid, _, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(jti any) (*EAR, error) {
		token := signClaims(t, key, valid, func(claims, _ map[string]any) { claims["jti"] = jti })
		return VerifyEAR(token, []crypto.PublicKey{&key.PublicKey}, es256, fixedAt.Add(time.Minute), earWant())
	}
	if _, err := verify(valid.ID); err != nil {
		t.Fatalf("the unchanged EAR: %v", err)
	}
	if ear, err := verify(7); ear != nil || !errors.Is(err, ErrInvalidResult) {
		t.Errorf("VerifyEAR = %+v, %v, want ErrInvalidResult", ear, err)
	}
}

// TestVerifyEAR_TokenTypesDoNotCross: a layer result is no EAR and an EAR
// is no layer result, though the same key signs both, and neither payload
// verifies under the other's type.
func TestVerifyEAR_TokenTypesDoNotCross(t *testing.T) {
	iss, key := newIssuer(t)
	keys := []crypto.PublicKey{&key.PublicKey}
	layer, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEAR(layer[0], keys, es256, fixedAt.Add(time.Minute), earWant()); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("VerifyEAR of a layer result: %v, want ErrInvalidResult", err)
	}
	_, ear, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithKeys(ear, keys, es256, fixedAt.Add(time.Minute)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("VerifyWithKeys of an EAR: %v, want ErrInvalidResult", err)
	}

	// Each payload under the other's type: only the type is wrong, so only
	// the type check refuses it.
	retype := func(token, typ string) string {
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signTyped(key, jose.ES256, typ, payload)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	now := fixedAt.Add(time.Minute)
	if _, err := VerifyEAR(retype(ear, EARMediaType), keys, es256, now, earWant()); err != nil {
		t.Fatalf("VerifyEAR of the EAR payload under its own type: %v", err)
	}
	if got, err := VerifyEAR(retype(ear, MediaType), keys, es256, now, earWant()); got != nil || !errors.Is(err, ErrInvalidResult) || !strings.Contains(err.Error(), "not of type "+EARMediaType) {
		t.Errorf("VerifyEAR of an EAR payload signed as %s = %+v, %v, want ErrInvalidResult for the type", MediaType, got, err)
	}
	if _, err := VerifyWithKeys(retype(layer[0], MediaType), keys, es256, now); err != nil {
		t.Fatalf("VerifyWithKeys of the layer payload under its own type: %v", err)
	}
	if got, err := VerifyWithKeys(retype(layer[0], EARMediaType), keys, es256, now); got != nil || !errors.Is(err, ErrInvalidResult) || !strings.Contains(err.Error(), "not of type "+MediaType) {
		t.Errorf("VerifyWithKeys of a layer payload signed as %s = %+v, %v, want ErrInvalidResult for the type", EARMediaType, got, err)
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
		if _, err := VerifyEAR(token, keys, es256, fixedAt.Add(DefaultLifetime), earWant()); !errors.Is(err, ErrInvalidResult) {
			t.Fatalf("err = %v, want ErrInvalidResult", err)
		}
	})
	t.Run("issued in the future", func(t *testing.T) {
		if _, err := VerifyEAR(token, keys, es256, fixedAt.Add(-time.Second), earWant()); !errors.Is(err, ErrInvalidResult) {
			t.Fatalf("err = %v, want ErrInvalidResult", err)
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyEAR(token, []crypto.PublicKey{&other.PublicKey}, es256, fixedAt.Add(time.Minute), earWant()); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("err = %v, want ErrUnknownKey", err)
		}
	})

	dice0 := func(e *EAR, change func(a *EARAppraisal)) {
		a := e.Submods[EARSubmodDICE]
		change(&a)
		e.Submods = map[string]EARAppraisal{EARSubmodDICE: a}
	}
	mutations := []struct {
		name   string
		mutate func(e *EAR)
		reason string
	}{
		{"another profile", func(e *EAR) { e.Profile = "tag:example.com,2023:other" }, "eat_profile"},
		{"no verifier build", func(e *EAR) { e.VerifierID.Build = "" }, "no verifier id"},
		{"no verifier developer", func(e *EAR) { e.VerifierID.Developer = "" }, "no verifier id"},
		{"no tenant", func(e *EAR) { e.Tenant = "" }, "tenant"},
		{"another tenant", func(e *EAR) { e.Tenant = "globex" }, "tenant"},
		{"no issuer", func(e *EAR) { e.Issuer = "" }, "issuer"},
		{"another issuer", func(e *EAR) { e.Issuer = "other-verifier" }, "issuer"},
		{"no submodule", func(e *EAR) { e.Submods = nil }, `no "dice" submodule`},
		{"no dice submodule", func(e *EAR) {
			e.Submods = map[string]EARAppraisal{"other": e.Submods[EARSubmodDICE]}
		}, `no "dice" submodule`},
		{"no issue time", func(e *EAR) { e.IssuedAt = 0 }, "no issue time"},
		{"negative issue time", func(e *EAR) { e.IssuedAt = -1 }, "no issue time"},
		{"expiry at the issue time", func(e *EAR) { e.ExpiresAt = e.IssuedAt }, "not after its issue time"},
		{"expiry before the issue time", func(e *EAR) { e.ExpiresAt = e.IssuedAt - 1 }, "not after its issue time"},
		{"no nonce", func(e *EAR) { dice0(e, func(a *EARAppraisal) { a.Nonce = "" }) }, "no nonce"},
		{"no ueid", func(e *EAR) { dice0(e, func(a *EARAppraisal) { a.Ueid = "" }) }, "no ueid"},
		{"status above the vector", func(e *EAR) {
			dice0(e, func(a *EARAppraisal) { a.TrustVector.Hardware = ValueContraindicated })
		}, "status"},
		{"unknown crypto tier", func(e *EAR) { dice0(e, func(a *EARAppraisal) { a.CryptoTier = tierPtr(9) }) }, "tier"},
		{"hardware claim without an endorsed tier", func(e *EAR) {
			dice0(e, func(a *EARAppraisal) { a.CryptoTier = nil })
		}, "contradict"},
		{"endorsed tier without a hardware claim", func(e *EAR) {
			dice0(e, func(a *EARAppraisal) { a.TrustVector.Hardware = ValueNoClaim })
		}, "contradict"},
		{"bad second submodule", func(e *EAR) {
			bad := e.Submods[EARSubmodDICE]
			bad.Status = TierWarning
			e.Submods = map[string]EARAppraisal{EARSubmodDICE: e.Submods[EARSubmodDICE], "second": bad}
		}, `submodule "second"`},
		{"second submodule of another device", func(e *EAR) {
			other := e.Submods[EARSubmodDICE]
			other.Ueid = b64([]byte{0x01, 0xFF})
			e.Submods = map[string]EARAppraisal{EARSubmodDICE: e.Submods[EARSubmodDICE], "second": other}
		}, `submodule "second"`},
	}
	resign := func(t *testing.T, mutate func(e *EAR)) error {
		t.Helper()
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
		_, err = VerifyEAR(signed, keys, es256, fixedAt.Add(time.Minute), earWant())
		return err
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			if err := resign(t, tc.mutate); !errors.Is(err, ErrInvalidResult) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %v, want ErrInvalidResult for %q", err, tc.reason)
			}
		})
	}
	t.Run("a good second submodule is accepted", func(t *testing.T) {
		if err := resign(t, func(e *EAR) {
			e.Submods = map[string]EARAppraisal{EARSubmodDICE: e.Submods[EARSubmodDICE], "second": e.Submods[EARSubmodDICE]}
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// signClaims signs the claims of ear, after change, as an EAR. It works on
// the JSON object, so a claim can be absent or null.
func signClaims(t *testing.T, key *ecdsa.PrivateKey, ear *EAR, change func(claims, submod map[string]any)) string {
	t.Helper()
	encoded, err := json.Marshal(ear)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	change(claims, claims["submods"].(map[string]any)[EARSubmodDICE].(map[string]any))
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signTyped(key, jose.ES256, EARMediaType, payload)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// TestVerifyEAR_MissingClaims: an EAR whose iat, exp, status or trust vector
// is absent or null is refused.
func TestVerifyEAR_MissingClaims(t *testing.T) {
	iss, key := newIssuer(t)
	keys := []crypto.PublicKey{&key.PublicKey}
	valid, _, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
	if err != nil {
		t.Fatal(err)
	}
	// Only the nonce is wanted, so an absent vector reaches the status check.
	want := earWant()
	want.Ueid = nil
	unchanged := signClaims(t, key, valid, func(_, _ map[string]any) {})
	if _, err := VerifyEAR(unchanged, keys, es256, fixedAt.Add(time.Minute), want); err != nil {
		t.Fatalf("the unchanged EAR: %v", err)
	}
	for _, tc := range []struct {
		claim    string
		inSubmod bool
		reason   string
	}{
		{"iat", false, "no issue time"},
		{"exp", false, "not after its issue time"},
		{"ear.status", true, "status does not match"},
		{"ear.trustworthiness-vector", true, "status does not match"},
	} {
		for form, change := range map[string]func(m map[string]any){
			"absent": func(m map[string]any) { delete(m, tc.claim) },
			"null":   func(m map[string]any) { m[tc.claim] = nil },
		} {
			t.Run(form+" "+tc.claim, func(t *testing.T) {
				token := signClaims(t, key, valid, func(claims, submod map[string]any) {
					m := claims
					if tc.inSubmod {
						m = submod
					}
					if _, ok := m[tc.claim]; !ok {
						t.Fatalf("the EAR has no claim %s to change", tc.claim)
					}
					change(m)
				})
				if ear, err := VerifyEAR(token, keys, es256, fixedAt.Add(time.Minute), want); ear != nil || !errors.Is(err, ErrInvalidResult) || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("VerifyEAR = %+v, %v, want ErrInvalidResult for %q", ear, err, tc.reason)
				}
			})
		}
	}
}

// TestVerifyEAR_Expected: the EARs of two devices name their device and
// challenge, and one is refused where the other is expected.
func TestVerifyEAR_Expected(t *testing.T) {
	iss, key := newIssuer(t)
	keys := []crypto.PublicKey{&key.PublicKey}
	evA, evB := tfwEvidence(dice.HardwareAppraisal{}), tfwEvidence(dice.HardwareAppraisal{})
	otherUeid := []byte{0x01, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB}
	otherNonce := bytes.Repeat([]byte{0x5A}, 32)
	evB.Ueid, evB.ClaimsTrustedFirmware.Ueid, evB.Claims.Nonce = otherUeid, otherUeid, otherNonce
	earA, tokenA, err := iss.IssueDICE("acme", evA)
	if err != nil {
		t.Fatal(err)
	}
	earB, _, err := iss.IssueDICE("acme", evB)
	if err != nil {
		t.Fatal(err)
	}
	a, b := earA.Submods[EARSubmodDICE], earB.Submods[EARSubmodDICE]
	if a.Ueid == b.Ueid || a.Nonce == b.Nonce {
		t.Fatalf("the EARs of two devices name the same device or nonce: %+v %+v", a, b)
	}
	cases := []struct {
		name   string
		change func(w *EARExpected)
		reason string
	}{
		{"all expected", func(*EARExpected) {}, ""},
		{"nonce alone", func(w *EARExpected) { w.Ueid = nil }, ""},
		{"ueid alone", func(w *EARExpected) { w.Nonce = nil }, ""},
		{"another device", func(w *EARExpected) { w.Ueid = otherUeid }, "ueid"},
		{"another device, no nonce", func(w *EARExpected) { w.Ueid, w.Nonce = otherUeid, nil }, "ueid"},
		{"another nonce", func(w *EARExpected) { w.Nonce = otherNonce }, "nonce"},
		{"another nonce, no device", func(w *EARExpected) { w.Nonce, w.Ueid = otherNonce, nil }, "nonce"},
		{"neither device nor nonce", func(w *EARExpected) { w.Nonce, w.Ueid = nil, nil }, "no expected nonce or ueid"},
		{"another tenant", func(w *EARExpected) { w.Tenant = "globex" }, "tenant"},
		{"no expected tenant", func(w *EARExpected) { w.Tenant = "" }, "no expected issuer or tenant"},
		{"another issuer", func(w *EARExpected) { w.Issuer = "other-verifier" }, "issuer"},
		{"no expected issuer", func(w *EARExpected) { w.Issuer = "" }, "no expected issuer or tenant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := earWant()
			tc.change(&want)
			ear, err := VerifyEAR(tokenA, keys, es256, fixedAt.Add(time.Minute), want)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if ear != nil || !errors.Is(err, ErrInvalidResult) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("VerifyEAR = %+v, %v, want ErrInvalidResult for %q", ear, err, tc.reason)
			}
		})
	}
}

// TestVerifyEAR_TamperedToken: a changed payload or signature, another
// algorithm and an absent or empty kid are refused.
func TestVerifyEAR_TamperedToken(t *testing.T) {
	iss, key := newIssuer(t)
	keys := []crypto.PublicKey{&key.PublicKey}
	issued, token, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(issued)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	changed := *issued
	changed.ExpiresAt += 3600
	longer, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[len(signature)-1] ^= 0x01

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	es384, err := signTyped(p384, jose.ES384, EARMediaType, payload)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(opts *jose.SignerOptions) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts.WithType(EARMediaType))
		if err != nil {
			t.Fatal(err)
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := obj.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	cases := []struct {
		name  string
		token string
		keys  []crypto.PublicKey
	}{
		{"payload", parts[0] + "." + b64(longer) + "." + parts[2], keys},
		{"signature", parts[0] + "." + parts[1] + "." + b64(signature), keys},
		{"algorithm", es384, []crypto.PublicKey{&p384.PublicKey}},
		{"no kid", sign(&jose.SignerOptions{}), keys},
		{"empty kid", sign((&jose.SignerOptions{}).WithHeader(headerKeyID, "")), keys},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if ear, err := VerifyEAR(tc.token, tc.keys, es256, fixedAt.Add(time.Minute), earWant()); ear != nil || !errors.Is(err, ErrInvalidResult) {
				t.Fatalf("VerifyEAR = %+v, %v, want ErrInvalidResult", ear, err)
			}
		})
	}
}

// TestXKMSVersion: the verifier build is go-xkms's version, never that of
// the program it is linked into.
func TestXKMSVersion(t *testing.T) {
	const host = "example.com/host"
	cases := []struct {
		name string
		bi   debug.BuildInfo
		want string
	}{
		{"main module", debug.BuildInfo{Main: debug.Module{Path: xkmsModule, Version: "v1.2.3"}}, "v1.2.3"},
		{"dependency", debug.BuildInfo{
			Main: debug.Module{Path: host, Version: "v9.9.9"},
			Deps: []*debug.Module{{Path: "example.com/other", Version: "v0.0.1"}, {Path: xkmsModule, Version: "v1.2.3"}},
		}, "v1.2.3"},
		{"replaced dependency", debug.BuildInfo{
			Main: debug.Module{Path: host, Version: "v9.9.9"},
			Deps: []*debug.Module{{Path: xkmsModule, Version: "v1.2.3", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.2.4"}}},
		}, "v1.2.4"},
		{"absent", debug.BuildInfo{Main: debug.Module{Path: host, Version: "v9.9.9"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := xkmsVersion(&tc.bi); got != tc.want {
				t.Fatalf("xkmsVersion = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIssueDICE_WithVerifierVersion(t *testing.T) {
	iss, err := NewIssuer("xkms-verifier", newP256(t), es256, WithVerifierVersion("v7.8.9"))
	if err != nil {
		t.Fatal(err)
	}
	ear, _, err := iss.IssueDICE("acme", tfwEvidence(dice.HardwareAppraisal{}))
	if err != nil {
		t.Fatal(err)
	}
	if ear.VerifierID.Build != "go-xkms v7.8.9" {
		t.Fatalf("verifier build = %q", ear.VerifierID.Build)
	}
}

// cborString encodes a CBOR byte (major type 2) or text (3) string.
func cborString(major byte, b []byte) []byte {
	head := []byte{major<<5 | byte(len(b))}
	if len(b) >= 24 {
		head = []byte{major<<5 | 24, byte(len(b))}
	}
	return append(head, b...)
}

// tfwCoSWID is the CoSWID of an image with one "fw" layer, under key 3
// (evidence) for a device's claims set or key 6 (payload) for a reference.
func tfwCoSWID(filesKey byte) []byte {
	return bytes.Join([][]byte{
		{0xA5, 0x00}, cborString(2, bytes.Repeat([]byte{0x7F}, 16)),
		{0x01}, cborString(3, []byte("tfw")),
		{0x02, 0xA2, 0x18, 0x1F}, cborString(3, []byte("tfw")), {0x18, 0x21, 0x01},
		{filesKey, 0xA1, 0x11, 0xA2, 0x07, 0x82, 0x01}, cborString(2, bytes.Repeat([]byte{0x22}, 32)),
		{0x18, 0x18}, cborString(3, []byte("fw")),
		{0x0C, 0x00},
	}, nil)
}

// tfwChain is a root-issued alias certificate carrying a trusted-firmware
// claims set over earNonce and earUeid, and its root.
func tfwChain(t *testing.T) []*x509.Certificate {
	t.Helper()
	uccs, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{Nonce: earNonce, Other: map[int64][]byte{
		256: cborString(2, earUeid),
		258: {0x19, 0x72, 0xC1},
		259: cborString(2, []byte{0x00, 0x0C, 0x04}),
		265: {0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02},
		273: append([]byte{0x81, 0x82, 0x19, 0x01, 0x02}, cborString(2, tfwCoSWID(0x03))...),
	}})
	if err != nil {
		t.Fatal(err)
	}
	rootKey, leafKey := newP256(t), newP256(t)
	template := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: fixedAt.Add(-time.Hour), NotAfter: fixedAt.Add(time.Hour),
			BasicConstraintsValid: true,
		}
	}
	create := func(tmpl, parent *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootTemplate := template(1, "DICE Root")
	rootTemplate.KeyUsage, rootTemplate.IsCA = x509.KeyUsageCertSign, true
	root := create(rootTemplate, rootTemplate, rootKey.Public())
	leafTemplate := template(2, "DICE Alias")
	leafTemplate.KeyUsage, leafTemplate.ExtraExtensions = x509.KeyUsageDigitalSignature, []pkix.Extension{uccs}
	return []*x509.Certificate{create(leafTemplate, root, leafKey.Public()), root}
}

// TestIssueDICE_FromVerifiedChain issues the EAR of what dice.Verify returns
// for an alias chain. Only a chain verified against the expected ueid
// affirms instance-identity, and only its EAR verifies for a wanted ueid.
func TestIssueDICE_FromVerifiedChain(t *testing.T) {
	chain := tfwChain(t)
	roots := x509.NewCertPool()
	roots.AddCert(chain[1])
	tag, err := refvalue.SoftwareTagFromCoSWID(tfwCoSWID(0x06))
	if err != nil {
		t.Fatal(err)
	}
	model := dice.Model{OEMID: dice.OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}}
	for name, tc := range map[string]struct {
		expected []byte
		identity Value
	}{
		"ueid expected": {earUeid, ValueAffirming},
		// The Verifier compared no ueid: the EAR is refused where a ueid is
		// wanted and passes where only the nonce is.
		"ueid not expected": {nil, ValueNoClaim},
	} {
		t.Run(name, func(t *testing.T) {
			ev, err := dice.Verify(chain, &dice.VerifyOptions{
				TrustedRoots: roots, CurrentTime: fixedAt, ExpectedNonce: earNonce, ExpectedUeid: tc.expected,
				LayerReferences:  []dice.LayerReference{{OEMID: model.OEMID, HWModel: model.HWModel, Tag: tag}},
				TierEndorsements: []dice.TierEndorsement{{Model: model, Tier: dice.CryptoTierTrustZone}},
			})
			if err != nil {
				t.Fatal(err)
			}
			iss, key := newIssuer(t)
			_, token, err := iss.IssueDICE("acme", ev)
			if err != nil {
				t.Fatal(err)
			}
			keys, expect := []crypto.PublicKey{&key.PublicKey}, earWant()
			if tc.identity == ValueNoClaim {
				if ear, err := VerifyEAR(token, keys, es256, fixedAt.Add(time.Minute), expect); ear != nil || !errors.Is(err, ErrInvalidResult) || !strings.Contains(err.Error(), "instance-identity") {
					t.Fatalf("VerifyEAR with a wanted ueid = %+v, %v, want ErrInvalidResult for the instance-identity claim", ear, err)
				}
				expect.Ueid = nil
			}
			ear, err := VerifyEAR(token, keys, es256, fixedAt.Add(time.Minute), expect)
			if err != nil {
				t.Fatal(err)
			}
			// The chain declares no root type, so the endorsed TrustZone
			// tier is contradicted.
			want := EARAppraisal{
				Nonce: b64(earNonce), Ueid: b64(earUeid), Status: TierContraindicated,
				TrustVector: TrustVector{InstanceIdentity: tc.identity, Executables: 3, Hardware: ValueContraindicated},
				CryptoTier:  tierPtr(dice.CryptoTierTrustZone),
			}
			if got := ear.Submods[EARSubmodDICE]; !reflect.DeepEqual(got, want) {
				t.Fatalf("appraisal = %+v, want %+v", got, want)
			}
		})
	}
}
