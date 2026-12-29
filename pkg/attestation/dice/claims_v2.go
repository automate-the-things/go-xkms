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

package dice

import (
	"strconv"

	"github.com/fxamacker/cbor/v2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/securityevent"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// cborMajorTypeText is the CBOR major type of a text string.
const cborMajorTypeText = 3

// ClaimsSetV2 is what a verified version-2 alias claims set states beyond
// the version-1 set: its profile and its submodules.
type ClaimsSetV2 struct {
	// Profile is the eat_profile claim (265), ProfileAliasClaimsSetV2.
	Profile string

	// SecurityEventDigest is the security-event record's Detached Submodule
	// Digest as the device carried it under SubmodSecurityEvent: the CBOR
	// array [alg, digest] (RFC 9711 §4.2.18.2). securityevent.
	// ParseDetachedDigest reads it.
	SecurityEventDigest []byte

	// SecurityEvent is the record the digest names, decoded, when the caller
	// handed the record in and it matched the digest. Nil otherwise: the
	// record travels beside the evidence, not in the certificate.
	SecurityEvent *securityevent.Record
}

// IsClaimsSetV2 reports whether claims carries a version-2 claim,
// eat_profile (265) or submods (266). A set that carries either is judged as
// a version-2 set by VerifyClaimsSetV2.
func IsClaimsSetV2(claims *ClaimsSet) bool {
	if claims == nil {
		return false
	}
	_, profile := claims.Other[ClaimEatProfile]
	_, submods := claims.Other[ClaimSubmods]
	return profile || submods
}

// VerifyClaimsSetV2 checks the version-2 claims of an alias claims set and
// returns them.
//
// The set must carry ueid (256) and measurements (273) beside the nonce, an
// eat_profile (265) that is a CBOR text string naming
// ProfileAliasClaimsSetV2, and a submods (266) that is a non-empty map keyed
// by text names, each a submodule this verifier knows. The security-event
// submodule is a Detached Submodule Digest: its shape is checked with
// securityevent.ParseDetachedDigest, and, when securityEventRecord is
// non-nil, the record is checked against it with securityevent.
// VerifyDetached. A submodule failure is ErrSubmoduleInvalid joined with the
// securityevent error.
//
// It does not authenticate the set. The caller reads the set only from an
// anchored leaf, as Verify does: one verified to a configured trusted root
// (VerifyOptions.TrustedRoots) or one signed by the key the caller holds for
// its issuer (VerifyOptions.LeafSignerKey).
func VerifyClaimsSetV2(claims *ClaimsSet, securityEventRecord []byte) (*ClaimsSetV2, error) {
	if claims == nil {
		return nil, ErrNilClaimsSet
	}
	for _, key := range []int64{ClaimUeid, ClaimMeasurements} {
		if _, present := claims.Other[key]; !present {
			return nil, &errs.Detail{
				Err:    ErrMalformedClaimsSet,
				Detail: "a version-2 claims set carries no claim " + strconv.FormatInt(key, 10),
			}
		}
	}

	profile, err := decodeEatProfile(claims.Other[ClaimEatProfile])
	if err != nil {
		return nil, err
	}
	if profile != ProfileAliasClaimsSetV2 {
		return nil, &errs.Detail{Err: ErrUnknownEatProfile, Detail: strconv.Quote(profile)}
	}

	submods, err := decodeSubmods(claims.Other[ClaimSubmods])
	if err != nil {
		return nil, err
	}
	result := &ClaimsSetV2{Profile: profile}
	for name, value := range submods {
		if name != SubmodSecurityEvent {
			return nil, &errs.Detail{Err: ErrUnknownSubmodule, Detail: strconv.Quote(name)}
		}
		record, err := verifySecurityEventSubmodule(value, securityEventRecord)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrSubmoduleInvalid, Detail: "submodule " + strconv.Quote(name), Cause: err}
		}
		result.SecurityEventDigest = append([]byte(nil), value...)
		result.SecurityEvent = record
	}
	return result, nil
}

// decodeEatProfile reads the eat_profile claim as a CBOR text string only.
func decodeEatProfile(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", &errs.Detail{Err: ErrMalformedEatProfile, Detail: "a version-2 claims set carries no eat_profile"}
	}
	if raw[0]>>cborMajorTypeShift != cborMajorTypeText {
		return "", &errs.Detail{Err: ErrMalformedEatProfile, Detail: "eat_profile is not a text string"}
	}
	var profile string
	if err := uccsDecMode.Unmarshal(raw, &profile); err != nil {
		return "", &errs.Joined{Lead: ErrMalformedEatProfile, Detail: "eat_profile could not be decoded", Cause: err}
	}
	return profile, nil
}

// decodeSubmods reads the submods claim as a non-empty map of text names to
// raw submodule values.
func decodeSubmods(raw []byte) (map[string][]byte, error) {
	if len(raw) == 0 {
		return nil, &errs.Detail{Err: ErrMalformedSubmods, Detail: "a version-2 claims set carries no submods"}
	}
	if raw[0]>>cborMajorTypeShift != cborMajorTypeMap {
		return nil, &errs.Detail{Err: ErrMalformedSubmods, Detail: "submods is not a map"}
	}
	var entries map[any]cbor.RawMessage
	if err := uccsDecMode.Unmarshal(raw, &entries); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformedSubmods, Detail: "submods could not be decoded", Cause: err}
	}
	if len(entries) == 0 {
		return nil, &errs.Detail{Err: ErrMalformedSubmods, Detail: "submods is empty, so it names no submodule"}
	}
	submods := make(map[string][]byte, len(entries))
	for key, value := range entries {
		name, ok := key.(string)
		if !ok {
			return nil, &errs.Detail{Err: ErrMalformedSubmods, Detail: "a submodule name is not a text string"}
		}
		submods[name] = value
	}
	return submods, nil
}

// verifySecurityEventSubmodule checks the security-event submodule, a
// Detached Submodule Digest, and the record when one is given.
func verifySecurityEventSubmodule(dsd, record []byte) (*securityevent.Record, error) {
	if record == nil {
		if _, _, err := securityevent.ParseDetachedDigest(dsd); err != nil {
			return nil, err
		}
		return nil, nil
	}
	decoded, err := securityevent.VerifyDetached(record, dsd)
	if err != nil {
		return nil, err
	}
	return &decoded, nil
}
