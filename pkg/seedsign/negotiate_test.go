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

package seedsign

import (
	"crypto"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

func allSchemes() cryptoagility.Set {
	set := make(cryptoagility.Set, len(dsseSchemes))
	for name := range dsseSchemes {
		set[name] = struct{}{}
	}
	return set
}

func TestChooseScheme_DefaultIsECDSASHA384(t *testing.T) {
	got, err := ChooseScheme(nil, allSchemes(), ecKey(t, elliptic.P384()).Public())
	if err != nil || got != "ECDSA-SHA384" {
		t.Errorf("ChooseScheme = %q, %v, want ECDSA-SHA384", got, err)
	}
}

func TestChooseScheme_FirstOfferedInAllowedSet(t *testing.T) {
	allowed := cryptoagility.NewSet("ECDSA-SHA384", "ECDSA-SHA512", "Ed25519", "ML-DSA-65")
	offer := []cryptoagility.Name{"ML-DSA-65", "Ed25519", "ECDSA-SHA256", "ECDSA-SHA512", "ECDSA-SHA384"}
	got, err := ChooseScheme(offer, allowed, ecKey(t, elliptic.P384()).Public())
	if err != nil || got != "ECDSA-SHA512" {
		t.Errorf("ChooseScheme = %q, %v, want ECDSA-SHA512", got, err)
	}
}

func TestChooseScheme_NoAllowedAlgorithm(t *testing.T) {
	key := ecKey(t, elliptic.P384()).Public()
	for name, tc := range map[string]struct {
		offer   []cryptoagility.Name
		allowed cryptoagility.Set
	}{
		"offer outside the set": {[]cryptoagility.Name{"ECDSA-SHA256"}, cryptoagility.NewSet("ECDSA-SHA384")},
		"no name fits the key":  {nil, cryptoagility.NewSet("Ed25519")},
		"no DSSE verifier":      {nil, cryptoagility.NewSet("ML-DSA-65")},
		"empty set":             {nil, nil},
	} {
		if got, err := ChooseScheme(tc.offer, tc.allowed, key); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
			t.Errorf("%s: ChooseScheme = %q, %v, want ErrNoAllowedAlgorithm", name, got, err)
		}
	}
}

func TestChooseScheme_RefusesUnratedKey(t *testing.T) {
	if got, err := ChooseScheme(nil, allSchemes(), nil); !errors.Is(err, cryptoagility.ErrInvalidKey) {
		t.Errorf("ChooseScheme(nil key) = %q, %v, want ErrInvalidKey", got, err)
	}
}

func TestHashFor(t *testing.T) {
	for name, want := range map[cryptoagility.Name]crypto.Hash{"ECDSA-SHA384": crypto.SHA384, "Ed25519": 0} {
		if got, err := HashFor(name); err != nil || got != want {
			t.Errorf("HashFor(%s) = %v, %v, want %v", name, got, err, want)
		}
	}
	if _, err := HashFor("ML-DSA-65"); !errors.Is(err, ErrSchemeRefused) {
		t.Errorf("HashFor(ML-DSA-65) = %v, want ErrSchemeRefused", err)
	}
}
