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

package luks

// The crypto policy over a released-key volume (docs/crypto-agility/
// engineering.md sections 4 to 6). Formatting a volume and writing a keyslot
// are new uses; opening a volume that exists is a verification, so a value a
// policy retired still opens it until its VerifyUntil.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The values a volume is formatted with when the caller states none and a
// policy limits them, in order of preference: the format's default first.
var (
	volumeCiphers  = []string{DefaultVolumeCipher, "aes-cbc-essiv:sha256"}
	volumeKeySizes = []int{luks2.DefaultKeySize, 256}
)

// volumeKDFs are the keyslot KDFs in the same order.
func volumeKDFs() []luks2.KDFType {
	return []luks2.KDFType{luks2.DefaultKDFType(), luks2.KDFArgon2id, luks2.KDFArgon2i, luks2.KDFPBKDF2}
}

// validatePolicies returns the error of the first invalid policy.
func validatePolicies(policies []*cryptoagility.Policy) error {
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("luks: crypto policy: %w", err)
		}
	}
	return nil
}

// listed reports whether a policy limits one of uses.
func listed(policies []*cryptoagility.Policy, uses ...cryptoagility.Use) bool {
	return slices.ContainsFunc(policies, func(p *cryptoagility.Policy) bool {
		return slices.ContainsFunc(uses, func(use cryptoagility.Use) bool {
			return cryptoagility.ListsUse(use, p, nil)
		})
	})
}

// volumeKey is a volume key of bits bits, so the policies rate AES-XTS by
// the key it runs with.
func volumeKey(bits int) *cryptoagility.Key {
	return &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: bits}
}

// permitValue checks the header value name of a LUKS2 use against each
// policy that lists the use; key is the volume key of a cipher or a key
// size and nil for the others. A zero openedAt is a new use, which every
// policy must allow; any other is the time an existing volume is opened at.
func permitValue(use cryptoagility.Use, name string, key *cryptoagility.Key, openedAt time.Time, policies []*cryptoagility.Policy) error {
	n := cryptoagility.Name(name)
	for _, p := range policies {
		if !cryptoagility.ListsUse(use, p, nil) {
			continue
		}
		if !openedAt.IsZero() {
			if err := cryptoagility.PermitVerify(use, n, p, nil, openedAt); err != nil {
				return err
			}
			if cryptoagility.Permit(use, n, p, nil) != nil {
				// Retired, inside its grace period, which no other
				// limit of p shortens.
				continue
			}
		}
		allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(n), p, nil, key)
		if err != nil {
			return fmt.Errorf("%w: %s %q: %w", cryptoagility.ErrNoAllowedAlgorithm, use, name, err)
		}
		if !allowed.Contains(n) {
			return fmt.Errorf("%w: %s %q is outside the policy", cryptoagility.ErrNoAllowedAlgorithm, use, name)
		}
	}
	return nil
}

// permitCipher checks a cipher together with the volume key size it runs
// with.
func permitCipher(cipher string, bits int, openedAt time.Time, policies []*cryptoagility.Policy) error {
	key := volumeKey(bits)
	if err := permitValue(cryptoagility.UseLUKS2Cipher, cipher, key, openedAt, policies); err != nil {
		return err
	}
	return permitValue(cryptoagility.UseLUKS2KeySize, strconv.Itoa(bits), key, openedAt, policies)
}

// chooseKDF returns kdf for a new keyslot: a KDF the caller names must be
// allowed, and one it leaves open is the default, or the next KDF the
// policies allow. With no policy over the KDF, kdf is returned as it is.
func chooseKDF(kdf luks2.KDFParams, policies []*cryptoagility.Policy) (luks2.KDFParams, error) {
	if !listed(policies, cryptoagility.UseLUKS2KDF) {
		return kdf, nil
	}
	candidates := []luks2.KDFType{kdf.Type}
	if kdf.Type == "" {
		candidates = volumeKDFs()
	}
	var errs []error
	for _, c := range candidates {
		err := permitValue(cryptoagility.UseLUKS2KDF, string(c), nil, time.Time{}, policies)
		if err == nil {
			kdf.Type = c
			return kdf, nil
		}
		errs = append(errs, err)
	}
	return luks2.KDFParams{}, fmt.Errorf("%w: %w", ErrAlgorithmNotAllowed, errors.Join(errs...))
}

// choose resolves the parameters of a new volume under the policies: a value
// the caller states must be allowed, and one it leaves open is the default,
// or the next value the policies allow that formats a volume with the
// others. A parameter no policy limits stays as it is.
func (p VolumeParams) choose(policies []*cryptoagility.Policy) (VolumeParams, error) {
	if err := validatePolicies(policies); err != nil {
		return VolumeParams{}, err
	}
	kdf, err := chooseKDF(p.KDF, policies)
	if err != nil {
		return VolumeParams{}, err
	}
	p.KDF = kdf
	integrity := p.Integrity
	if integrity == "" {
		integrity = IntegrityNone
	}
	if err := permitValue(cryptoagility.UseLUKS2Integrity, integrity, nil, time.Time{}, policies); err != nil {
		return VolumeParams{}, fmt.Errorf("%w: %w", ErrAlgorithmNotAllowed, err)
	}
	if !listed(policies, cryptoagility.UseLUKS2Cipher, cryptoagility.UseLUKS2KeySize) {
		return p, nil
	}
	ciphers, sizes := []string{p.Cipher}, []int{p.KeySize}
	if p.Cipher == "" {
		ciphers = volumeCiphers
	}
	if p.KeySize == 0 {
		sizes = volumeKeySizes
	}
	var errs []error
	for _, cipher := range ciphers {
		for _, size := range sizes {
			candidate := p
			candidate.Cipher, candidate.KeySize = cipher, size
			err := permitCipher(cipher, size, time.Time{}, policies)
			if err == nil {
				err = candidate.formatParams().Validate()
			}
			if err == nil {
				return candidate, nil
			}
			errs = append(errs, err)
		}
	}
	return VolumeParams{}, fmt.Errorf("%w: %w", ErrAlgorithmNotAllowed, errors.Join(errs...))
}

// permitKeyslots returns the keyslots of slots whose header values the
// policies permit to open now, or the refusals when they permit none. With
// no policy it returns slots.
func permitKeyslots(h *luks2.Header, slots []int, integrity string, policies []*cryptoagility.Policy) ([]int, error) {
	if !listed(policies, cryptoagility.UseLUKS2Cipher, cryptoagility.UseLUKS2KeySize,
		cryptoagility.UseLUKS2KDF, cryptoagility.UseLUKS2Integrity) {
		return slots, nil
	}
	now := time.Now()
	if err := permitValue(cryptoagility.UseLUKS2Integrity, integrity, nil, now, policies); err != nil {
		return nil, err
	}
	var (
		permitted []int
		errs      []error
	)
	for _, slot := range h.Keyslots() {
		if !slices.Contains(slots, slot.ID) {
			continue
		}
		if err := permitKeyslot(h, slot, now, policies); err != nil {
			errs = append(errs, fmt.Errorf("keyslot %d: %w", slot.ID, err))
			continue
		}
		permitted = append(permitted, slot.ID)
	}
	if len(permitted) == 0 {
		if len(errs) == 0 {
			return nil, fmt.Errorf("%w: names no keyslot of the volume", ErrInvalidReleaseToken)
		}
		return nil, errors.Join(errs...)
	}
	return permitted, nil
}

// permitKeyslot checks one keyslot: its KDF, and the cipher of each data
// segment under the volume key the keyslot holds.
func permitKeyslot(h *luks2.Header, slot luks2.KeyslotInfo, now time.Time, policies []*cryptoagility.Policy) error {
	if err := permitValue(cryptoagility.UseLUKS2KDF, string(slot.KDF.Type), nil, now, policies); err != nil {
		return err
	}
	for _, segment := range h.Segments() {
		if err := permitCipher(segment.Encryption, slot.KeySize*8, now, policies); err != nil {
			return err
		}
	}
	return nil
}
