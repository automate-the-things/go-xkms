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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The values a volume is formatted with when the caller states none and a
// policy limits them, in order of preference after a default a policy sets:
// the format's default first. The
// ciphers are those that go with each integrity mode.
var (
	volumeCiphers = map[string][]string{
		IntegrityNone:       {DefaultVolumeCipher, "aes-cbc-essiv:sha256"},
		IntegrityHMACSHA256: {DefaultVolumeCipher},
		IntegrityHMACSHA512: {DefaultVolumeCipher},
		IntegrityAEAD:       {"aes-gcm-random"},
	}
	volumeKeySizes = []int{luks2.DefaultKeySize, 256}
)

// integrityKeyBytes is the part of the volume key that is the key of the
// integrity mode, not the cipher's. The modes not listed have none.
var integrityKeyBytes = map[string]int{
	IntegrityHMACSHA256: 32,
	IntegrityHMACSHA512: 64,
}

// knownIntegrity reports whether mode is IntegrityNone or an integrity mode
// go-luks2 offers.
func knownIntegrity(mode string) bool {
	_, ok := volumeCiphers[mode]
	return ok
}

// volumeKDFs are the keyslot KDFs a policy may put in the place of the
// default, in the same order.
var volumeKDFs = []luks2.KDFType{luks2.KDFArgon2id, luks2.KDFArgon2i, luks2.KDFPBKDF2}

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

// setDefaults returns the defaults the policies set for use, the tenant's
// before the operator's: policies holds the operator's first.
func setDefaults(policies []*cryptoagility.Policy, use cryptoagility.Use) []string {
	var names []string
	for _, p := range slices.Backward(policies) {
		if p == nil {
			continue
		}
		for _, up := range p.Uses {
			if up.Use == use && up.Default != "" {
				names = append(names, string(up.Default))
			}
		}
	}
	return names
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
// allowed, and one it leaves open is the default the policies set, else
// go-luks2's default, or the next KDF the policies allow. An Argon2 cost with no KDF names argon2id, as in go-luks2.
// An allowed default keeps its empty type, because go-luks2 gives a default
// PBKDF2 another hash than a named one. A KDF go-luks2 cannot write a keyslot
// with, one the FIPS mode does not approve for example, is refused here,
// before any release is asked for. With no policy over the KDF, kdf is
// returned as it is.
func chooseKDF(kdf luks2.KDFParams, policies []*cryptoagility.Policy) (luks2.KDFParams, error) {
	if !listed(policies, cryptoagility.UseLUKS2KDF) {
		return kdf, nil
	}
	if kdf.Type == "" && (kdf.Time != 0 || kdf.MemoryKiB != 0 || kdf.Parallel != 0) {
		kdf.Type = luks2.KDFArgon2id
	}
	candidates := []luks2.KDFParams{kdf}
	standard := luks2.DefaultKDFType()
	if kdf.Type == "" {
		var kdfs []luks2.KDFType
		for _, name := range setDefaults(policies, cryptoagility.UseLUKS2KDF) {
			kdfs = append(kdfs, luks2.KDFType(name))
		}
		kdfs = append(append(kdfs, standard), volumeKDFs...)
		candidates = nil
		for i, t := range kdfs {
			if slices.Contains(kdfs[:i], t) {
				continue
			}
			candidate := kdf
			if t != standard {
				candidate.Type = t
			}
			candidates = append(candidates, candidate)
		}
	}
	var errs []error
	for _, candidate := range candidates {
		name := candidate.Type
		if name == "" {
			name = standard
		}
		err := permitValue(cryptoagility.UseLUKS2KDF, string(name), nil, time.Time{}, policies)
		if err == nil {
			err = candidate.Validate()
		}
		if err == nil {
			return candidate, nil
		}
		errs = append(errs, err)
	}
	return luks2.KDFParams{}, fmt.Errorf("%w: %w", ErrAlgorithmNotAllowed, errors.Join(errs...))
}

// choose resolves the parameters of a new volume under the policies: a value
// the caller states must be allowed, and one it leaves open is the default
// the policies set, else the format's default, or the next value the
// policies allow that formats a volume with the others. A parameter no policy limits stays as it is. p names its integrity
// mode, which is never replaced.
func (p VolumeParams) choose(policies []*cryptoagility.Policy) (VolumeParams, error) {
	if err := validatePolicies(policies); err != nil {
		return VolumeParams{}, err
	}
	kdf, err := chooseKDF(p.KDF, policies)
	if err != nil {
		return VolumeParams{}, err
	}
	p.KDF = kdf
	if err := permitValue(cryptoagility.UseLUKS2Integrity, p.Integrity, nil, time.Time{}, policies); err != nil {
		return VolumeParams{}, fmt.Errorf("%w: %w", ErrAlgorithmNotAllowed, err)
	}
	if !listed(policies, cryptoagility.UseLUKS2Cipher, cryptoagility.UseLUKS2KeySize) {
		return p, nil
	}
	ciphers, sizes := []string{p.Cipher}, []int{p.KeySize}
	if p.Cipher == "" {
		ciphers = slices.Concat(setDefaults(policies, cryptoagility.UseLUKS2Cipher), volumeCiphers[p.Integrity])
	}
	if p.KeySize == 0 {
		sizes = nil
		for _, name := range setDefaults(policies, cryptoagility.UseLUKS2KeySize) {
			bits, err := strconv.Atoi(name)
			if err != nil {
				return VolumeParams{}, fmt.Errorf("%w: key size %q: %w", ErrAlgorithmNotAllowed, name, err)
			}
			sizes = append(sizes, bits)
		}
		sizes = append(sizes, volumeKeySizes...)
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

// headerValues are the names a LUKS2 header stores that go-luks2's listing
// does not repeat as they are: it lists an unknown KDF as PBKDF2 and leaves
// out a segment's integrity mode.
type headerValues struct {
	kdfs      map[int]string // by keyslot id
	integrity map[int]string // by segment id
}

// readHeaderValues reads them from h's metadata. A keyslot with no KDF has
// the empty name, and so has an integrity mode with no type. A segment that
// states no integrity has IntegrityNone.
func readHeaderValues(h *luks2.Header) (headerValues, error) {
	raw, err := h.MarshalJSON()
	if err != nil {
		return headerValues{}, fmt.Errorf("luks: read header values: %w", err)
	}
	var metadata struct {
		Keyslots map[string]struct {
			KDF struct {
				Type string `json:"type"`
			} `json:"kdf"`
		} `json:"keyslots"`
		Segments map[string]struct {
			Integrity *struct {
				Type string `json:"type"`
			} `json:"integrity"`
		} `json:"segments"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return headerValues{}, fmt.Errorf("luks: read header values: %w", err)
	}
	values := headerValues{
		kdfs:      make(map[int]string, len(metadata.Keyslots)),
		integrity: make(map[int]string, len(metadata.Segments)),
	}
	for name, slot := range metadata.Keyslots {
		id, err := strconv.Atoi(name)
		if err != nil || strconv.Itoa(id) != name {
			continue // not a keyslot id: go-luks2 does not list it
		}
		values.kdfs[id] = slot.KDF.Type
	}
	for name, segment := range metadata.Segments {
		id, err := strconv.Atoi(name)
		if err != nil || strconv.Itoa(id) != name {
			continue // not a segment id
		}
		values.integrity[id] = IntegrityNone
		if segment.Integrity != nil {
			values.integrity[id] = segment.Integrity.Type
		}
	}
	return values, nil
}

// permitIntegrity checks the integrity mode a token records and that of each
// data segment against the policies, to open the volume now.
func permitIntegrity(stored headerValues, recorded string, policies []*cryptoagility.Policy) error {
	now := time.Now()
	for _, mode := range append(slices.Collect(maps.Values(stored.integrity)), recorded) {
		if err := permitValue(cryptoagility.UseLUKS2Integrity, mode, nil, now, policies); err != nil {
			return err
		}
	}
	return nil
}

// matchIntegrity checks that each data segment of h has integrity mode mode,
// and that this build offers the segment's cipher with it, which it does not
// for "aead" in FIPS 140-3 mode: go-luks2 refuses such a volume too, but only
// once it holds the released credential.
func matchIntegrity(h *luks2.Header, stored headerValues, mode string) error {
	for _, segment := range h.Segments() {
		if has := stored.integrity[segment.ID]; has != mode {
			return fmt.Errorf("%w: integrity mode %q, segment %d of the header has %q", ErrInvalidReleaseToken, mode, segment.ID, has)
		}
		if mode == IntegrityNone {
			continue
		}
		if err := (luks2.FormatParams{Cipher: segment.Encryption, Integrity: mode}).Validate(); err != nil {
			return fmt.Errorf("%w: segment %d: %w", ErrAlgorithmNotAllowed, segment.ID, err)
		}
	}
	return nil
}

// permitKeyslots returns the keyslots of slots, in their order, whose header
// values the policies permit to open now, or the refusals when they permit
// none. A keyslot h does not have is luks2.ErrKeyslotNotFound, as it is when
// go-luks2 opens the volume. With no policy it returns slots.
func permitKeyslots(h *luks2.Header, stored headerValues, slots []int, policies []*cryptoagility.Policy) ([]int, error) {
	if !listed(policies, cryptoagility.UseLUKS2Cipher, cryptoagility.UseLUKS2KeySize, cryptoagility.UseLUKS2KDF) {
		return slots, nil
	}
	existing := h.Keyslots()
	named := make([]luks2.KeyslotInfo, 0, len(slots))
	for _, id := range slots {
		i := slices.IndexFunc(existing, func(s luks2.KeyslotInfo) bool { return s.ID == id })
		if i < 0 {
			return nil, fmt.Errorf("%w: keyslot %d does not exist", luks2.ErrKeyslotNotFound, id)
		}
		named = append(named, existing[i])
	}
	now := time.Now()
	var (
		permitted []int
		errs      []error
	)
	for _, slot := range named {
		if err := permitKeyslot(h, stored, slot, now, policies); err != nil {
			errs = append(errs, fmt.Errorf("keyslot %d: %w", slot.ID, err))
			continue
		}
		permitted = append(permitted, slot.ID)
	}
	if len(permitted) == 0 {
		return nil, errors.Join(errs...)
	}
	return permitted, nil
}

// permitKeyslot checks one keyslot: its stored KDF name, and the cipher of
// each data segment under the cipher's part of the volume key the keyslot
// holds, which the key of an HMAC integrity mode follows. A value that
// is no name of its use, an empty one too, is outside every policy over that
// use.
func permitKeyslot(h *luks2.Header, stored headerValues, slot luks2.KeyslotInfo, now time.Time, policies []*cryptoagility.Policy) error {
	if err := permitValue(cryptoagility.UseLUKS2KDF, stored.kdfs[slot.ID], nil, now, policies); err != nil {
		return err
	}
	for _, segment := range h.Segments() {
		bits := (slot.KeySize - integrityKeyBytes[stored.integrity[segment.ID]]) * 8
		if err := permitCipher(segment.Encryption, bits, now, policies); err != nil {
			return err
		}
	}
	return nil
}
