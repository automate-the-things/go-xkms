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

//go:build kubernetes

package kmsplugin

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// MaxKeyIDSize is the KMS v2 limit on a key_id: it must be shorter.
	MaxKeyIDSize = 1024

	// MaxKeyNameLength is the longest go-xkms key name.
	MaxKeyNameLength = 255

	// keyIDSeparator joins the key name and the version. No go-xkms key
	// name contains it.
	keyIDSeparator = "/"
)

// keyID is a KMS v2 key_id: a go-xkms key and one of its versions,
// "<key>/<version>". It always comes from go-xkms: Encrypt takes the
// version that encrypted, Status the current one.
type keyID struct {
	name    string
	version uint32
}

// String returns the key_id the API server stores.
func (k keyID) String() string {
	return k.name + keyIDSeparator + strconv.FormatUint(uint64(k.version), 10)
}

// parseKeyID parses a key_id strictly: one separator, a valid key name,
// and a version in canonical decimal (no sign, no leading zero) from 1.
func parseKeyID(s string) (keyID, error) {
	if s == "" {
		return keyID{}, fmt.Errorf("%w: empty", ErrMalformedKeyID)
	}
	if len(s) >= MaxKeyIDSize {
		return keyID{}, fmt.Errorf("%w: %d bytes, the limit is under %d", ErrMalformedKeyID, len(s), MaxKeyIDSize)
	}
	name, version, ok := strings.Cut(s, keyIDSeparator)
	if !ok {
		return keyID{}, fmt.Errorf("%w: no %q between key and version", ErrMalformedKeyID, keyIDSeparator)
	}
	if err := checkKeyName(name); err != nil {
		return keyID{}, fmt.Errorf("%w: %v", ErrMalformedKeyID, err)
	}
	v, err := parseVersion(version)
	if err != nil {
		return keyID{}, fmt.Errorf("%w: %v", ErrMalformedKeyID, err)
	}
	return keyID{name: name, version: v}, nil
}

// parseVersion parses a version number in canonical decimal from 1 to
// 4294967295.
func parseVersion(s string) (uint32, error) {
	if s == "" {
		return 0, errors.New("empty version")
	}
	if s[0] == '0' {
		return 0, fmt.Errorf("version %q is zero or has a leading zero", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("version %q is not a decimal number", s)
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("version %q is out of range", s)
	}
	return uint32(v), nil
}

// checkKeyName accepts a go-xkms key name: 1 to 255 ASCII letters,
// digits, '_', '.' and '-'.
func checkKeyName(name string) error {
	if name == "" {
		return errors.New("empty key name")
	}
	if len(name) > MaxKeyNameLength {
		return fmt.Errorf("key name is %d bytes, the limit is %d", len(name), MaxKeyNameLength)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
		default:
			return fmt.Errorf("key name has byte %#x at %d; only letters, digits, '_', '.' and '-' are allowed", c, i)
		}
	}
	return nil
}
