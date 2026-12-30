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

package cryptoagility

// Set is a set of algorithm names, such as the allowed set of a call
// (contract §4). The nil Set contains nothing.
type Set map[Name]struct{}

// NewSet returns a Set of the names.
func NewSet(names ...Name) Set {
	s := make(Set, len(names))
	for _, n := range names {
		s[n] = struct{}{}
	}
	return s
}

// Contains reports whether the set holds the name, matched exactly.
func (s Set) Contains(name Name) bool {
	_, ok := s[name]
	return ok
}

// Negotiate returns the first name of the ordered offer that is in the
// allowed set (contract §5 step 2). The offer's order wins; the allowed
// set has none. With no common name, including an empty offer, it returns
// ErrNoAllowedAlgorithm: a caller whose initiator sent no list offers the
// default before negotiating (§5 step 1).
func Negotiate(offer []Name, allowed Set) (Name, error) {
	for _, n := range offer {
		if allowed.Contains(n) {
			return n, nil
		}
	}
	return "", ErrNoAllowedAlgorithm
}
