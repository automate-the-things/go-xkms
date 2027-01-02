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

// Package sessionbinding binds attestation evidence to a caller's nonce, to
// the public key that serves the session and, when the caller supplies it, to
// the TLS exporter value of that session (SPEC row manifest-session-binding).
//
// Each challenge gives one leaf digest (LeafDigest). The leaves of a window
// form a Merkle tree, and the evidence carries the digest of its root
// (ReportData), as a confidential VM's report data or, hashed once more, as a
// TPM quote's qualifying data (QualifyingData). The algorithm names are inside
// both digests, so an answer whose names were changed no longer matches.
package sessionbinding

import (
	"crypto"
	_ "crypto/sha256" // registers SHA-256
	_ "crypto/sha512" // registers SHA-384 and SHA-512
	"encoding/binary"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// DefaultTreeHash is the tree hash an answer names by default.
const DefaultTreeHash = "SHA-384"

// bindingHashes are the binding hashes this build computes, by their canonical
// names (docs/crypto-agility/engineering.md). They are the ones pkg/keyrelease
// allows.
var bindingHashes = map[string]crypto.Hash{
	"SHA-384": crypto.SHA384,
	"SHA-512": crypto.SHA512,
}

// treeHashes are the tree hashes this build computes, by their canonical
// names.
var treeHashes = map[string]crypto.Hash{
	"SHA-256": crypto.SHA256,
	"SHA-384": crypto.SHA384,
	"SHA-512": crypto.SHA512,
}

// Params are the algorithm parameters the digests cover.
type Params struct {
	// BindingHash names the hash of the leaf digest and of the report data:
	// SHA-384 or SHA-512.
	BindingHash string
	// TreeHash names the hash of the window's Merkle tree: SHA-256, SHA-384 or
	// SHA-512.
	TreeHash string
}

// Encode returns the canonical encoding P of the parameters: the binding hash
// name, then the tree hash name, each preceded by its length as a 16-bit
// big-endian integer, so no two parameter sets encode alike. A name this build
// does not compute, the empty one included, returns
// cryptoagility.ErrNoAllowedAlgorithm.
func (p Params) Encode() ([]byte, error) {
	if _, _, err := p.hashes(); err != nil {
		return nil, err
	}
	var out []byte
	for _, name := range []string{p.BindingHash, p.TreeHash} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(name)))
		out = append(out, name...)
	}
	return out, nil
}

// hashes returns the binding hash and the tree hash p names.
func (p Params) hashes() (binding, tree crypto.Hash, err error) {
	binding, ok := bindingHashes[p.BindingHash]
	if !ok {
		return 0, 0, fmt.Errorf("%w: binding hash %q", cryptoagility.ErrNoAllowedAlgorithm, p.BindingHash)
	}
	tree, ok = treeHashes[p.TreeHash]
	if !ok {
		return 0, 0, fmt.Errorf("%w: tree hash %q", cryptoagility.ErrNoAllowedAlgorithm, p.TreeHash)
	}
	return binding, tree, nil
}
