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

package sessionbinding

import (
	"crypto"
	"encoding/binary"
	"fmt"
	"hash"
	"math"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// Labels of the digests, ASCII with no terminator. They keep a leaf digest, a
// report data value and the binding digests of pkg/keyrelease apart.
const (
	// LeafLabel labels the digest of one challenge.
	LeafLabel = "xkms-session-binding-leaf-v1"
	// RootLabel labels the digest of a window's tree root.
	RootLabel = "xkms-session-binding-root-v1"
)

// reportDataSize is the size of the report-data field a confidential VM report
// carries; a shorter digest is right-padded with zeros to it.
const reportDataSize = 64

// Presence byte of a leaf digest: whether an exporter value follows.
const (
	exporterAbsent  = 0
	exporterPresent = 1
)

// quotedBankHashes are the register bank hashes a TPM quote may select. SHA-1
// is not evidence of state.
var quotedBankHashes = map[crypto.Hash]bool{
	crypto.SHA256: true,
	crypto.SHA384: true,
	crypto.SHA512: true,
}

// LeafDigest returns the digest of one challenge,
//
//	H(LeafLabel ‖ P ‖ len(nonce) ‖ nonce ‖ len(SPKI) ‖ SPKI ‖ presence ‖ exporter)
//
// where H is p.BindingHash, P is p.Encode(), each length is a 16-bit big-endian
// integer, servingSPKI is the DER SubjectPublicKeyInfo of the serving key and
// presence is one byte. A nil exporter is a challenge without a channel
// binding: presence is 0 and nothing follows. Any other exporter, an empty one
// included, sets presence to 1, so the two never share a digest.
func LeafDigest(p Params, nonce, servingSPKI, exporter []byte) ([]byte, error) {
	h, err := labelledHash(LeafLabel, p)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		what  string
		value []byte
	}{{"nonce", nonce}, {"serving public key", servingSPKI}} {
		if len(f.value) == 0 || len(f.value) > math.MaxUint16 {
			return nil, fmt.Errorf("%w: %s of %d bytes, want 1 to %d", errInvalidInput, f.what, len(f.value), math.MaxUint16)
		}
		h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(f.value))))
		h.Write(f.value)
	}
	if exporter == nil {
		h.Write([]byte{exporterAbsent})
	} else {
		h.Write([]byte{exporterPresent})
		h.Write(exporter)
	}
	return h.Sum(nil), nil
}

// ReportData returns the 64 bytes the evidence of a window binds,
//
//	H(RootLabel ‖ P ‖ treeSize ‖ root)
//
// right-padded with zeros, where H is p.BindingHash, P is p.Encode(), treeSize
// is the number of the tree's leaves as a 64-bit big-endian integer and root is
// its root under p.TreeHash. A tree of no leaves, and a root of another length
// than p.TreeHash gives, are refused.
func ReportData(p Params, treeSize uint64, root []byte) ([]byte, error) {
	h, err := labelledHash(RootLabel, p)
	if err != nil {
		return nil, err
	}
	if treeSize == 0 {
		return nil, fmt.Errorf("%w: tree of no leaves", errInvalidInput)
	}
	if want := treeHashes[p.TreeHash].Size(); len(root) != want {
		return nil, fmt.Errorf("%w: %s tree root of %d bytes, want %d", errInvalidInput, p.TreeHash, len(root), want)
	}
	h.Write(binary.BigEndian.AppendUint64(nil, treeSize))
	h.Write(root)
	out := make([]byte, reportDataSize)
	copy(out, h.Sum(nil))
	return out, nil
}

// QualifyingData returns the qualifying data a TPM quote carries for
// reportData: its hash with bank, the hash of the register bank the quote
// selects. A TPM bounds qualifying data by its largest digest, so the 64 bytes
// may not fit; their hash in the quoted bank always does. A bank a quote may
// not select, SHA-1 among them, returns cryptoagility.ErrNoAllowedAlgorithm,
// and a value that is not the 64 bytes of ReportData is refused.
func QualifyingData(reportData []byte, bank crypto.Hash) ([]byte, error) {
	if !quotedBankHashes[bank] {
		return nil, fmt.Errorf("%w: register bank %v", cryptoagility.ErrNoAllowedAlgorithm, bank)
	}
	if len(reportData) != reportDataSize {
		return nil, fmt.Errorf("%w: report data of %d bytes, want %d", errInvalidInput, len(reportData), reportDataSize)
	}
	h := bank.New()
	h.Write(reportData)
	return h.Sum(nil), nil
}

// labelledHash returns p's binding hash with label and P written to it.
func labelledHash(label string, p Params) (hash.Hash, error) {
	enc, err := p.Encode()
	if err != nil {
		return nil, err
	}
	h := bindingHashes[p.BindingHash].New()
	h.Write([]byte(label))
	h.Write(enc)
	return h, nil
}
