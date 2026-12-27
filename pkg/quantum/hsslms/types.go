// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package hsslms

import (
	"crypto/sha256"
	"crypto/sha3"
	"strconv"
)

// lmsCode is the IANA type code of an LMS parameter set: the hash function and
// the height of one Merkle tree.
type lmsCode uint32

// The LMS parameter sets SP 800-208 approves. RFC 8554 assigns the codes of the
// SHA-256 sets with 32-byte nodes, RFC 9858 the others.
const (
	lmsSHA256M32H5  lmsCode = 0x05
	lmsSHA256M32H10 lmsCode = 0x06
	lmsSHA256M32H15 lmsCode = 0x07
	lmsSHA256M32H20 lmsCode = 0x08
	lmsSHA256M32H25 lmsCode = 0x09
	lmsSHA256M24H5  lmsCode = 0x0a
	lmsSHA256M24H10 lmsCode = 0x0b
	lmsSHA256M24H15 lmsCode = 0x0c
	lmsSHA256M24H20 lmsCode = 0x0d
	lmsSHA256M24H25 lmsCode = 0x0e
	lmsSHAKEM32H5   lmsCode = 0x0f
	lmsSHAKEM32H10  lmsCode = 0x10
	lmsSHAKEM32H15  lmsCode = 0x11
	lmsSHAKEM32H20  lmsCode = 0x12
	lmsSHAKEM32H25  lmsCode = 0x13
	lmsSHAKEM24H5   lmsCode = 0x14
	lmsSHAKEM24H10  lmsCode = 0x15
	lmsSHAKEM24H15  lmsCode = 0x16
	lmsSHAKEM24H20  lmsCode = 0x17
	lmsSHAKEM24H25  lmsCode = 0x18
)

// String returns the name the RFCs give the parameter set.
func (t lmsCode) String() string {
	if params, ok := lmsParameterSets[t]; ok {
		return params.name
	}
	return "unknown LMS type " + hexCode(uint32(t))
}

// lmotsCode is the IANA type code of an LM-OTS parameter set: the hash function
// and the Winternitz width of the one-time signatures in a tree's leaves.
type lmotsCode uint32

// The LM-OTS parameter sets SP 800-208 approves. RFC 8554 assigns the codes of
// the SHA-256 sets with 32-byte hashes, RFC 9858 the others.
const (
	lmotsSHA256N32W1 lmotsCode = 0x01
	lmotsSHA256N32W2 lmotsCode = 0x02
	lmotsSHA256N32W4 lmotsCode = 0x03
	lmotsSHA256N32W8 lmotsCode = 0x04
	lmotsSHA256N24W1 lmotsCode = 0x05
	lmotsSHA256N24W2 lmotsCode = 0x06
	lmotsSHA256N24W4 lmotsCode = 0x07
	lmotsSHA256N24W8 lmotsCode = 0x08
	lmotsSHAKEN32W1  lmotsCode = 0x09
	lmotsSHAKEN32W2  lmotsCode = 0x0a
	lmotsSHAKEN32W4  lmotsCode = 0x0b
	lmotsSHAKEN32W8  lmotsCode = 0x0c
	lmotsSHAKEN24W1  lmotsCode = 0x0d
	lmotsSHAKEN24W2  lmotsCode = 0x0e
	lmotsSHAKEN24W4  lmotsCode = 0x0f
	lmotsSHAKEN24W8  lmotsCode = 0x10
)

// String returns the name the RFCs give the parameter set.
func (t lmotsCode) String() string {
	if params, ok := lmotsParameterSets[t]; ok {
		return params.name
	}
	return "unknown LM-OTS type " + hexCode(uint32(t))
}

func hexCode(code uint32) string {
	return "0x" + strconv.FormatUint(uint64(code), 16)
}

// hashFunction is one of the four hash functions of the parameter sets:
// SHA-256 or SHAKE256, with an output of size bytes. Two values are equal only
// if they name the same function with the same output size.
type hashFunction struct {
	shake bool
	size  int
}

var (
	sha256n32 = hashFunction{size: 32}
	sha256n24 = hashFunction{size: 24}
	shaken32  = hashFunction{shake: true, size: 32}
	shaken24  = hashFunction{shake: true, size: 24}
)

// sum returns the hash of the concatenation of parts.
func (h hashFunction) sum(parts ...[]byte) []byte {
	if h.shake {
		// Neither Write nor Read of a SHAKE state reports an error.
		state := sha3.NewSHAKE256()
		for _, part := range parts {
			_, _ = state.Write(part)
		}
		out := make([]byte, h.size)
		_, _ = state.Read(out)
		return out
	}
	state := sha256.New()
	for _, part := range parts {
		_, _ = state.Write(part)
	}
	return state.Sum(nil)[:h.size]
}

// lmsParameters is one row of RFC 8554 table 2 or RFC 9858 table 2. The node
// size m is the output size of the hash function.
type lmsParameters struct {
	name   string
	hash   hashFunction
	height int
}

var lmsParameterSets = map[lmsCode]lmsParameters{
	lmsSHA256M32H5:  {name: "LMS_SHA256_M32_H5", hash: sha256n32, height: 5},
	lmsSHA256M32H10: {name: "LMS_SHA256_M32_H10", hash: sha256n32, height: 10},
	lmsSHA256M32H15: {name: "LMS_SHA256_M32_H15", hash: sha256n32, height: 15},
	lmsSHA256M32H20: {name: "LMS_SHA256_M32_H20", hash: sha256n32, height: 20},
	lmsSHA256M32H25: {name: "LMS_SHA256_M32_H25", hash: sha256n32, height: 25},
	lmsSHA256M24H5:  {name: "LMS_SHA256_M24_H5", hash: sha256n24, height: 5},
	lmsSHA256M24H10: {name: "LMS_SHA256_M24_H10", hash: sha256n24, height: 10},
	lmsSHA256M24H15: {name: "LMS_SHA256_M24_H15", hash: sha256n24, height: 15},
	lmsSHA256M24H20: {name: "LMS_SHA256_M24_H20", hash: sha256n24, height: 20},
	lmsSHA256M24H25: {name: "LMS_SHA256_M24_H25", hash: sha256n24, height: 25},
	lmsSHAKEM32H5:   {name: "LMS_SHAKE_M32_H5", hash: shaken32, height: 5},
	lmsSHAKEM32H10:  {name: "LMS_SHAKE_M32_H10", hash: shaken32, height: 10},
	lmsSHAKEM32H15:  {name: "LMS_SHAKE_M32_H15", hash: shaken32, height: 15},
	lmsSHAKEM32H20:  {name: "LMS_SHAKE_M32_H20", hash: shaken32, height: 20},
	lmsSHAKEM32H25:  {name: "LMS_SHAKE_M32_H25", hash: shaken32, height: 25},
	lmsSHAKEM24H5:   {name: "LMS_SHAKE_M24_H5", hash: shaken24, height: 5},
	lmsSHAKEM24H10:  {name: "LMS_SHAKE_M24_H10", hash: shaken24, height: 10},
	lmsSHAKEM24H15:  {name: "LMS_SHAKE_M24_H15", hash: shaken24, height: 15},
	lmsSHAKEM24H20:  {name: "LMS_SHAKE_M24_H20", hash: shaken24, height: 20},
	lmsSHAKEM24H25:  {name: "LMS_SHAKE_M24_H25", hash: shaken24, height: 25},
}

// lmotsParameters is one row of RFC 8554 table 1 or RFC 9858 table 1.
type lmotsParameters struct {
	name string
	hash hashFunction
	// width is w, the number of bits one hash chain signs.
	width int
	// chains is p, the number of hash chains in a signature.
	chains uint16
	// shift is ls, the left shift that puts the checksum in the bits the last
	// chains sign.
	shift int
}

var lmotsParameterSets = map[lmotsCode]lmotsParameters{
	lmotsSHA256N32W1: {name: "LMOTS_SHA256_N32_W1", hash: sha256n32, width: 1, chains: 265, shift: 7},
	lmotsSHA256N32W2: {name: "LMOTS_SHA256_N32_W2", hash: sha256n32, width: 2, chains: 133, shift: 6},
	lmotsSHA256N32W4: {name: "LMOTS_SHA256_N32_W4", hash: sha256n32, width: 4, chains: 67, shift: 4},
	lmotsSHA256N32W8: {name: "LMOTS_SHA256_N32_W8", hash: sha256n32, width: 8, chains: 34, shift: 0},
	lmotsSHA256N24W1: {name: "LMOTS_SHA256_N24_W1", hash: sha256n24, width: 1, chains: 200, shift: 8},
	lmotsSHA256N24W2: {name: "LMOTS_SHA256_N24_W2", hash: sha256n24, width: 2, chains: 101, shift: 6},
	lmotsSHA256N24W4: {name: "LMOTS_SHA256_N24_W4", hash: sha256n24, width: 4, chains: 51, shift: 4},
	lmotsSHA256N24W8: {name: "LMOTS_SHA256_N24_W8", hash: sha256n24, width: 8, chains: 26, shift: 0},
	lmotsSHAKEN32W1:  {name: "LMOTS_SHAKE_N32_W1", hash: shaken32, width: 1, chains: 265, shift: 7},
	lmotsSHAKEN32W2:  {name: "LMOTS_SHAKE_N32_W2", hash: shaken32, width: 2, chains: 133, shift: 6},
	lmotsSHAKEN32W4:  {name: "LMOTS_SHAKE_N32_W4", hash: shaken32, width: 4, chains: 67, shift: 4},
	lmotsSHAKEN32W8:  {name: "LMOTS_SHAKE_N32_W8", hash: shaken32, width: 8, chains: 34, shift: 0},
	lmotsSHAKEN24W1:  {name: "LMOTS_SHAKE_N24_W1", hash: shaken24, width: 1, chains: 200, shift: 8},
	lmotsSHAKEN24W2:  {name: "LMOTS_SHAKE_N24_W2", hash: shaken24, width: 2, chains: 101, shift: 6},
	lmotsSHAKEN24W4:  {name: "LMOTS_SHAKE_N24_W4", hash: shaken24, width: 4, chains: 51, shift: 4},
	lmotsSHAKEN24W8:  {name: "LMOTS_SHAKE_N24_W8", hash: shaken24, width: 8, chains: 26, shift: 0},
}
