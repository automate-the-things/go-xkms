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

// LMSType is the IANA type code of an LMS parameter set: the hash function and
// the height of one Merkle tree.
type LMSType uint32

// The LMS parameter sets SP 800-208 approves. RFC 8554 assigns the codes of the
// SHA-256 sets with 32-byte nodes, RFC 9858 the others.
const (
	LMSSHA256M32H5  LMSType = 0x05
	LMSSHA256M32H10 LMSType = 0x06
	LMSSHA256M32H15 LMSType = 0x07
	LMSSHA256M32H20 LMSType = 0x08
	LMSSHA256M32H25 LMSType = 0x09
	LMSSHA256M24H5  LMSType = 0x0a
	LMSSHA256M24H10 LMSType = 0x0b
	LMSSHA256M24H15 LMSType = 0x0c
	LMSSHA256M24H20 LMSType = 0x0d
	LMSSHA256M24H25 LMSType = 0x0e
	LMSSHAKEM32H5   LMSType = 0x0f
	LMSSHAKEM32H10  LMSType = 0x10
	LMSSHAKEM32H15  LMSType = 0x11
	LMSSHAKEM32H20  LMSType = 0x12
	LMSSHAKEM32H25  LMSType = 0x13
	LMSSHAKEM24H5   LMSType = 0x14
	LMSSHAKEM24H10  LMSType = 0x15
	LMSSHAKEM24H15  LMSType = 0x16
	LMSSHAKEM24H20  LMSType = 0x17
	LMSSHAKEM24H25  LMSType = 0x18
)

// String returns the name the RFCs give the parameter set.
func (t LMSType) String() string {
	if params, ok := lmsParameterSets[t]; ok {
		return params.name
	}
	return "unknown LMS type " + hexCode(uint32(t))
}

// LMOTSType is the IANA type code of an LM-OTS parameter set: the hash function
// and the Winternitz width of the one-time signatures in a tree's leaves.
type LMOTSType uint32

// The LM-OTS parameter sets SP 800-208 approves. RFC 8554 assigns the codes of
// the SHA-256 sets with 32-byte hashes, RFC 9858 the others.
const (
	LMOTSSHA256N32W1 LMOTSType = 0x01
	LMOTSSHA256N32W2 LMOTSType = 0x02
	LMOTSSHA256N32W4 LMOTSType = 0x03
	LMOTSSHA256N32W8 LMOTSType = 0x04
	LMOTSSHA256N24W1 LMOTSType = 0x05
	LMOTSSHA256N24W2 LMOTSType = 0x06
	LMOTSSHA256N24W4 LMOTSType = 0x07
	LMOTSSHA256N24W8 LMOTSType = 0x08
	LMOTSSHAKEN32W1  LMOTSType = 0x09
	LMOTSSHAKEN32W2  LMOTSType = 0x0a
	LMOTSSHAKEN32W4  LMOTSType = 0x0b
	LMOTSSHAKEN32W8  LMOTSType = 0x0c
	LMOTSSHAKEN24W1  LMOTSType = 0x0d
	LMOTSSHAKEN24W2  LMOTSType = 0x0e
	LMOTSSHAKEN24W4  LMOTSType = 0x0f
	LMOTSSHAKEN24W8  LMOTSType = 0x10
)

// String returns the name the RFCs give the parameter set.
func (t LMOTSType) String() string {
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

var lmsParameterSets = map[LMSType]lmsParameters{
	LMSSHA256M32H5:  {name: "LMS_SHA256_M32_H5", hash: sha256n32, height: 5},
	LMSSHA256M32H10: {name: "LMS_SHA256_M32_H10", hash: sha256n32, height: 10},
	LMSSHA256M32H15: {name: "LMS_SHA256_M32_H15", hash: sha256n32, height: 15},
	LMSSHA256M32H20: {name: "LMS_SHA256_M32_H20", hash: sha256n32, height: 20},
	LMSSHA256M32H25: {name: "LMS_SHA256_M32_H25", hash: sha256n32, height: 25},
	LMSSHA256M24H5:  {name: "LMS_SHA256_M24_H5", hash: sha256n24, height: 5},
	LMSSHA256M24H10: {name: "LMS_SHA256_M24_H10", hash: sha256n24, height: 10},
	LMSSHA256M24H15: {name: "LMS_SHA256_M24_H15", hash: sha256n24, height: 15},
	LMSSHA256M24H20: {name: "LMS_SHA256_M24_H20", hash: sha256n24, height: 20},
	LMSSHA256M24H25: {name: "LMS_SHA256_M24_H25", hash: sha256n24, height: 25},
	LMSSHAKEM32H5:   {name: "LMS_SHAKE_M32_H5", hash: shaken32, height: 5},
	LMSSHAKEM32H10:  {name: "LMS_SHAKE_M32_H10", hash: shaken32, height: 10},
	LMSSHAKEM32H15:  {name: "LMS_SHAKE_M32_H15", hash: shaken32, height: 15},
	LMSSHAKEM32H20:  {name: "LMS_SHAKE_M32_H20", hash: shaken32, height: 20},
	LMSSHAKEM32H25:  {name: "LMS_SHAKE_M32_H25", hash: shaken32, height: 25},
	LMSSHAKEM24H5:   {name: "LMS_SHAKE_M24_H5", hash: shaken24, height: 5},
	LMSSHAKEM24H10:  {name: "LMS_SHAKE_M24_H10", hash: shaken24, height: 10},
	LMSSHAKEM24H15:  {name: "LMS_SHAKE_M24_H15", hash: shaken24, height: 15},
	LMSSHAKEM24H20:  {name: "LMS_SHAKE_M24_H20", hash: shaken24, height: 20},
	LMSSHAKEM24H25:  {name: "LMS_SHAKE_M24_H25", hash: shaken24, height: 25},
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

var lmotsParameterSets = map[LMOTSType]lmotsParameters{
	LMOTSSHA256N32W1: {name: "LMOTS_SHA256_N32_W1", hash: sha256n32, width: 1, chains: 265, shift: 7},
	LMOTSSHA256N32W2: {name: "LMOTS_SHA256_N32_W2", hash: sha256n32, width: 2, chains: 133, shift: 6},
	LMOTSSHA256N32W4: {name: "LMOTS_SHA256_N32_W4", hash: sha256n32, width: 4, chains: 67, shift: 4},
	LMOTSSHA256N32W8: {name: "LMOTS_SHA256_N32_W8", hash: sha256n32, width: 8, chains: 34, shift: 0},
	LMOTSSHA256N24W1: {name: "LMOTS_SHA256_N24_W1", hash: sha256n24, width: 1, chains: 200, shift: 8},
	LMOTSSHA256N24W2: {name: "LMOTS_SHA256_N24_W2", hash: sha256n24, width: 2, chains: 101, shift: 6},
	LMOTSSHA256N24W4: {name: "LMOTS_SHA256_N24_W4", hash: sha256n24, width: 4, chains: 51, shift: 4},
	LMOTSSHA256N24W8: {name: "LMOTS_SHA256_N24_W8", hash: sha256n24, width: 8, chains: 26, shift: 0},
	LMOTSSHAKEN32W1:  {name: "LMOTS_SHAKE_N32_W1", hash: shaken32, width: 1, chains: 265, shift: 7},
	LMOTSSHAKEN32W2:  {name: "LMOTS_SHAKE_N32_W2", hash: shaken32, width: 2, chains: 133, shift: 6},
	LMOTSSHAKEN32W4:  {name: "LMOTS_SHAKE_N32_W4", hash: shaken32, width: 4, chains: 67, shift: 4},
	LMOTSSHAKEN32W8:  {name: "LMOTS_SHAKE_N32_W8", hash: shaken32, width: 8, chains: 34, shift: 0},
	LMOTSSHAKEN24W1:  {name: "LMOTS_SHAKE_N24_W1", hash: shaken24, width: 1, chains: 200, shift: 8},
	LMOTSSHAKEN24W2:  {name: "LMOTS_SHAKE_N24_W2", hash: shaken24, width: 2, chains: 101, shift: 6},
	LMOTSSHAKEN24W4:  {name: "LMOTS_SHAKE_N24_W4", hash: shaken24, width: 4, chains: 51, shift: 4},
	LMOTSSHAKEN24W8:  {name: "LMOTS_SHAKE_N24_W8", hash: shaken24, width: 8, chains: 26, shift: 0},
}
