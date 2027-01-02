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

// Package hsslms verifies HSS/LMS signatures: the stateful hash-based
// signatures of RFC 8554 with the parameter sets SP 800-208 approves, whose
// type codes RFC 8554 and RFC 9858 assign.
//
// The package verifies and does nothing else. An HSS/LMS private key is a
// supply of one-time keys, and a one-time key used twice lets anyone forge, so
// SP 800-208 section 8.1 allows signing only in a hardware module that keeps the
// index of the next one-time key and never exports the key.
//
// SP 800-208 section 4 requires one hash function through a whole HSS key: the
// one-time signatures and the trees of every level use it. A public key or a
// signature that mixes two is refused.
//
// The verifier is code of this project over the hashes of the standard library.
// It is not part of the Go Cryptographic Module, and crypto/fips140 cannot see
// it, so ParsePublicKey and Verify refuse with ErrFIPSMode in FIPS mode.
package hsslms

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"errors"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// AlgorithmName is the name of the algorithm on every surface that takes
	// one.
	AlgorithmName = "HSS-LMS"

	// maxLevels is the largest number of levels of an HSS key.
	maxLevels = 8

	// identifierSize is the size of I, the identifier of one LMS tree.
	identifierSize = 16
)

var (
	// ErrFIPSMode is returned in FIPS mode.
	ErrFIPSMode = errors.New("hsslms: HSS/LMS verification is not part of the Go Cryptographic Module, and is refused under FIPS 140 mode")

	// ErrInvalidPublicKey is returned for a public key that does not have the
	// RFC 8554 encoding.
	ErrInvalidPublicKey = errors.New("hsslms: invalid public key")

	// ErrUnsupportedParameterSet is returned for a type code SP 800-208 does
	// not approve, and for a key or signature that mixes hash functions.
	ErrUnsupportedParameterSet = errors.New("hsslms: unsupported parameter set")

	// ErrMalformedSignature is returned for a signature that does not have the
	// encoding the public key calls for.
	ErrMalformedSignature = errors.New("hsslms: malformed signature")

	// ErrInvalidSignature is returned for a well-formed signature that was not
	// made over the message with the private key of the public key.
	ErrInvalidSignature = errors.New("hsslms: signature verification failed")
)

// The domain separation values of RFC 8554 section 7.1, in network byte order.
var (
	domainPublicKey = []byte{0x80, 0x80} // D_PBLC
	domainMessage   = []byte{0x81, 0x81} // D_MESG
	domainLeaf      = []byte{0x82, 0x82} // D_LEAF
	domainInterior  = []byte{0x83, 0x83} // D_INTR
)

// PublicKey is an HSS public key. ParsePublicKey makes one; the zero value
// verifies nothing.
type PublicKey struct {
	levels uint32
	top    lmsPublicKey
}

// lmsPublicKey is the public key of one LMS tree.
type lmsPublicKey struct {
	lmsType    lmsCode
	lms        lmsParameters
	lmotsType  lmotsCode
	lmots      lmotsParameters
	identifier []byte
	root       []byte
}

// lmsSignature is a signature by one LMS tree, with the parameter sets of the
// key it was parsed for.
type lmsSignature struct {
	leaf       uint32
	randomizer []byte
	chains     []byte
	path       []byte
}

// signedKey is the LMS public key of one level below the top, with the
// signature the level above made over its encoding.
type signedKey struct {
	encoded   []byte
	key       lmsPublicKey
	signature lmsSignature
}

// ParsePublicKey parses the RFC 8554 section 6.1 encoding of an HSS public key:
// the number of levels and the LMS public key of the top tree. It keeps no
// reference to data.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	if fips140.Enabled() {
		return nil, ErrFIPSMode
	}
	in := &reader{rest: data, malformed: ErrInvalidPublicKey}
	levels, err := in.uint32("number of levels")
	if err != nil {
		return nil, err
	}
	if levels < 1 || levels > maxLevels {
		return nil, &errs.Detail{Err: ErrInvalidPublicKey, Detail: strconv.FormatUint(uint64(levels), 10) + " levels, not 1 to 8"}
	}
	top, err := in.lmsPublicKey()
	if err != nil {
		return nil, err
	}
	if err := in.end(); err != nil {
		return nil, err
	}
	// The fields are slices of data. Only a valid key is copied, so the size of
	// a refused input costs no memory.
	top.identifier = bytes.Clone(top.identifier)
	top.root = bytes.Clone(top.root)
	return &PublicKey{levels: levels, top: top}, nil
}

// Verify checks an HSS signature over message, the whole message and not a
// digest of it. It returns nil only if the signature is valid. A signature that
// cannot be read returns ErrMalformedSignature or ErrUnsupportedParameterSet,
// one that does not verify ErrInvalidSignature.
//
// The whole signature is parsed before anything is hashed, so an input that is
// not a signature costs no hash chain (RFC 8554 section 6.3).
func Verify(pk *PublicKey, message, signature []byte) error {
	if fips140.Enabled() {
		return ErrFIPSMode
	}
	if pk == nil || pk.levels == 0 {
		return &errs.Detail{Err: ErrInvalidPublicKey, Detail: "not initialized"}
	}

	in := &reader{rest: signature, malformed: ErrMalformedSignature}
	signedKeys, err := in.uint32("number of signed public keys")
	if err != nil {
		return err
	}
	if signedKeys != pk.levels-1 {
		return &errs.Detail{Err: ErrMalformedSignature, Detail: "the number of levels is not the one of the public key"}
	}
	key := pk.top
	chain := make([]signedKey, signedKeys)
	for i := range chain {
		if chain[i], err = in.signedKey(key); err != nil {
			return err
		}
		key = chain[i].key
	}
	last, err := in.lmsSignature(key)
	if err != nil {
		return err
	}
	if err := in.end(); err != nil {
		return err
	}

	key = pk.top
	for _, next := range chain {
		if !key.verify(next.encoded, next.signature) {
			return ErrInvalidSignature
		}
		key = next.key
	}
	if !key.verify(message, last) {
		return ErrInvalidSignature
	}
	return nil
}

// verify computes the root of the tree from the signature and compares it with
// the public key (RFC 8554 algorithms 6 and 6a).
func (k lmsPublicKey) verify(message []byte, signature lmsSignature) bool {
	hash := k.lms.hash
	node := uint32(1)<<k.lms.height + signature.leaf
	value := hash.sum(k.identifier, uint32Bytes(node), domainLeaf, k.oneTimeKey(message, signature))
	for path := signature.path; node > 1; path = path[hash.size:] {
		left, right := value, path[:hash.size]
		if node%2 == 1 {
			left, right = right, left
		}
		node /= 2
		value = hash.sum(k.identifier, uint32Bytes(node), domainInterior, left, right)
	}
	return bytes.Equal(value, k.root)
}

// oneTimeKey computes the LM-OTS public key the signature was made with, if it
// was made over message (RFC 8554 algorithm 4b): it completes every hash chain
// from the digit of the message's hash that the chain signs.
func (k lmsPublicKey) oneTimeKey(message []byte, signature lmsSignature) []byte {
	params := k.lmots
	hash := params.hash
	leaf := uint32Bytes(signature.leaf)

	digits := hash.sum(k.identifier, leaf, domainMessage, signature.randomizer, message)
	digits = binary.BigEndian.AppendUint16(digits, params.checksum(digits))

	last := params.maxDigit()
	ends := make([]byte, 0, len(signature.chains))
	values := signature.chains
	var step [3]byte // the chain and the position in it: u16str(i) || u8str(j)
	for i := range params.chains {
		value := values[:hash.size]
		values = values[hash.size:]
		binary.BigEndian.PutUint16(step[:], i)
		for j := params.digit(digits, int(i)); j < last; j++ {
			step[2] = j
			value = hash.sum(k.identifier, leaf, step[:], value)
		}
		ends = append(ends, value...)
	}
	return hash.sum(k.identifier, leaf, domainPublicKey, ends)
}

// maxDigit is 2^w - 1, the last position of a hash chain.
func (p lmotsParameters) maxDigit() byte {
	return 0xff >> (8 - p.width)
}

// digit returns the i-th group of w bits of data, from the most significant bit
// on (coef in RFC 8554 section 3.1.3).
func (p lmotsParameters) digit(data []byte, i int) byte {
	perByte := 8 / p.width
	return data[i/perByte] >> (8 - p.width*(i%perByte+1)) & p.maxDigit()
}

// checksum returns the checksum of the hash of a message (RFC 8554 algorithm
// 2). It falls when a digit of the hash rises, so no one can move a signature
// to another hash by completing chains.
func (p lmotsParameters) checksum(digest []byte) uint16 {
	var sum uint16
	for i := range len(digest) * 8 / p.width {
		sum += uint16(p.maxDigit() - p.digit(digest, i))
	}
	return sum << p.shift
}

// reader takes the fields of an encoded key or signature from the front of
// rest. A field that is not there is refused with the malformed sentinel.
type reader struct {
	rest      []byte
	malformed error
}

func (r *reader) bytes(n int, field string) ([]byte, error) {
	if len(r.rest) < n {
		return nil, &errs.Detail{Err: r.malformed, Detail: "truncated in the " + field}
	}
	out := r.rest[:n:n]
	r.rest = r.rest[n:]
	return out, nil
}

func (r *reader) uint32(field string) (uint32, error) {
	raw, err := r.bytes(4, field)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(raw), nil
}

// end refuses bytes after the last field.
func (r *reader) end() error {
	if len(r.rest) != 0 {
		return &errs.Detail{Err: r.malformed, Detail: strconv.Itoa(len(r.rest)) + " bytes after the end"}
	}
	return nil
}

// lmsPublicKey reads the public key of one tree (RFC 8554 section 5.3).
func (r *reader) lmsPublicKey() (lmsPublicKey, error) {
	var key lmsPublicKey
	code, err := r.uint32("LMS type")
	if err != nil {
		return key, err
	}
	key.lmsType = lmsCode(code)
	lms, ok := lmsParameterSets[key.lmsType]
	if !ok {
		return key, &errs.Detail{Err: ErrUnsupportedParameterSet, Detail: key.lmsType.String()}
	}
	key.lms = lms
	if code, err = r.uint32("LM-OTS type"); err != nil {
		return key, err
	}
	key.lmotsType = lmotsCode(code)
	lmots, ok := lmotsParameterSets[key.lmotsType]
	if !ok {
		return key, &errs.Detail{Err: ErrUnsupportedParameterSet, Detail: key.lmotsType.String()}
	}
	key.lmots = lmots
	if lms.hash != lmots.hash {
		return key, &errs.Detail{Err: ErrUnsupportedParameterSet, Detail: lms.name + " with " + lmots.name + ", two hash functions in one key"}
	}
	if key.identifier, err = r.bytes(identifierSize, "key identifier"); err != nil {
		return key, err
	}
	key.root, err = r.bytes(lms.hash.size, "root")
	return key, err
}

// lmsSignature reads a signature by the tree of key (RFC 8554 section 5.4).
// A type code that names no approved set is refused as unsupported. One that
// does is the one of key, or it is no signature by that tree.
func (r *reader) lmsSignature(key lmsPublicKey) (lmsSignature, error) {
	var signature lmsSignature
	var err error
	if signature.leaf, err = r.uint32("leaf number"); err != nil {
		return signature, err
	}
	if signature.leaf>>key.lms.height != 0 {
		return signature, &errs.Detail{Err: r.malformed, Detail: "leaf number outside the tree"}
	}
	code, err := r.uint32("LM-OTS type")
	if err != nil {
		return signature, err
	}
	gotLMOTS := lmotsCode(code)
	if _, ok := lmotsParameterSets[gotLMOTS]; !ok {
		return signature, &errs.Detail{Err: ErrUnsupportedParameterSet, Detail: gotLMOTS.String()}
	}
	if gotLMOTS != key.lmotsType {
		return signature, &errs.Detail{Err: r.malformed, Detail: gotLMOTS.String() + ", and the public key has " + key.lmotsType.String()}
	}
	size := key.lmots.hash.size
	if signature.randomizer, err = r.bytes(size, "randomizer"); err != nil {
		return signature, err
	}
	if signature.chains, err = r.bytes(size*int(key.lmots.chains), "one-time signature"); err != nil {
		return signature, err
	}
	if code, err = r.uint32("LMS type"); err != nil {
		return signature, err
	}
	gotLMS := lmsCode(code)
	if _, ok := lmsParameterSets[gotLMS]; !ok {
		return signature, &errs.Detail{Err: ErrUnsupportedParameterSet, Detail: gotLMS.String()}
	}
	if gotLMS != key.lmsType {
		return signature, &errs.Detail{Err: r.malformed, Detail: gotLMS.String() + ", and the public key has " + key.lmsType.String()}
	}
	signature.path, err = r.bytes(key.lms.hash.size*key.lms.height, "authentication path")
	return signature, err
}

// signedKey reads the signature by the tree of parent over the public key of
// the next level, and that key.
func (r *reader) signedKey(parent lmsPublicKey) (signedKey, error) {
	var next signedKey
	var err error
	if next.signature, err = r.lmsSignature(parent); err != nil {
		return next, err
	}
	start := r.rest
	if next.key, err = r.lmsPublicKey(); err != nil {
		return next, err
	}
	next.encoded = start[:len(start)-len(r.rest)]
	if next.key.lms.hash != parent.lms.hash {
		return next, &errs.Detail{Err: ErrUnsupportedParameterSet, Detail: next.key.lms.name + " under " + parent.lms.name + ", two hash functions in one key"}
	}
	return next, nil
}

func uint32Bytes(v uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, v)
}
