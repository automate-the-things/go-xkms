package pkcs11

import (
	"encoding/binary"
	"strconv"
)

// A sealed blob is, in this order:
//
//	version     1 byte, blobVersion
//	mechanism   4 bytes, the CK_MECHANISM_TYPE, big-endian
//	id length   1 byte
//	id          the CKA_ID of the key it is sealed under
//	nonce       12 bytes
//	ciphertext  the sealed key and the 16-byte tag
//
// The tag covers the purpose and everything before the nonce as well.
const (
	blobVersion = 1

	blobHeaderBytes = 1 + 4 + 1 // up to the id
	nonceBytes      = 12
	tagBytes        = 16

	// maxKeyBytes is the longest key that is sealed. go-enclave hands over 32
	// bytes.
	maxKeyBytes = 128
)

// purpose is what a blob holds. It is part of what the tag covers and not of
// the blob, so a blob made for one purpose does not open for the other.
type purpose string

const (
	purposeKey  purpose = "go-xkms/enclaveprovider/pkcs11/v1/protected-key"
	purposeRoot purpose = "go-xkms/enclaveprovider/pkcs11/v1/sealed-root"
)

// maxDataBytes is the longest result of [purpose.data].
const maxDataBytes = len(purposeKey) + blobHeaderBytes + maxKeyID

// data is the additional authenticated data of a blob that starts with header.
func (p purpose) data(header []byte) []byte { return append([]byte(p), header...) }

// blobHeader is a blob up to its nonce.
func blobHeader(id []byte) []byte {
	header := binary.BigEndian.AppendUint32([]byte{blobVersion}, uint32(ckmAESGCM))
	return append(append(header, byte(len(id))), id...)
}

// sealedBlob is a blob taken apart. Its members are parts of the blob itself.
type sealedBlob struct {
	header     []byte // what the tag covers of the blob
	id         []byte
	nonce      []byte
	ciphertext []byte // with the tag
}

// keyLen is the length of the sealed key.
func (b sealedBlob) keyLen() int { return len(b.ciphertext) - tagBytes }

// parseBlob takes a blob apart. One that is not of the form above matches
// enclave.ErrSealedAuthentication, whatever is wrong with it.
func parseBlob(blob []byte) (sealedBlob, error) {
	refused := func(reason string) (sealedBlob, error) {
		return sealedBlob{}, &authError{reason: "the blob " + reason}
	}
	if len(blob) < blobHeaderBytes {
		return refused("is too short")
	}
	if blob[0] != blobVersion {
		return refused("has version " + strconv.Itoa(int(blob[0])))
	}
	if kind := binary.BigEndian.Uint32(blob[1:]); kind != uint32(ckmAESGCM) {
		return refused("names mechanism 0x" + strconv.FormatUint(uint64(kind), 16))
	}
	idLen := int(blob[blobHeaderBytes-1])
	if idLen == 0 {
		return refused("names no key")
	}
	header := blobHeaderBytes + idLen
	switch keyLen := len(blob) - header - nonceBytes - tagBytes; {
	case keyLen < 1:
		return refused("is too short")
	case keyLen > maxKeyBytes:
		return refused("is too long")
	}
	return sealedBlob{
		header:     blob[:header],
		id:         blob[blobHeaderBytes:header],
		nonce:      blob[header : header+nonceBytes],
		ciphertext: blob[header+nonceBytes:],
	}, nil
}
