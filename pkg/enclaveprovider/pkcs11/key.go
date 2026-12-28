package pkcs11

import (
	"bytes"
	"errors"
	"unsafe"
)

// maxKeyID is the longest CKA_ID a key is named by: a sealed blob gives its
// length one byte.
const maxKeyID = 255

// key is a secret key object of the token that passed [checkKey].
type key struct {
	id     []byte
	object ulong
}

// findKey finds the one secret key object with the CKA_ID id and refuses it
// unless it is an AES key of the size, held as [checkKey] asks.
func findKey(module cryptoki, session ulong, id []byte, bits int) (*key, error) {
	var found []ulong
	err := withLocked(func(l *struct {
		template [2]attribute
		class    ulong
		id       [maxKeyID]byte
		object   ulong
		count    ulong
	}) error {
		l.class = ckoSecretKey
		copy(l.id[:], id)
		l.template = [2]attribute{
			{kind: ckaClass, value: addressOf(&l.class), valueLen: ulong(unsafe.Sizeof(l.class))},
			{kind: ckaID, value: addressOf(&l.id), valueLen: ulong(len(id))},
		}
		rv := module.call(fnFindObjectsInit, uintptr(session), addressOf(&l.template), uintptr(len(l.template)))
		if err := answered(fnFindObjectsInit, rv); err != nil {
			return err
		}
		var err error
		// Two are enough to know that the key is not the only one.
		for len(found) < 2 {
			rv := module.call(fnFindObjects, uintptr(session), addressOf(&l.object), 1, addressOf(&l.count))
			if err = answered(fnFindObjects, rv); err != nil || l.count == 0 {
				break
			}
			found = append(found, l.object)
		}
		return errors.Join(err, answered(fnFindObjectsFinal, module.call(fnFindObjectsFinal, uintptr(session))))
	})
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, &KeySelectionError{ID: bytes.Clone(id), Reason: ErrKeyNotFound}
	case 1:
	default:
		return nil, &KeySelectionError{ID: bytes.Clone(id), Reason: ErrKeyAmbiguous}
	}
	if err := checkKey(module, session, found[0], id, bits); err != nil {
		return nil, err
	}
	return &key{id: bytes.Clone(id), object: found[0]}, nil
}

// checkKey refuses the object with a [KeyRefusedError] that names the first
// attribute that is not as it must be. An attribute the token does not
// disclose is not.
func checkKey(module cryptoki, session, object ulong, id []byte, bits int) error {
	const yes, no = 1, 0 // CK_TRUE and CK_FALSE
	for _, must := range []struct {
		name string
		kind ulong
		flag bool // a CK_BBOOL, and otherwise a CK_ULONG
		be   ulong
	}{
		{"CKA_KEY_TYPE", ckaKeyType, false, ckkAES},
		{"CKA_VALUE_LEN", ckaValueLen, false, ulong(bits / 8)},
		{"CKA_TOKEN", ckaToken, true, yes},
		{"CKA_PRIVATE", ckaPrivate, true, yes}, // the login protects private objects only
		{"CKA_SENSITIVE", ckaSensitive, true, yes},
		{"CKA_EXTRACTABLE", ckaExtractable, true, no},
		{"CKA_ENCRYPT", ckaEncrypt, true, yes},
		{"CKA_DECRYPT", ckaDecrypt, true, yes},
	} {
		value, disclosed, err := readAttribute(module, session, object, must.kind, must.flag)
		if err != nil {
			return err
		}
		if !disclosed || value != must.be {
			return &KeyRefusedError{ID: bytes.Clone(id), Attribute: must.name, Disclosed: disclosed}
		}
	}
	return nil
}

// readAttribute reads a CK_BBOOL (flag) or a CK_ULONG of the object. The
// token does not disclose it when it says so, or answers with no value of
// that size.
func readAttribute(module cryptoki, session, object, kind ulong, flag bool) (value ulong, disclosed bool, err error) {
	err = withLocked(func(l *struct {
		template attribute
		number   ulong
		flag     byte
	}) error {
		size := ulong(unsafe.Sizeof(l.number))
		l.template = attribute{kind: kind, value: addressOf(&l.number), valueLen: size}
		if flag {
			size = 1
			l.template = attribute{kind: kind, value: addressOf(&l.flag), valueLen: size}
		}
		rv := module.call(fnGetAttributeValue, uintptr(session), uintptr(object), addressOf(&l.template), 1)
		if rv == ckrAttributeSensitive || rv == ckrAttributeTypeInvalid {
			return nil
		}
		if err := answered(fnGetAttributeValue, rv); err != nil {
			return err
		}
		disclosed = l.template.valueLen == size
		value = l.number
		if flag {
			value = ulong(l.flag)
		}
		return nil
	})
	return value, disclosed, err
}
