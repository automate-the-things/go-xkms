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

package tpm2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// keyPersister is the part of a TPM that can keep a created key at a
// persistent handle; pkg/tpm2's TPM2 implements it.
type keyPersister interface {
	PersistKey(attrs *types.KeyAttributes, backend store.KeyBackend, handle tpm2.TPMHandle) error
}

// persistentHandle returns the persistent handle attrs asks its key to be
// kept at, or 0 for an ordinary blob-backed key.
func persistentHandle(attrs *types.KeyAttributes) tpm2.TPMHandle {
	if attrs == nil || attrs.TPMAttributes == nil {
		return 0
	}
	return attrs.TPMAttributes.PersistentHandle
}

// signsAtHandle reports whether pkg/tpm2 signs with a key of attrs' type at
// TPMAttributes.Handle and never loads it from its blobs: the restricted keys,
// and with no persistent handle of its own the IDevID.
func signsAtHandle(attrs *types.KeyAttributes) bool {
	return isRestrictedKey(attrs) || attrs.KeyType == types.KeyTypeIDevID
}

// isRestrictedKey reports whether attrs names a restricted signing key.
func isRestrictedKey(attrs *types.KeyAttributes) bool {
	return attrs.KeyType == types.KeyTypeLAK || attrs.KeyType == types.KeyTypeAttestation
}

// signingHandle returns the handle pkg/tpm2 signs at with the key of attrs, or
// 0 for a key it loads from its blobs. A restricted key signs at
// TPMAttributes.Handle whatever persistent handle attrs names. One without a
// handle is ErrKeyNotFound: no object could be checked before it signs.
func signingHandle(attrs *types.KeyAttributes) (tpm2.TPMHandle, error) {
	if handle := persistentHandle(attrs); handle != 0 && !isRestrictedKey(attrs) {
		return handle, nil
	}
	if !signsAtHandle(attrs) {
		return 0, nil
	}
	if attrs.TPMAttributes == nil || attrs.TPMAttributes.Handle == 0 {
		return 0, &errs.Detail{Err: ErrKeyNotFound, Detail: attrs.CN + " names no handle to sign at"}
	}
	return attrs.TPMAttributes.Handle, nil
}

// signingObject reads the key at handle of tpm, the TPM that signs. The handle
// is the one signingHandle returned for attrs. It returns the public key and
// the Name. persistentObject takes no
// restricted key, so one is read here. Its caller compares the public key with
// the one it expects.
func signingObject(tpm pkgtpm2.TrustedPlatformModule, attrs *types.KeyAttributes, handle tpm2.TPMHandle) (crypto.PublicKey, tpm2.TPM2BName, error) {
	if !isRestrictedKey(attrs) {
		key, name, _, err := persistentObject(tpm, attrs, handle)
		return key, name, err
	}
	name, pub, err := readObject(tpm, attrs, handle)
	if err != nil {
		return nil, name, err
	}
	key, err := tpm.ParsePublicKey(tpm2.Marshal(&pub))
	if err != nil {
		return nil, name, &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("0x%08x: %v", uint32(handle), err)}
	}
	return key, name, nil
}

// readObject reads the Name and the public area of the object at handle of tpm. An
// empty handle is ErrKeyNotFound.
func readObject(tpm pkgtpm2.TrustedPlatformModule, attrs *types.KeyAttributes, handle tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	name, pub, err := tpm.ReadHandle(handle)
	switch {
	case err == nil:
		return name, pub, nil
	case pkgtpm2.IsMissingHandle(err):
		return tpm2.TPM2BName{}, pub, &errs.Detail{Err: ErrKeyNotFound, Detail: fmt.Sprintf("%s at 0x%08x", attrs.CN, uint32(handle))}
	default:
		return tpm2.TPM2BName{}, pub, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s at 0x%08x: %v", attrs.CN, uint32(handle), err)}
	}
}

// refusePersistentTenant refuses a persistent handle on a tenant key. The
// persistent handle range is one namespace for the whole TPM, so a tenant
// naming a handle could reach a key another tenant, or the system, keeps
// there.
func refusePersistentTenant(attrs *types.KeyAttributes) error {
	if !isSystemTenant(attrs.TenantID) {
		return &errs.Detail{Err: ErrPersistentHandleTenant, Detail: attrs.CN}
	}
	return nil
}

// persistentHandleFree reports nil when handle holds no object. An occupied
// handle is ErrPersistentHandleOccupied; any answer other than TPM_RC_HANDLE
// leaves occupancy unknown and is returned as a failure.
func persistentHandleFree(tpm pkgtpm2.TrustedPlatformModule, handle tpm2.TPMHandle) error {
	_, _, err := tpm.ReadHandle(handle)
	switch {
	case err == nil:
		return &errs.Detail{Err: ErrPersistentHandleOccupied, Detail: fmt.Sprintf("0x%08x", uint32(handle))}
	case pkgtpm2.IsMissingHandle(err):
		return nil
	default:
		return &errs.Wrapped{Msg: fmt.Sprintf("tpm2: read persistent handle 0x%08x", uint32(handle)), Err: err}
	}
}

// persistKey makes the key just created from bound persistent at handle. On
// failure the key's blobs are deleted, so a key that could not be persisted
// is not left behind as an ordinary blob-backed key.
func persistKey(scope *keyScope, bound *types.KeyAttributes, handle tpm2.TPMHandle) (tpm2.TPM2BName, error) {
	var name tpm2.TPM2BName
	persister, ok := scope.tpm.(keyPersister)
	var err error
	if !ok {
		err = &errs.Detail{Err: ErrUnsupportedOperation, Detail: "TPM cannot persist keys"}
	} else {
		err = persister.PersistKey(bound, scope.keys, handle)
	}
	if err == nil {
		name, err = recordPersistentKey(scope, bound, handle)
		if err != nil {
			err = errors.Join(err, evictPersistentObject(scope.tpm, bound, handle, name))
		}
	}
	if err == nil {
		return name, nil
	}
	if delErr := scope.keys.Delete(bound); delErr != nil {
		err = errors.Join(err, &errs.Wrapped{Msg: "tpm2: delete blobs of unpersisted key", Err: delErr})
	}
	return name, err
}

// recordPersistentKey reads the TPM Name of the object just made persistent
// at handle and records it, with the handle, beside the key's blobs: the
// record is what lets DeleteKey find the handle from the key's name, and
// evict only that very object.
func recordPersistentKey(scope *keyScope, bound *types.KeyAttributes, handle tpm2.TPMHandle) (tpm2.TPM2BName, error) {
	name, _, err := scope.tpm.ReadHandle(handle)
	if err != nil {
		return name, &errs.Wrapped{Msg: fmt.Sprintf("tpm2: read persisted key %s at 0x%08x", bound.CN, uint32(handle)), Err: err}
	}
	if err := scope.keys.Save(bound, encodePersistentRecord(handle, name), store.FSEXT_PERSISTENT_HANDLE, true); err != nil {
		return name, &errs.Wrapped{Msg: "tpm2: record persistent handle of " + bound.CN, Err: err}
	}
	return name, nil
}

// persistentRecordVersion is the first byte of a persistent handle record.
const persistentRecordVersion = 1

// encodePersistentRecord is the record of a key kept at handle as the object
// named name: a version byte, the handle big-endian, then the TPM Name.
func encodePersistentRecord(handle tpm2.TPMHandle, name tpm2.TPM2BName) []byte {
	out := make([]byte, 5, 5+len(name.Buffer))
	out[0] = persistentRecordVersion
	binary.BigEndian.PutUint32(out[1:5], uint32(handle))
	return append(out, name.Buffer...)
}

// decodePersistentRecord reverses encodePersistentRecord. A record of
// another version, without a Name, or naming a handle outside the persistent
// range is ErrPersistentRecordCorrupt.
func decodePersistentRecord(data []byte) (tpm2.TPMHandle, []byte, error) {
	if len(data) < 6 || data[0] != persistentRecordVersion {
		return 0, nil, &errs.Detail{Err: ErrPersistentRecordCorrupt, Detail: fmt.Sprintf("%d bytes", len(data))}
	}
	handle := tpm2.TPMHandle(binary.BigEndian.Uint32(data[1:5]))
	if tpm2.TPMHT(handle>>24) != tpm2.TPMHTPersistent {
		return 0, nil, &errs.Detail{Err: ErrPersistentRecordCorrupt, Detail: fmt.Sprintf("handle 0x%08x is not persistent", uint32(handle))}
	}
	return handle, data[5:], nil
}

// readPersistentRecord returns the handle and TPM Name recorded for the key
// attrs names in keys; found is false when the key has no record (an
// ordinary blob-backed key, or a store wiped since). A record that cannot be
// read is an error, never taken as absent.
func readPersistentRecord(keys store.KeyBackend, attrs *types.KeyAttributes) (handle tpm2.TPMHandle, name []byte, found bool, err error) {
	if keys == nil {
		return 0, nil, false, nil
	}
	data, err := keys.Get(attrs, store.FSEXT_PERSISTENT_HANDLE)
	if errors.Is(err, store.ErrBlobNotFound) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, &errs.Wrapped{Msg: "tpm2: read persistent handle record of " + attrs.CN, Err: err}
	}
	handle, name, err = decodePersistentRecord(data)
	if err != nil {
		return 0, nil, false, &errs.Wrapped{Msg: "tpm2: persistent handle record of " + attrs.CN, Err: err}
	}
	return handle, name, true, nil
}

// evictPersistentObject evicts the object named name from handle.
func evictPersistentObject(tpm pkgtpm2.TrustedPlatformModule, attrs *types.KeyAttributes, handle tpm2.TPMHandle, name tpm2.TPM2BName) error {
	evicter, ok := tpm.(keyEvicter)
	if !ok {
		return &errs.Detail{Err: ErrUnsupportedOperation, Detail: "TPM cannot evict keys"}
	}
	if err := evicter.EvictPersistentKey(attrs, tpm2.NamedHandle{Handle: handle, Name: name}); err != nil {
		return &errs.Wrapped{Msg: fmt.Sprintf("tpm2: evict persistent key %s at 0x%08x", attrs.CN, uint32(handle)), Err: err}
	}
	return nil
}

// refusePersistentUsage refuses, before any blob is created or handle
// taken, a persistent handle for a key that is not an unrestricted signing
// key: persistentObject, which lookup, custody and deletion go through,
// accepts no other object.
func refusePersistentUsage(attrs *types.KeyAttributes) error {
	switch attrs.KeyType {
	case types.KeyTypeEncryption, types.KeyTypeEncapsulation, types.KeyTypeLAK, types.KeyTypeAttestation:
		return &errs.Detail{Err: ErrPersistentKeyUsage, Detail: fmt.Sprintf("%s is a %v key", attrs.CN, attrs.KeyType)}
	}
	return nil
}

// persistentPublicKey reads the key kept at attrs' persistent handle and
// returns its public key. An empty handle is ErrKeyNotFound. An object that
// is not an unrestricted signing key of the algorithm and size attrs names is
// ErrPersistentKeyMismatch: a handle holding some other key (an SRK, an
// attestation key, a key of another curve) is never handed out as the key
// attrs asked for.
func (b *Backend) persistentPublicKey(attrs *types.KeyAttributes, handle tpm2.TPMHandle) (crypto.PublicKey, error) {
	pubKey, _, _, err := persistentObject(b.tpm, attrs, handle)
	return pubKey, err
}

// persistentObject is persistentPublicKey that also returns the object's
// name and public area, for the callers that act on the object itself. tpm is
// the TPM that holds it.
func persistentObject(tpm pkgtpm2.TrustedPlatformModule, attrs *types.KeyAttributes, handle tpm2.TPMHandle) (crypto.PublicKey, tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	var none tpm2.TPM2BName
	name, pub, err := readObject(tpm, attrs, handle)
	if err != nil {
		return nil, none, pub, err
	}
	mismatch := func(why string) (crypto.PublicKey, tpm2.TPM2BName, tpm2.TPMTPublic, error) {
		return nil, none, pub, &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("0x%08x: %s", uint32(handle), why)}
	}
	if !pub.ObjectAttributes.SignEncrypt || pub.ObjectAttributes.Restricted || pub.ObjectAttributes.Decrypt {
		return mismatch("not an unrestricted signing key")
	}
	pubKey, err := tpm.ParsePublicKey(tpm2.Marshal(&pub))
	if err != nil {
		return mismatch(err.Error())
	}
	switch key := pubKey.(type) {
	case *rsa.PublicKey:
		if attrs.KeyAlgorithm != x509.RSA {
			return mismatch("holds an RSA key")
		}
		if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 &&
			key.N.BitLen() != attrs.RSAAttributes.KeySize {
			return mismatch(fmt.Sprintf("holds an RSA-%d key", key.N.BitLen()))
		}
	case *ecdsa.PublicKey:
		if attrs.KeyAlgorithm != x509.ECDSA {
			return mismatch("holds an ECDSA key")
		}
		want := elliptic.P256()
		if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
			want = attrs.ECCAttributes.Curve
		}
		if key.Curve.Params().Name != want.Params().Name {
			return mismatch("holds a " + key.Curve.Params().Name + " key")
		}
	default:
		return mismatch(fmt.Sprintf("holds a %T key", pubKey))
	}
	return pubKey, name, pub, nil
}

// persistentCustody answers KeyCustody for a key kept at a persistent handle
// from the object at that handle, the same object deletePersistentKey checks
// and evicts; its blobs may be gone. The storage class is judged from the TPM
// that holds the object, as KeyCustody judges it: a sealed object on a TPM
// of unknown provenance is refused with errCustodyProvenance.
func (b *Backend) persistentCustody(attrs *types.KeyAttributes, handle tpm2.TPMHandle) (types.KeyCustodyReport, error) {
	if err := refusePersistentTenant(attrs); err != nil {
		return types.KeyCustodyReport{}, err
	}
	_, name, pub, err := persistentObject(b.tpm, attrs, handle)
	if err != nil {
		return types.KeyCustodyReport{}, err
	}
	if err := b.checkPersistentRecord(attrs, handle, name); err != nil {
		return types.KeyCustodyReport{}, err
	}
	return objectCustody(pub, b.tpm)
}

// checkPersistentRecord refuses the object named name at handle when the
// key's record names another handle or another object: custody then judges
// the object the key was made persistent as. A key without a record (its
// store wiped) is judged from the handle alone, the object Sign uses.
func (b *Backend) checkPersistentRecord(attrs *types.KeyAttributes, handle tpm2.TPMHandle, name tpm2.TPM2BName) error {
	recHandle, recName, found, err := readPersistentRecord(b.keyBackend, attrs)
	if err != nil || !found {
		return err
	}
	if recHandle != handle {
		return &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("%s is recorded at 0x%08x, not 0x%08x", attrs.CN, uint32(recHandle), uint32(handle))}
	}
	if !bytes.Equal(recName, name.Buffer) {
		return &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("0x%08x holds another object than the one %s was made persistent as", uint32(handle), attrs.CN)}
	}
	return nil
}

// keyEvicter is the part of a TPM that can evict a persistent key; pkg/tpm2's
// TPM2 implements it.
type keyEvicter interface {
	EvictPersistentKey(attrs *types.KeyAttributes, object tpm2.NamedHandle) error
}

// deletePersistentKey evicts the key kept at a persistent handle and deletes
// its blobs and record. The handle and TPM Name come from the key's record
// (handle, when not 0, must agree with it): a key without a record is
// refused with ErrPersistentKeyOwnership, and a handle holding any object
// but the recorded one is refused, never evicted. An empty handle with the
// record still present is an earlier delete that stopped after the evict:
// the blobs are deleted, so a retry finishes it.
func (b *Backend) deletePersistentKey(scope *keyScope, attrs *types.KeyAttributes, handle tpm2.TPMHandle) error {
	if err := refusePersistentTenant(attrs); err != nil {
		return err
	}
	bound := scope.bind(attrs)
	recHandle, recName, found, err := readPersistentRecord(scope.keys, bound)
	if err != nil {
		return err
	}
	if !found {
		return &errs.Detail{Err: ErrPersistentKeyOwnership, Detail: fmt.Sprintf("%s at 0x%08x has no record", attrs.CN, uint32(handle))}
	}
	if handle != 0 && handle != recHandle {
		return &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("%s is recorded at 0x%08x, not 0x%08x", attrs.CN, uint32(recHandle), uint32(handle))}
	}
	handle = recHandle
	_, name, _, err := persistentObject(b.tpm, bound, handle)
	switch {
	case errors.Is(err, ErrKeyNotFound):
		// The handle is empty: an earlier delete evicted the object and
		// stopped before its blobs were gone. The record still names the
		// key, so the delete is finished below.
	case err != nil:
		return err
	case !bytes.Equal(name.Buffer, recName):
		return &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("0x%08x holds another object than the one %s was made persistent as", uint32(handle), attrs.CN)}
	default:
		if err := evictPersistentObject(b.tpm, bound, handle, name); err != nil {
			return err
		}
	}
	if err := scope.keys.Delete(bound); err != nil && !errors.Is(err, store.ErrBlobNotFound) {
		return &errs.Wrapped{Msg: "tpm2: delete blobs of evicted key " + attrs.CN, Err: err}
	}
	return nil
}
