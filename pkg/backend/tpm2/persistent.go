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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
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
func persistKey(scope *keyScope, bound *types.KeyAttributes, handle tpm2.TPMHandle) error {
	persister, ok := scope.tpm.(keyPersister)
	var err error
	if !ok {
		err = &errs.Detail{Err: ErrUnsupportedOperation, Detail: "TPM cannot persist keys"}
	} else {
		err = persister.PersistKey(bound, scope.keys, handle)
	}
	if err == nil {
		return nil
	}
	if delErr := scope.keys.Delete(bound); delErr != nil {
		err = errors.Join(err, &errs.Wrapped{Msg: "tpm2: delete blobs of unpersisted key", Err: delErr})
	}
	return err
}

// persistentPublicKey reads the key kept at attrs' persistent handle and
// returns its public key. An empty handle is ErrKeyNotFound. An object that
// is not an unrestricted signing key of the algorithm and size attrs names is
// ErrPersistentKeyMismatch: a handle holding some other key (an SRK, an
// attestation key, a key of another curve) is never handed out as the key
// attrs asked for.
func (b *Backend) persistentPublicKey(attrs *types.KeyAttributes, handle tpm2.TPMHandle) (crypto.PublicKey, error) {
	pubKey, _, _, err := b.persistentObject(attrs, handle)
	return pubKey, err
}

// persistentObject is persistentPublicKey that also returns the object's
// name and public area, for the callers that act on the object itself.
func (b *Backend) persistentObject(attrs *types.KeyAttributes, handle tpm2.TPMHandle) (crypto.PublicKey, tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	var none tpm2.TPM2BName
	name, pub, err := b.tpm.ReadHandle(handle)
	if err != nil {
		if pkgtpm2.IsMissingHandle(err) {
			return nil, none, pub, &errs.Detail{Err: ErrKeyNotFound, Detail: fmt.Sprintf("%s at 0x%08x", attrs.CN, uint32(handle))}
		}
		return nil, none, pub, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s at 0x%08x: %v", attrs.CN, uint32(handle), err)}
	}
	mismatch := func(why string) (crypto.PublicKey, tpm2.TPM2BName, tpm2.TPMTPublic, error) {
		return nil, none, pub, &errs.Detail{Err: ErrPersistentKeyMismatch, Detail: fmt.Sprintf("0x%08x: %s", uint32(handle), why)}
	}
	if !pub.ObjectAttributes.SignEncrypt || pub.ObjectAttributes.Restricted || pub.ObjectAttributes.Decrypt {
		return mismatch("not an unrestricted signing key")
	}
	pubKey, err := b.tpm.ParsePublicKey(tpm2.Marshal(&pub))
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
// and evicts; its blobs may be gone. Hardware custody is judged from the TPM
// that holds the object, as KeyCustody judges it: a TPM of unknown
// provenance is refused with ErrCustodyProvenance.
func (b *Backend) persistentCustody(attrs *types.KeyAttributes, handle tpm2.TPMHandle) (types.KeyCustody, error) {
	if err := refusePersistentTenant(attrs); err != nil {
		return types.KeyCustodyUnknown, err
	}
	software, err := loadedInSoftware(b.tpm)
	if err != nil {
		return types.KeyCustodyUnknown, err
	}
	_, _, pub, err := b.persistentObject(attrs, handle)
	if err != nil {
		return types.KeyCustodyUnknown, err
	}
	return objectCustody(pub.ObjectAttributes, software), nil
}

// keyEvicter is the part of a TPM that can evict a persistent key; pkg/tpm2's
// TPM2 implements it.
type keyEvicter interface {
	EvictPersistentKey(attrs *types.KeyAttributes, object tpm2.NamedHandle) error
}

// deletePersistentKey evicts the key kept at attrs' persistent handle and
// deletes whatever blobs of it remain. The object is checked first: a handle
// holding some other key is refused, never evicted.
func (b *Backend) deletePersistentKey(attrs *types.KeyAttributes, handle tpm2.TPMHandle) error {
	if err := refusePersistentTenant(attrs); err != nil {
		return err
	}
	if attrs.Parent == nil {
		attrs.Parent = b.srkAttrs
	}
	_, name, _, err := b.persistentObject(attrs, handle)
	if err != nil {
		return err
	}
	evicter, ok := b.tpm.(keyEvicter)
	if !ok {
		return &errs.Detail{Err: ErrUnsupportedOperation, Detail: "TPM cannot evict keys"}
	}
	if err := evicter.EvictPersistentKey(attrs, tpm2.NamedHandle{Handle: handle, Name: name}); err != nil {
		return &errs.Wrapped{Msg: "tpm2: evict persistent key", Err: err}
	}
	if b.keyBackend != nil {
		if err := b.keyBackend.Delete(attrs); err != nil && !errors.Is(err, store.ErrBlobNotFound) {
			return &errs.Wrapped{Msg: "tpm2: delete blobs of evicted key", Err: err}
		}
	}
	return nil
}
