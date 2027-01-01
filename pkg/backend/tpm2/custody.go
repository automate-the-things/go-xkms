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

package tpm2

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var _ types.KeyCustodyReporter = (*Backend)(nil)

var (
	// errCustodyPersistentHandle is returned by KeyCustody for attributes
	// that name a persistent handle: custody and ECDH load the key from its
	// blobs, but DeleteKey evicts the persistent handle, which may be a
	// different object, so no custody is reported for such a key.
	errCustodyPersistentHandle = errors.New("tpm2: key custody refused for attributes naming a persistent handle")

	// errCustodyProvenance is returned by KeyCustody when the TPM that
	// loaded the key states neither a TPM device nor a simulator.
	errCustodyProvenance = errors.New("tpm2: key custody refused: the TPM that loaded the key has no known provenance")

	// errCustodyTransportReplaced is returned by KeyCustody when a TPM whose
	// transport cannot be held says it was replaced or closed while the key
	// was read: the answers may come from two TPMs, and no locality holds
	// for both.
	errCustodyTransportReplaced = errors.New("tpm2: key custody refused: the TPM transport was replaced while the key was read")

	// errCustodyKeyAlgorithm is returned by KeyCustody when attrs'
	// KeyAlgorithm does not match the TPM object they resolve to, so
	// DeleteKey would take the wrong branch for it (see deletesAs).
	errCustodyKeyAlgorithm = errors.New("tpm2: key custody refused: the key algorithm does not match the TPM object")
)

// loadedInSoftware reports whether the TPM that loaded a key over open holds
// it in software. The simulator and a TPM at a TCP address do. Any other TPM
// has no known provenance and is refused with errCustodyProvenance: a TPM
// character device is no evidence of hardware, since a VM backed by a software TPM
// exposes an ordinary /dev/tpm0 or /dev/tpmrm0 to its guest, and opening the
// path proves nothing about what answers on it. Hardware custody needs
// trusted evidence of the connected TPM's hardware provenance (an endorsement
// key certified by a TPM manufacturer, proven held by this TPM), which this
// backend does not gather, so no TPM is reported as holding a key in
// hardware. What was open is asked, not the TPM's Config, which is the
// caller's to change and may name another endpoint by now. A transport that
// states nothing is refused alike.
func loadedInSoftware(open openTransport) (bool, error) {
	if open.software {
		return true, nil
	}
	return false, errCustodyProvenance
}

// namesPersistentHandle reports whether attrs name a persistent handle,
// the branch TPM2.DeleteKey takes to evict instead of deleting the blobs.
func namesPersistentHandle(attrs *types.KeyAttributes) bool {
	return attrs.TPMAttributes != nil && attrs.TPMAttributes.HandleType == tpm2.TPMHTPersistent
}

// deletesAs reports whether TPM2.DeleteKey, given attributes of algorithm
// alg, destroys an object of type typ: it loads the object for RSA and
// ECDSA attributes and unseals it for any other, and unsealing an RSA or
// ECC object fails before the blobs are deleted, leaving the key usable.
// An asymmetric object must be named by its own algorithm, and any other
// attributes must name an object TPM2_Unseal accepts: a keyedHash data
// object that is neither a signing, a decryption nor a restricted key. A
// symmetric cipher or HMAC key fails the unseal and would outlive DeleteKey.
func deletesAs(alg x509.PublicKeyAlgorithm, pub tpm2.TPMTPublic) bool {
	switch pub.Type {
	case tpm2.TPMAlgECC:
		return alg == x509.ECDSA
	case tpm2.TPMAlgRSA:
		return alg == x509.RSA
	}
	if alg == x509.RSA || alg == x509.ECDSA {
		return false
	}
	return sealedData(pub)
}

// KeyCustody reports the custody of the key attrs names, read from the TPM
// object DeriveKeyECDH and DeleteKey use: the key is loaded from its blobs
// in the scope of attrs.TenantID, under the same parent, exactly as
// TPM2_ECDH_ZGen loads it, and its public area is read back from the TPM
// with TPM2_ReadPublic, so the attributes judged are the ones the TPM holds
// for that object and not a stored copy.
//
// The key is non-exportable only when its object attributes carry both
// fixedTPM (the object can never be duplicated out of this TPM) and
// sensitiveDataOrigin (the TPM generated the sensitive area, so it never
// existed outside), and it is not a sealed data object. Any other object is
// exportable: an imported or duplicable key had a copy outside the TPM, and
// a sealed data object's secret is returned by TPM2_Unseal, which DeleteKey
// itself calls before it deletes the blobs.
//
// The storage class is judged from the TPM that loaded the object (the
// tenant scope's, which may be a vTPM, not the backend's own): a fixed key on
// a simulator is reported in software, and one on any other TPM, one opened
// on a TPM device included, has no known provenance and is refused with
// errCustodyProvenance (see loadedInSoftware). The locality is stated only for
// a TPM this backend opened (see tpmLocality), and is that of the transport
// the key was read over: an open or a close of the TPM waits for the query,
// and a report whose transport was replaced all the same is refused with
// errCustodyTransportReplaced. The report's module identity is empty: the
// TPM's identity properties are not read. Attributes naming a persistent
// handle are refused with errCustodyPersistentHandle: DeleteKey would evict
// that handle, not the object loaded from the blobs.
func (b *Backend) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return types.KeyCustodyReport{}, &errs.Wrapped{Msg: "tpm2: key custody cancelled", Err: err}
		}
	}
	if attrs == nil {
		return types.KeyCustodyReport{}, ErrInvalidKeyAttributes
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return types.KeyCustodyReport{}, ErrNotInitialized
	}
	// A key kept at attrs' PersistentHandle is judged from the object at
	// that handle, the one DeleteKey evicts (see persistentCustody).
	if handle := persistentHandle(attrs); handle != 0 {
		return b.locatedCustody(b.tpm, func(open openTransport) (types.KeyCustodyReport, error) {
			return b.persistentCustody(attrs, handle, open)
		})
	}
	if namesPersistentHandle(attrs) {
		return types.KeyCustodyReport{}, errCustodyPersistentHandle
	}

	scope, err := b.scope(ctx, attrs.TenantID)
	if err != nil {
		return types.KeyCustodyReport{}, err
	}
	report, open, err := scopeCustody(scope, attrs)
	if err != nil {
		return types.KeyCustodyReport{}, err
	}
	report.Locality = b.tpmLocality(scope.tpm, open.sameHost)
	return report, nil
}

// locatedCustody returns the report query reads from the TPM t, with the
// locality of the transport that carried it.
func (b *Backend) locatedCustody(t pkgtpm2.TrustedPlatformModule, query func(openTransport) (types.KeyCustodyReport, error)) (types.KeyCustodyReport, error) {
	report, open, err := heldCustody(t, query)
	if err != nil {
		return types.KeyCustodyReport{}, err
	}
	report.Locality = b.tpmLocality(t, open.sameHost)
	return report, nil
}

// heldCustody returns the report query reads from the TPM t, and the
// transport that carried it. The transport is held from before the first
// command until after the last, so an open or a close of t waits and the
// object query loads is read and flushed where it was loaded. The query must
// not open or close t. A TPM whose transport cannot be held is asked before
// and after the query which one it has, and gives no report when they differ.
func heldCustody(t pkgtpm2.TrustedPlatformModule, query func(openTransport) (types.KeyCustodyReport, error)) (types.KeyCustodyReport, openTransport, error) {
	if h, ok := t.Transport().(interface{ Hold() (release func()) }); ok {
		defer h.Hold()()
	}
	open := openTransportOf(t)
	report, err := query(open)
	if err != nil {
		return types.KeyCustodyReport{}, open, err
	}
	if openTransportOf(t).generation != open.generation {
		return types.KeyCustodyReport{}, open, errCustodyTransportReplaced
	}
	return report, open, nil
}

// openTransport is what a TPM recorded of a transport when it got it.
type openTransport struct {
	// generation tells the transport from every other one. It is zero for a
	// closed transport and for one that states nothing of itself.
	generation uint64
	// sameHost says the transport is known to end on this host.
	sameHost bool
	// software says the TPM it reaches is known to hold keys in software.
	software bool
}

// openTransportOf returns the record of the transport t has open now. It is
// the zero record when t's transport is closed or keeps none.
func openTransportOf(t pkgtpm2.TrustedPlatformModule) openTransport {
	o, ok := t.Transport().(interface {
		Opened() (generation uint64, sameHost, software bool)
	})
	if !ok {
		return openTransport{}
	}
	generation, sameHost, software := o.Opened()
	return openTransport{generation: generation, sameHost: sameHost, software: software}
}

// scopeCustody reports the custody of the key attrs names in scope, and the
// transport it was read over, and closes scope. The close comes after the
// transport is let go of, since it may close the scope's TPM. A scope that
// does not close gives no report.
func scopeCustody(scope *keyScope, attrs *types.KeyAttributes) (report types.KeyCustodyReport, open openTransport, err error) {
	defer func() {
		if err = errors.Join(err, scope.close()); err != nil {
			report = types.KeyCustodyReport{}
		}
	}()
	return heldCustody(scope.tpm, func(open openTransport) (types.KeyCustodyReport, error) {
		return loadedCustody(scope, attrs, open)
	})
}

// loadedCustody loads the key attrs names in scope over open, reports its
// custody and flushes it.
func loadedCustody(scope *keyScope, attrs *types.KeyAttributes, open openTransport) (types.KeyCustodyReport, error) {
	// DeriveKeyECDH sets the store type and binds the parent on the
	// caller's attributes; the custody query resolves the same object on a
	// copy, leaving the caller's attributes as they were.
	call := *attrs
	call.StoreType = types.StoreTPM2
	bound := scope.bind(&call)

	loaded, err := scope.tpm.LoadKeyPair(bound, nil, scope.keys)
	if err != nil {
		return types.KeyCustodyReport{}, &errs.Wrapped{Msg: "tpm2: load key for custody", Err: err}
	}
	defer scope.tpm.Flush(loaded.ObjectHandle)

	_, pub, err := scope.tpm.ReadHandle(loaded.ObjectHandle)
	if err != nil {
		return types.KeyCustodyReport{}, &errs.Wrapped{Msg: "tpm2: read key public area for custody", Err: err}
	}
	// DeleteKey branches on attrs' KeyAlgorithm, not on the object: no
	// custody is reported for attributes that would send the destruction of
	// this object down the wrong branch.
	if !deletesAs(attrs.KeyAlgorithm, pub) {
		return types.KeyCustodyReport{}, &errs.Detail{Err: errCustodyKeyAlgorithm, Detail: fmt.Sprintf("key algorithm %v for a TPM object of type 0x%04x", attrs.KeyAlgorithm, uint16(pub.Type))}
	}
	return objectCustody(pub, open)
}

// objectCustody reports the custody of a TPM object loaded over open from its
// public area. An object without fixedTPM and sensitiveDataOrigin had a copy
// outside the TPM and is exportable whatever the TPM is. A sealed data object (see
// sealedData) is exportable too: TPM2_Unseal returns its sensitive area to
// any holder of its authorization, and DeleteKey unseals it into process
// memory before it deletes the blobs. An exportable object is reported in
// software, the weakest class, since nothing rules it out. Only a key the
// TPM never releases needs the TPM's provenance (see loadedInSoftware). The
// locality is left unknown: open does not say who opened it, which only the
// backend knows (see tpmLocality).
func objectCustody(pub tpm2.TPMTPublic, open openTransport) (types.KeyCustodyReport, error) {
	report := types.KeyCustodyReport{
		StorageClass:  types.StorageSoftware,
		Locality:      types.KeyLocalityUnknown,
		Exportability: types.KeyExportable,
	}
	a := pub.ObjectAttributes
	if !a.FixedTPM || !a.SensitiveDataOrigin || sealedData(pub) {
		return report, nil
	}
	if _, err := loadedInSoftware(open); err != nil {
		return types.KeyCustodyReport{}, err
	}
	report.Exportability = types.KeyNonExportable
	return report, nil
}

// tpmLocality reports where the TPM t is, given whether t's open transport
// ends on this host (see openTransport). It is stated only for a TPM this
// backend opened itself: one handed in by a caller, or a tenant scope's, is
// unknown. Of the transports the backend opens, the in-process simulator and
// a TPM character device are on this host. A TCP address and a Unix socket
// are unknown, a loopback address included: what listens there may forward to
// another host. t's Config is not asked: it can name another endpoint than
// the one that is open.
func (b *Backend) tpmLocality(t pkgtpm2.TrustedPlatformModule, sameHost bool) types.KeyLocality {
	if b.config == nil || b.externalTPM || t != b.tpm || !sameHost {
		return types.KeyLocalityUnknown
	}
	return types.KeyLocalitySameHost
}

// sealedData reports whether pub is a sealed data object, the one object
// TPM2_Unseal accepts: a keyedHash object that is neither a signing, a
// decryption nor a restricted key.
func sealedData(pub tpm2.TPMTPublic) bool {
	a := pub.ObjectAttributes
	return pub.Type == tpm2.TPMAlgKeyedHash && !a.SignEncrypt && !a.Decrypt && !a.Restricted
}
