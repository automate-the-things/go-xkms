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

package dispersal

import "errors"

var (
	// ErrNoManifestKey is returned when the configuration names no manifest key.
	ErrNoManifestKey = errors.New("dispersal: no manifest key")

	// ErrManifestKeyExportable is returned when the manifest key's private
	// half can be serialised: it is not held by a hardware backend.
	ErrManifestKeyExportable = errors.New("dispersal: manifest key is exportable, not held by a hardware backend")

	// ErrNotHardwareBacked is returned when the manifest key's backend does
	// not report that it holds its keys in hardware.
	ErrNotHardwareBacked = errors.New("dispersal: manifest key backend is not hardware-backed")

	// ErrCustodyUnknown is returned when the manifest key's backend does not
	// report the key's own custody: it reports none, cannot tell, or names a
	// storage class this package does not know. The caller's attributes are
	// not evidence.
	ErrCustodyUnknown = errors.New("dispersal: backend gives no record that the manifest key is not exportable")

	// ErrCustodyUnproven is returned when the custody claims given for the
	// manifest key are missing, are about another key, are not of class
	// measured, or leave its exportability or storage class open. A backend's report is not a claim of any class, and claims
	// come only from a verification, which go-xkms does not run yet.
	ErrCustodyUnproven = errors.New("dispersal: manifest key custody is not proven by measured claims")

	// ErrManifestKeyMismatch is returned when the manifest key's public half
	// is not the public half of the key its backend holds, so a wrap to it
	// would not open through the backend.
	ErrManifestKeyMismatch = errors.New("dispersal: manifest key public half does not match its backend key")

	// ErrManifestKeyShared is returned when a backend key is claimed both as
	// a manifest key and as the half of a hybrid manifest key, or as the
	// half of two hybrid keys, through any struct over it.
	ErrManifestKeyShared = errors.New("dispersal: backend key is already claimed by another manifest key")

	// ErrShredInterrupted is returned when Shred's context ends while it
	// waits for wraps and unwraps in flight; the key stays shredded and a later
	// Shred destroys the key.
	ErrShredInterrupted = errors.New("dispersal: shred interrupted before the manifest key was destroyed")

	// ErrUnsupportedManifestKey is returned when the manifest key is not one
	// of this package's key types: only their constructors check that the
	// key is hardware-backed and not exportable.
	ErrUnsupportedManifestKey = errors.New("dispersal: manifest key is not a BackendManifestKey, HybridManifestKey or PostQuantumManifestKey")

	// ErrUnsupportedSuite is returned for a suite HPKE cannot run.
	ErrUnsupportedSuite = errors.New("dispersal: unsupported suite")

	// ErrHybridRequired is returned when policy requires a hybrid suite and
	// the configured suite is not one.
	ErrHybridRequired = errors.New("dispersal: policy requires a hybrid suite")

	// ErrSuiteMismatch is returned when the manifest key's KEM is not the
	// configured suite's KEM.
	ErrSuiteMismatch = errors.New("dispersal: manifest key KEM does not match the suite")

	// ErrShredded is returned by every operation after the manifest key was
	// destroyed.
	ErrShredded = errors.New("dispersal: manifest key destroyed")

	// ErrInvalidInput is returned for an empty object ID, key or seed.
	ErrInvalidInput = errors.New("dispersal: invalid input")

	// ErrUnwrap is returned when a wrapped key does not open: it was wrapped
	// for another object, block, purpose, suite or manifest key, or altered.
	ErrUnwrap = errors.New("dispersal: unwrap failed")

	// ErrUnsupportedCurve is returned by NewBackendManifestKey for a curve
	// DHKEM does not define.
	ErrUnsupportedCurve = errors.New("dispersal: unsupported manifest key curve")
)
