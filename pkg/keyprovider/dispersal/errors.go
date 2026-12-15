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
