// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package keyrelease

import (
	"fmt"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// EvidenceFormat names an evidence format the Verifier appraises, for
// example a TPM quote or a confidential VM attestation report.
type EvidenceFormat string

// Registry maps evidence formats to the platform class a release
// condition names, and records with each format how its evidence binds the
// recipient key. The hardware classes are whatever formats are registered,
// not a fixed list. A Registry is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	formats map[EvidenceFormat]registration
}

// registration is what Register records for one format.
type registration struct {
	class         string
	protocolBound bool
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{formats: make(map[EvidenceFormat]registration)}
}

// Register records that evidence in format belongs to class and how it
// binds the recipient key: by the protocol's binding digest (contract §3)
// when protocolBound, otherwise by the SHA-512 digest of the raw key. The
// binding is the format's own: no other registration changes it.
// Registering the same entry again is a no-op; registering a format under a
// second class or binding returns ErrFormatConflict. A blank format or
// class, or a confidential-VM format (protocolBoundFormats) or a format of
// a confidential-VM class (protocolBoundClasses) registered without the
// protocol binding, returns ErrInvalidRegistration.
func (r *Registry) Register(format EvidenceFormat, class string, protocolBound bool) error {
	if strings.TrimSpace(string(format)) == "" || strings.TrimSpace(class) == "" {
		return ErrInvalidRegistration
	}
	if !protocolBound && (protocolBoundFormats[format] || protocolBoundClasses[class]) {
		return fmt.Errorf("%w: %q under %q must bind by the protocol binding digest", ErrInvalidRegistration, format, class)
	}
	reg := registration{class: class, protocolBound: protocolBound}
	r.mu.Lock()
	defer r.mu.Unlock()
	if have, ok := r.formats[format]; ok {
		if have == reg {
			return nil
		}
		return fmt.Errorf("%w: %q is registered as %q (protocol binding %t)", ErrFormatConflict, format, have.class, have.protocolBound)
	}
	r.formats[format] = reg
	return nil
}

// Class returns the platform class format is registered under.
func (r *Registry) Class(format EvidenceFormat) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	reg, ok := r.formats[format]
	return reg.class, ok
}

// protocolBoundClasses are the contract's confidential-VM platform classes:
// a format registered under one must bind the recipient key by the
// protocol's binding digest.
var protocolBoundClasses = map[string]bool{
	string(claims.HostClassSEVSNP): true,
	string(claims.HostClassTDX):    true,
}

// protocolBound reports whether evidence in format binds the recipient key
// by the protocol's binding digest, as its registration records.
func (r *Registry) protocolBound(format EvidenceFormat) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.formats[format].protocolBound
}
