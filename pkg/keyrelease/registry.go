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
// condition names. The hardware classes are whatever formats are
// registered, not a fixed list. A Registry is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	classes map[EvidenceFormat]string
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{classes: make(map[EvidenceFormat]string)}
}

// Register records that evidence in format belongs to class. Registering
// the same pair again is a no-op; registering a format under a second class
// returns ErrFormatConflict, and a blank format or class
// ErrInvalidRegistration.
func (r *Registry) Register(format EvidenceFormat, class string) error {
	if strings.TrimSpace(string(format)) == "" || strings.TrimSpace(class) == "" {
		return ErrInvalidRegistration
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if have, ok := r.classes[format]; ok {
		if have == class {
			return nil
		}
		return fmt.Errorf("%w: %q is registered as %q", ErrFormatConflict, format, have)
	}
	r.classes[format] = class
	return nil
}

// Class returns the platform class format is registered under.
func (r *Registry) Class(format EvidenceFormat) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	class, ok := r.classes[format]
	return class, ok
}

// protocolBoundClasses are the contract's confidential-VM platform classes:
// a format registered under one must bind the recipient key by the
// protocol's binding digest, whether or not a format of
// protocolBoundFormats is registered beside it.
var protocolBoundClasses = map[string]bool{
	string(claims.HostClassSEVSNP): true,
	string(claims.HostClassTDX):    true,
}

// protocolBound reports whether evidence in format must bind the recipient
// key by the protocol's binding digest: a confidential-VM format of
// protocolBoundFormats, a format registered under a confidential-VM class
// of protocolBoundClasses, or any format registered under the same class
// as one of protocolBoundFormats, so a further report-data format
// registered for a confidential-VM class carries its binding requirement
// with its registration, alone or beside the canonical format.
func (r *Registry) protocolBound(format EvidenceFormat) bool {
	if protocolBoundFormats[format] {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	class, ok := r.classes[format]
	if !ok {
		return false
	}
	if protocolBoundClasses[class] {
		return true
	}
	for f := range protocolBoundFormats {
		if have, ok := r.classes[f]; ok && have == class {
			return true
		}
	}
	return false
}
