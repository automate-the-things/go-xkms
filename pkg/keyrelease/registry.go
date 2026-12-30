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
)

// EvidenceFormat names an evidence format the Verifier appraises, for
// example a TPM quote or a confidential VM attestation report.
type EvidenceFormat string

// Registry maps evidence formats to the platform class a release
// condition names. The hardware classes are whatever formats are
// registered, not a fixed list. A Registry is safe for concurrent use.
type Registry struct {
	mu            sync.RWMutex
	classes       map[EvidenceFormat]string
	exceptionLogs map[LogFormat]struct{}
}

// LogFormat names a measurement log format, for example a TPM event log.
type LogFormat string

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{classes: make(map[EvidenceFormat]string), exceptionLogs: make(map[LogFormat]struct{})}
}

// RegisterExceptionLog records that a measurement log in format records
// every policy exception since boot, so a replayed log of it from boot
// that holds none shows the platform had none (section 7, step 9). A blank
// format returns ErrInvalidRegistration.
func (r *Registry) RegisterExceptionLog(format LogFormat) error {
	if strings.TrimSpace(string(format)) == "" {
		return ErrInvalidRegistration
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exceptionLogs[format] = struct{}{}
	return nil
}

// RecordsExceptions reports whether format is registered as a measurement
// log format that records policy exceptions.
func (r *Registry) RecordsExceptions(format LogFormat) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.exceptionLogs[format]
	return ok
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
