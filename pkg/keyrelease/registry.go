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
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// Registry is what a Releaser judges evidence and measurement logs by: the
// platform class an evidence format belongs to, from the shared attestation
// format registry, and the measurement log formats that record policy
// exceptions. The hardware classes are whatever formats are registered, not
// a fixed list. A Registry is safe for concurrent use.
type Registry struct {
	formats *format.Registry

	mu            sync.RWMutex
	exceptionLogs map[LogFormat]struct{}
}

// LogFormat names a measurement log format, for example a TPM event log.
type LogFormat string

// NewRegistry returns a registry judging evidence formats by the platform
// class their entry in formats, the shared attestation format registry,
// names, with no exception log format registered. A nil formats returns
// nil, which NewReleaser refuses with ErrNilRegistry.
func NewRegistry(formats *format.Registry) *Registry {
	if formats == nil {
		return nil
	}
	return &Registry{formats: formats, exceptionLogs: make(map[LogFormat]struct{})}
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

// Class returns the platform class format is registered under in the
// shared attestation format registry.
func (r *Registry) Class(name EvidenceFormat) (string, bool) {
	return r.formats.Class(name)
}
