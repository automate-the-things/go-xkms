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

// EvidenceFormat names an evidence format the Verifier appraises, for
// example a TPM quote or a confidential VM attestation report. It is a name
// in the shared attestation format registry.
type EvidenceFormat = format.Name

// LogFormat names a measurement log format, for example a TPM event log.
type LogFormat string

// Registry is what a Releaser judges evidence by: the shared attestation
// format registry, whose entry for a format names its platform class and
// whether that class is a release target, and the measurement log formats
// that record policy exceptions. The hardware classes are whatever formats
// are registered, not a fixed list. A Registry is safe for concurrent use.
type Registry struct {
	formats *format.Registry

	mu            sync.RWMutex
	exceptionLogs map[LogFormat]struct{}
}

// NewRegistry returns a registry judging evidence formats by formats, the
// shared attestation format registry, with no exception log formats. A nil
// formats is an empty format registry.
func NewRegistry(formats *format.Registry) *Registry {
	if formats == nil {
		formats, _ = format.NewRegistry()
	}
	return &Registry{formats: formats, exceptionLogs: make(map[LogFormat]struct{})}
}

// Register adds e to the shared format registry. Registering the same entry
// again is a no-op; registering a format under a second class returns
// format.ErrFormatConflict.
func (r *Registry) Register(e format.Entry) error {
	return r.formats.Register(e)
}

// Lookup returns the shared format registry's entry for name.
func (r *Registry) Lookup(name EvidenceFormat) (format.Entry, error) {
	return r.formats.Lookup(name)
}

// Class returns the platform class name is registered under.
func (r *Registry) Class(name EvidenceFormat) (string, bool) {
	return r.formats.Class(name)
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
