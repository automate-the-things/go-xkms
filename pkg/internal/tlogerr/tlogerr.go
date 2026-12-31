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

// Package tlogerr carries the typed errors of the transparency log verbs over
// a transport: a server encodes an error as a stable reason and its fields,
// and a client restores the same type from them. pkg/xkms, which defines or
// imports every type, registers the codecs; the transports, which pkg/xkms
// imports, only call Encode and Restore.
package tlogerr

import (
	"encoding/json"
	"sync/atomic"
	"unicode/utf8"
)

// Domain is the ErrorInfo domain of the reasons over gRPC.
const Domain = "xkms.transparency-log"

// Codec carries one error over a transport.
type Codec struct {
	// Reason names the error on the wire. It never changes.
	Reason string
	// Encode returns the fields of the error of this codec in err's chain,
	// and whether there is one.
	Encode func(err error) (fields map[string]string, ok bool)
	// Decode returns the error of fields, which come from an untrusted
	// server, or false when they are not what Encode writes. cause is the
	// transport's error.
	Decode func(fields map[string]string, cause error) (restored error, ok bool)
}

var registered atomic.Pointer[[]Codec]

// Register sets the codecs, in the order Encode tries them.
func Register(codecs []Codec) { registered.Store(&codecs) }

func codecs() []Codec {
	if list := registered.Load(); list != nil {
		return *list
	}
	return nil
}

// Encode returns the reason and the fields of err, or no reason for an error
// without a codec or with a field that is not UTF-8, which neither transport
// carries unchanged.
func Encode(err error) (reason string, fields map[string]string) {
	for _, codec := range codecs() {
		found, ok := codec.Encode(err)
		if !ok {
			continue
		}
		for _, value := range found {
			if !utf8.ValidString(value) {
				return "", nil
			}
		}
		return codec.Reason, found
	}
	return "", nil
}

// Restore returns the error that reason and fields name, wrapping cause, the
// transport's error. An unknown reason or a malformed field returns cause
// itself.
func Restore(cause error, reason string, fields map[string]string) error {
	if cause == nil || reason == "" {
		return cause
	}
	for _, codec := range codecs() {
		if codec.Reason != reason {
			continue
		}
		if restored, ok := codec.Decode(fields, cause); ok {
			return &remoteError{typed: restored, cause: cause}
		}
		return cause
	}
	return cause
}

// RestoreJSON is Restore over the JSON object a REST answer carries the fields
// in. An absent object has no fields; anything but an object of strings is
// malformed.
func RestoreJSON(cause error, reason string, details json.RawMessage) error {
	var fields map[string]string
	if len(details) > 0 {
		if err := json.Unmarshal(details, &fields); err != nil {
			return cause
		}
	}
	return Restore(cause, reason, fields)
}

// remoteError is a server's refusal: it reads as the transport's error and
// matches both that and the typed error.
type remoteError struct {
	typed error
	cause error
}

func (e *remoteError) Error() string { return e.cause.Error() }

// Unwrap returns the typed error and the transport's error.
func (e *remoteError) Unwrap() []error { return []error{e.typed, e.cause} }
