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
// and a client restores the same type from them. The codecs of the log's and
// go-qrdb's errors are here, so every program with a transport has them.
// pkg/xkms, which imports the transports, registers those of its own types
// and of pkg/auth's, which this package cannot import.
package tlogerr

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync/atomic"
	"unicode/utf8"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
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

// registered holds the codecs Register added to builtin.
var registered atomic.Pointer[[]Codec]

// Register adds codecs. One whose reason builtin lists takes that place, so
// the order Encode tries them in stays.
func Register(added []Codec) {
	list := slices.Clone(codecs())
	for _, codec := range added {
		i := slices.IndexFunc(list, func(c Codec) bool { return c.Reason == codec.Reason })
		if i < 0 {
			list = append(list, codec)
			continue
		}
		list[i] = codec
	}
	registered.Store(&list)
}

func codecs() []Codec {
	if list := registered.Load(); list != nil {
		return *list
	}
	return builtin
}

// Encode returns the reason and the fields of err, or no reason for an error
// without a codec or with a field that is not UTF-8, which neither transport
// carries unchanged.
func Encode(err error) (reason string, fields map[string]string) {
	for _, codec := range codecs() {
		if codec.Encode == nil {
			continue
		}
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
		if codec.Decode == nil {
			return cause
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
// malformed, and so is a null.
func RestoreJSON(cause error, reason string, details json.RawMessage) error {
	if len(details) == 0 {
		return Restore(cause, reason, nil)
	}
	var values map[string]*string
	if err := json.Unmarshal(details, &values); err != nil || values == nil {
		return cause
	}
	fields := make(map[string]string, len(values))
	for name, value := range values {
		if value == nil {
			return cause
		}
		fields[name] = *value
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

// resourceTransparencyLog is pkg/auth's ResourceTransparencyLog.
const resourceTransparencyLog = "transparency_log"

// The field names of the transparency log errors on the wire.
const (
	fieldKind      = "kind"
	fieldField     = "field"
	fieldCause     = "cause"
	fieldLog       = "log"
	fieldTenant    = "tenant_id"
	fieldDatabase  = "database"
	fieldName      = "name"
	fieldIndex     = "index"
	fieldSize      = "size"
	fieldLimit     = "limit"
	fieldCA        = "ca"
	fieldKey       = "key"
	fieldRequested = "requested"
	fieldResource  = "resource"
	fieldAction    = "action"
)

// entryCauses names the causes of a *tlog.InvalidEntryError on the wire.
var entryCauses = []struct {
	name string
	err  error
}{
	{"digest_invalid", tlog.ErrDigestInvalid},
	{"spiffe_id_invalid", tlog.ErrSPIFFEIDInvalid},
	{"event_invalid", tlog.ErrEventInvalid},
	{"reason_empty", tlog.ErrReasonEmpty},
	{"field_not_of_kind", tlog.ErrFieldNotOfKind},
}

// builtin lists the errors in the order
// apierrors.TransparencyLogClientError classifies them. An entry with only a
// reason holds the place of a codec that pkg/xkms registers.
var builtin = []Codec{
	{Reason: "TRANSPARENCY_LOG_UNAUTHENTICATED"},
	typed("TRANSPARENCY_LOG_PERMISSION_DENIED", encodeDenial, decodeDenial),
	// pkg/xkms restores its own type, which matches this sentinel too.
	{
		Reason: "TRANSPARENCY_LOG_TENANT",
		Decode: func(map[string]string, error) (error, bool) { return qrdbsdk.ErrTenantMissing, true },
	},
	typed("TRANSPARENCY_LOG_NOT_FOUND",
		func(e *tlog.LogNotFoundError) map[string]string {
			return map[string]string{
				fieldTenant: e.ID.TenantID, fieldDatabase: e.ID.Database, fieldLog: e.ID.Log,
			}
		},
		func(f *fieldReader, _ error) *tlog.LogNotFoundError {
			e := &tlog.LogNotFoundError{}
			e.ID.TenantID, e.ID.Database, e.ID.Log = f.text(fieldTenant), f.text(fieldDatabase), f.text(fieldLog)
			return e
		}),
	typed("TRANSPARENCY_LOG_RESERVED_KIND",
		func(e *tlog.ReservedKindError) map[string]string { return map[string]string{fieldKind: e.Kind} },
		func(f *fieldReader, _ error) *tlog.ReservedKindError {
			return &tlog.ReservedKindError{Kind: f.text(fieldKind)}
		}),
	typed("TRANSPARENCY_LOG_UNKNOWN_KIND",
		func(e *tlog.UnknownKindError) map[string]string { return map[string]string{fieldKind: e.Kind} },
		func(f *fieldReader, _ error) *tlog.UnknownKindError {
			return &tlog.UnknownKindError{Kind: f.text(fieldKind)}
		}),
	typed("TRANSPARENCY_LOG_INVALID_ENTRY", encodeInvalidEntry, decodeInvalidEntry),
	{Reason: "TRANSPARENCY_LOG_OF_KIND"},
	typed("TRANSPARENCY_LOG_INVALID_NAME",
		func(e *tlog.InvalidLogNameError) map[string]string {
			return map[string]string{fieldField: e.Field, fieldName: e.Name}
		},
		func(f *fieldReader, _ error) *tlog.InvalidLogNameError {
			return &tlog.InvalidLogNameError{Field: f.text(fieldField), Name: f.text(fieldName)}
		}),
	typed("TRANSPARENCY_LOG_INDEX_OUT_OF_RANGE",
		func(e *tlog.IndexOutOfRangeError) map[string]string {
			return map[string]string{fieldIndex: formatUint(e.Index), fieldSize: formatUint(e.Size)}
		},
		func(f *fieldReader, _ error) *tlog.IndexOutOfRangeError {
			return &tlog.IndexOutOfRangeError{Index: f.number(fieldIndex), Size: f.number(fieldSize)}
		}),
	typed("TRANSPARENCY_LOG_SIZE_OUT_OF_RANGE",
		func(e *tlog.SizeOutOfRangeError) map[string]string {
			return map[string]string{fieldSize: formatUint(e.Size), fieldLimit: formatUint(e.Limit)}
		},
		func(f *fieldReader, _ error) *tlog.SizeOutOfRangeError {
			return &tlog.SizeOutOfRangeError{Size: f.number(fieldSize), Limit: f.number(fieldLimit)}
		}),
	typed("TRANSPARENCY_LOG_UNSUPPORTED_KEY",
		func(e *tlog.UnsupportedKeyError) map[string]string {
			return map[string]string{fieldCA: e.CA, fieldKey: e.Key, fieldRequested: string(e.Requested)}
		},
		func(f *fieldReader, _ error) *tlog.UnsupportedKeyError {
			return &tlog.UnsupportedKeyError{
				CA: f.text(fieldCA), Key: f.text(fieldKey),
				Requested: qrdbsdk.HeadSignatureType(f.text(fieldRequested)),
			}
		}),
	{Reason: "TRANSPARENCY_LOG_NOT_CONFIGURED"},
	{Reason: "TRANSPARENCY_LOG_NIL_REQUEST"},
	{Reason: "TRANSPARENCY_LOG_NO_DELEGATION"},
}

// typed returns the codec of the error type T. Its Decode refuses fields
// that decode finds missing or malformed.
func typed[T error](reason string, encode func(T) map[string]string, decode func(*fieldReader, error) T) Codec {
	return Codec{
		Reason: reason,
		Encode: func(err error) (map[string]string, bool) {
			var typed T
			if !errors.As(err, &typed) {
				return nil, false
			}
			return encode(typed), true
		},
		Decode: func(values map[string]string, cause error) (error, bool) {
			fields := &fieldReader{values: values}
			restored := decode(fields, cause)
			return restored, !fields.malformed
		},
	}
}

// fieldReader reads the fields a server sent and notes one that is missing or
// malformed.
type fieldReader struct {
	values    map[string]string
	malformed bool
}

func (f *fieldReader) has(name string) bool {
	_, ok := f.values[name]
	return ok
}

func (f *fieldReader) text(name string) string {
	value, ok := f.values[name]
	if !ok {
		f.malformed = true
	}
	return value
}

// number reads a decimal in the one form formatUint writes.
func (f *fieldReader) number(name string) uint64 {
	text := f.text(name)
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil || formatUint(value) != text {
		f.malformed = true
		return 0
	}
	return value
}

func formatUint(value uint64) string { return strconv.FormatUint(value, 10) }

// encodeDenial sends the permission a denial on the transparency log
// names. The subject and the authorizer's reason stay on the server, and so
// does a permission of the node, which is no permission of the caller's.
func encodeDenial(e *qrdbsdk.PermissionDeniedError) map[string]string {
	if e.Resource != resourceTransparencyLog {
		return nil
	}
	return map[string]string{fieldResource: e.Resource, fieldAction: e.Action}
}

func decodeDenial(f *fieldReader, _ error) *qrdbsdk.PermissionDeniedError {
	if !f.has(fieldResource) && !f.has(fieldAction) {
		return &qrdbsdk.PermissionDeniedError{}
	}
	return &qrdbsdk.PermissionDeniedError{Resource: f.text(fieldResource), Action: f.text(fieldAction)}
}

// encodeInvalidEntry sends the cause's name when it is one of
// entryCauses.
func encodeInvalidEntry(e *tlog.InvalidEntryError) map[string]string {
	fields := map[string]string{fieldKind: e.Kind, fieldField: e.Field}
	for _, cause := range entryCauses {
		if errors.Is(e.Err, cause.err) {
			fields[fieldCause] = cause.name
			break
		}
	}
	return fields
}

// decodeInvalidEntry restores the cause the server named. Without one the
// transport's error is the cause.
func decodeInvalidEntry(f *fieldReader, transportErr error) *tlog.InvalidEntryError {
	e := &tlog.InvalidEntryError{Kind: f.text(fieldKind), Field: f.text(fieldField), Err: transportErr}
	if !f.has(fieldCause) {
		return e
	}
	name := f.text(fieldCause)
	for _, cause := range entryCauses {
		if cause.name == name {
			e.Err = cause.err
			return e
		}
	}
	f.malformed = true
	return e
}
