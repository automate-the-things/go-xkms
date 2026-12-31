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

package xkms

import (
	"errors"
	"strconv"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/internal/tlogerr"
)

// The field names of the transparency log errors on the wire.
const (
	tlogFieldKind      = "kind"
	tlogFieldField     = "field"
	tlogFieldCause     = "cause"
	tlogFieldLog       = "log"
	tlogFieldWant      = "want"
	tlogFieldTenant    = "tenant_id"
	tlogFieldDatabase  = "database"
	tlogFieldName      = "name"
	tlogFieldIndex     = "index"
	tlogFieldSize      = "size"
	tlogFieldLimit     = "limit"
	tlogFieldCA        = "ca"
	tlogFieldKey       = "key"
	tlogFieldRequested = "requested"
	tlogFieldResource  = "resource"
	tlogFieldAction    = "action"
)

// tlogEntryCauses names the causes of a *tlog.InvalidEntryError on the wire.
var tlogEntryCauses = []struct {
	name string
	err  error
}{
	{"digest_invalid", tlog.ErrDigestInvalid},
	{"spiffe_id_invalid", tlog.ErrSPIFFEIDInvalid},
	{"event_invalid", tlog.ErrEventInvalid},
	{"reason_empty", tlog.ErrReasonEmpty},
	{"field_not_of_kind", tlog.ErrFieldNotOfKind},
}

// init hands the transports the codecs of the errors below: the transports
// cannot import this package, which imports them.
func init() { tlogerr.Register(tlogErrorCodecs()) }

// tlogErrorCodecs lists the errors in the order
// apierrors.TransparencyLogClientError classifies them.
func tlogErrorCodecs() []tlogerr.Codec {
	return []tlogerr.Codec{
		tlogSentinel("TRANSPARENCY_LOG_UNAUTHENTICATED", auth.ErrUnauthenticated),
		tlogTyped("TRANSPARENCY_LOG_PERMISSION_DENIED", encodeTlogDenial, decodeTlogDenial),
		// The tenants of the refusal stay on the server: it reads like a
		// missing tenant.
		tlogTyped("TRANSPARENCY_LOG_TENANT",
			func(*TenantBindingError) map[string]string { return nil },
			func(*tlogFields, error) *TenantBindingError { return &TenantBindingError{} }),
		tlogTyped("TRANSPARENCY_LOG_NOT_FOUND",
			func(e *tlog.LogNotFoundError) map[string]string {
				return map[string]string{
					tlogFieldTenant: e.ID.TenantID, tlogFieldDatabase: e.ID.Database, tlogFieldLog: e.ID.Log,
				}
			},
			func(f *tlogFields, _ error) *tlog.LogNotFoundError {
				e := &tlog.LogNotFoundError{}
				e.ID.TenantID, e.ID.Database, e.ID.Log = f.text(tlogFieldTenant), f.text(tlogFieldDatabase), f.text(tlogFieldLog)
				return e
			}),
		tlogTyped("TRANSPARENCY_LOG_RESERVED_KIND",
			func(e *tlog.ReservedKindError) map[string]string { return map[string]string{tlogFieldKind: e.Kind} },
			func(f *tlogFields, _ error) *tlog.ReservedKindError {
				return &tlog.ReservedKindError{Kind: f.text(tlogFieldKind)}
			}),
		tlogTyped("TRANSPARENCY_LOG_UNKNOWN_KIND",
			func(e *tlog.UnknownKindError) map[string]string { return map[string]string{tlogFieldKind: e.Kind} },
			func(f *tlogFields, _ error) *tlog.UnknownKindError {
				return &tlog.UnknownKindError{Kind: f.text(tlogFieldKind)}
			}),
		tlogTyped("TRANSPARENCY_LOG_INVALID_ENTRY", encodeTlogInvalidEntry, decodeTlogInvalidEntry),
		tlogTyped("TRANSPARENCY_LOG_OF_KIND",
			func(e *LogOfKindError) map[string]string {
				return map[string]string{tlogFieldKind: e.Kind, tlogFieldLog: e.Log, tlogFieldWant: e.Want}
			},
			func(f *tlogFields, _ error) *LogOfKindError {
				return &LogOfKindError{Kind: f.text(tlogFieldKind), Log: f.text(tlogFieldLog), Want: f.text(tlogFieldWant)}
			}),
		tlogTyped("TRANSPARENCY_LOG_INVALID_NAME",
			func(e *tlog.InvalidLogNameError) map[string]string {
				return map[string]string{tlogFieldField: e.Field, tlogFieldName: e.Name}
			},
			func(f *tlogFields, _ error) *tlog.InvalidLogNameError {
				return &tlog.InvalidLogNameError{Field: f.text(tlogFieldField), Name: f.text(tlogFieldName)}
			}),
		tlogTyped("TRANSPARENCY_LOG_INDEX_OUT_OF_RANGE",
			func(e *tlog.IndexOutOfRangeError) map[string]string {
				return map[string]string{tlogFieldIndex: formatUint(e.Index), tlogFieldSize: formatUint(e.Size)}
			},
			func(f *tlogFields, _ error) *tlog.IndexOutOfRangeError {
				return &tlog.IndexOutOfRangeError{Index: f.number(tlogFieldIndex), Size: f.number(tlogFieldSize)}
			}),
		tlogTyped("TRANSPARENCY_LOG_SIZE_OUT_OF_RANGE",
			func(e *tlog.SizeOutOfRangeError) map[string]string {
				return map[string]string{tlogFieldSize: formatUint(e.Size), tlogFieldLimit: formatUint(e.Limit)}
			},
			func(f *tlogFields, _ error) *tlog.SizeOutOfRangeError {
				return &tlog.SizeOutOfRangeError{Size: f.number(tlogFieldSize), Limit: f.number(tlogFieldLimit)}
			}),
		tlogTyped("TRANSPARENCY_LOG_UNSUPPORTED_KEY",
			func(e *tlog.UnsupportedKeyError) map[string]string {
				return map[string]string{tlogFieldCA: e.CA, tlogFieldKey: e.Key, tlogFieldRequested: string(e.Requested)}
			},
			func(f *tlogFields, _ error) *tlog.UnsupportedKeyError {
				return &tlog.UnsupportedKeyError{
					CA: f.text(tlogFieldCA), Key: f.text(tlogFieldKey),
					Requested: qrdbsdk.HeadSignatureType(f.text(tlogFieldRequested)),
				}
			}),
		tlogSentinel("TRANSPARENCY_LOG_NOT_CONFIGURED", ErrNotConfigured),
		tlogSentinel("TRANSPARENCY_LOG_NIL_REQUEST", ErrNilRequest),
		tlogSentinel("TRANSPARENCY_LOG_NO_DELEGATION", ErrNoDelegation),
	}
}

// tlogSentinel returns the codec of a sentinel, which has no fields.
func tlogSentinel(reason string, sentinel error) tlogerr.Codec {
	return tlogerr.Codec{
		Reason: reason,
		Encode: func(err error) (map[string]string, bool) { return nil, errors.Is(err, sentinel) },
		Decode: func(map[string]string, error) (error, bool) { return sentinel, true },
	}
}

// tlogTyped returns the codec of the error type T. Its Decode refuses fields
// that decode finds missing or malformed.
func tlogTyped[T error](reason string, encode func(T) map[string]string, decode func(*tlogFields, error) T) tlogerr.Codec {
	return tlogerr.Codec{
		Reason: reason,
		Encode: func(err error) (map[string]string, bool) {
			var typed T
			if !errors.As(err, &typed) {
				return nil, false
			}
			return encode(typed), true
		},
		Decode: func(values map[string]string, cause error) (error, bool) {
			fields := &tlogFields{values: values}
			restored := decode(fields, cause)
			return restored, !fields.malformed
		},
	}
}

// tlogFields reads the fields a server sent and notes one that is missing or
// malformed.
type tlogFields struct {
	values    map[string]string
	malformed bool
}

func (f *tlogFields) has(name string) bool {
	_, ok := f.values[name]
	return ok
}

func (f *tlogFields) text(name string) string {
	value, ok := f.values[name]
	if !ok {
		f.malformed = true
	}
	return value
}

// number reads a decimal in the one form formatUint writes.
func (f *tlogFields) number(name string) uint64 {
	text := f.text(name)
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil || formatUint(value) != text {
		f.malformed = true
		return 0
	}
	return value
}

func formatUint(value uint64) string { return strconv.FormatUint(value, 10) }

// encodeTlogDenial sends the permission a denial on the transparency log
// names. The subject and the authorizer's reason stay on the server, and so
// does a permission of the node, which is no permission of the caller's.
func encodeTlogDenial(e *qrdbsdk.PermissionDeniedError) map[string]string {
	if e.Resource != auth.ResourceTransparencyLog {
		return nil
	}
	return map[string]string{tlogFieldResource: e.Resource, tlogFieldAction: e.Action}
}

func decodeTlogDenial(f *tlogFields, _ error) *qrdbsdk.PermissionDeniedError {
	if !f.has(tlogFieldResource) && !f.has(tlogFieldAction) {
		return &qrdbsdk.PermissionDeniedError{}
	}
	return &qrdbsdk.PermissionDeniedError{Resource: f.text(tlogFieldResource), Action: f.text(tlogFieldAction)}
}

// encodeTlogInvalidEntry sends the cause's name when it is one of
// tlogEntryCauses.
func encodeTlogInvalidEntry(e *tlog.InvalidEntryError) map[string]string {
	fields := map[string]string{tlogFieldKind: e.Kind, tlogFieldField: e.Field}
	for _, cause := range tlogEntryCauses {
		if errors.Is(e.Err, cause.err) {
			fields[tlogFieldCause] = cause.name
			break
		}
	}
	return fields
}

// decodeTlogInvalidEntry restores the cause the server named. Without one the
// transport's error is the cause.
func decodeTlogInvalidEntry(f *tlogFields, transportErr error) *tlog.InvalidEntryError {
	e := &tlog.InvalidEntryError{Kind: f.text(tlogFieldKind), Field: f.text(tlogFieldField), Err: transportErr}
	if !f.has(tlogFieldCause) {
		return e
	}
	name := f.text(tlogFieldCause)
	for _, cause := range tlogEntryCauses {
		if cause.name == name {
			e.Err = cause.err
			return e
		}
	}
	f.malformed = true
	return e
}
