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

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/internal/tlogerr"
)

// init adds the codecs of the errors below to those of tlogerr, which the
// transports use: neither can import this package, which imports them.
func init() { tlogerr.Register(tlogErrorCodecs()) }

// tlogErrorCodecs lists the errors of this package and of pkg/auth. The
// others, and the order of all of them, are tlogerr's.
func tlogErrorCodecs() []tlogerr.Codec {
	return []tlogerr.Codec{
		tlogSentinel("TRANSPARENCY_LOG_UNAUTHENTICATED", auth.ErrUnauthenticated),
		{
			// The tenants of the refusal stay on the server: it reads like a
			// missing tenant.
			Reason: "TRANSPARENCY_LOG_TENANT",
			Encode: func(err error) (map[string]string, bool) {
				var refused *TenantBindingError
				return nil, errors.As(err, &refused)
			},
			Decode: func(map[string]string, error) (error, bool) { return &TenantBindingError{}, true },
		},
		{Reason: "TRANSPARENCY_LOG_OF_KIND", Encode: encodeLogOfKind, Decode: decodeLogOfKind},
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

func encodeLogOfKind(err error) (map[string]string, bool) {
	var refused *LogOfKindError
	if !errors.As(err, &refused) {
		return nil, false
	}
	return map[string]string{"kind": refused.Kind, "log": refused.Log, "want": refused.Want}, true
}

func decodeLogOfKind(fields map[string]string, _ error) (error, bool) {
	kind, hasKind := fields["kind"]
	log, hasLog := fields["log"]
	want, hasWant := fields["want"]
	return &LogOfKindError{Kind: kind, Log: log, Want: want}, hasKind && hasLog && hasWant
}
